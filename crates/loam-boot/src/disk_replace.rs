//! Degraded-mirror full-topology disk replacement (`loam-boot disk-replace`,
//! `M3_SPEC.md` §8 `M3-E6` & §9 Step 4):
//!
//! 1. Validates topology against `boot-identity.json` and `disk-layout.json`.
//! 2. Discovers replacement disk strictly by serial (`/sys/block/*/serial`),
//!    verifying blankness (or idempotent replay of an interrupted replacement
//!    of this exact role/pool), partitions GPT matching surviving peer's exact
//!    sizes (`EF02`, `EF00`, `BF00` or `FD00`+`BF00`), and formats FAT32 ESP.
//! 3. Replaces/attaches ZFS mirror member and waits for `ONLINE` resilver.
//! 4. If `StoreBackend::Mdraid1`, adds replacement RAID partition and waits
//!    for healthy `[UU]` mirror rebuild.
//! 5. Atomically updates `/persist/var/lib/loam/disk-layout.json` under
//!    `esp.lock -> authorized.lock`, mounts the replacement ESP, installs
//!    hybrid BIOS (`i386-pc`) + UEFI (`x86_64-efi --removable --no-nvram`)
//!    GRUB, converges ESP payloads, and audits both ESPs clean.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::{AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments};
use loam_core::boot_trial::{DISK_LAYOUT_REL_PATH, acquire_esp_lock};
use loam_core::disk::{BootIdentity, DiskLayoutMember, DiskRole, StoreBackend};
use loam_core::disk_ops::{
    GPT_GUID_BF00_ZFS, GPT_GUID_EF00_ESP, GPT_GUID_FD00_RAID, MDRAID_DEV,
    discover_block_dev_by_serial, is_disk_prefix_zeroed, partition_disk_gpt, partition_node_path,
    read_fat32_volume_uuid, read_gpt_partition_type_guid, read_mdraid_uuid, run_cmd_stdout,
    wait_for_partition_node,
};
use loam_core::durable::{
    BoundedFlock, read_confined_root_owned_file_under, write_atomic_durable_under,
};
use loam_core::jcs::to_jcs_bytes;
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

use crate::esp::{
    NextEntryExpectation, audit_mounted_esps, build_canonical_esp_expectation, load_disk_layout,
    repair_mounted_esps,
};
use crate::settle::{LOCK_TIMEOUT, load_trust_anchor};

const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const RESILVER_TIMEOUT: Duration = Duration::from_secs(180);

pub fn run_disk_replace(role_str: &str, new_serial: &str, json_mode: bool) -> Result<()> {
    let target_role = parse_replace_args(role_str, new_serial)?;
    let anchor = load_trust_anchor()?;
    let boot_identity = anchor
        .boot_identity
        .as_ref()
        .context("disk-replace requires trusted /run/loam/trust/boot-identity.json")?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("disk-replace requires persist_root")?,
    );

    let (target_member, peer_dev, new_dev) =
        resolve_replace_devices(persist_root, target_role, role_str, new_serial)?;
    let peer_zfs_part = partition_node_path(&peer_dev, boot_identity.zfs_part_num);
    let (new_esp_part, new_zfs_part, new_raid_part, new_fat_uuid) = prepare_replacement_disk(
        boot_identity,
        &target_member,
        &peer_dev,
        &new_dev,
        new_serial,
    )?;

    replace_and_resilver_zfs(
        &boot_identity.pool_name,
        &peer_zfs_part,
        &new_zfs_part,
        RESILVER_TIMEOUT,
    )?;

    let mut mdraid_rebuilt = false;
    if boot_identity.store_backend == StoreBackend::Mdraid1 {
        let raid_part = new_raid_part
            .as_ref()
            .context("mdraid1 replacement missing RAID partition")?;
        let md_uuid = boot_identity
            .mdraid_uuid
            .as_deref()
            .context("boot_identity missing mdraid_uuid for mdraid1")?;
        rebuild_mdraid1_mirror(md_uuid, raid_part, RESILVER_TIMEOUT)?;
        mdraid_rebuilt = true;
    }

    let synced_esps = finalize_replacement_esp_and_layout(
        &anchor,
        boot_identity,
        persist_root,
        target_role,
        new_serial,
        &new_fat_uuid,
        &new_dev,
        &new_esp_part,
        &target_member.esp_mount,
    )?;

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "disk_replaced",
                "role": role_str,
                "new_serial": new_serial,
                "new_device": new_dev.display().to_string(),
                "new_esp_fat_uuid": new_fat_uuid,
                "pool_name": boot_identity.pool_name,
                "mdraid_rebuilt": mdraid_rebuilt,
                "synced_esps": synced_esps,
            })
        );
    } else {
        println!(
            "replaced {role_str} disk with serial={new_serial} ({}) fat_uuid={new_fat_uuid}",
            new_dev.display()
        );
    }
    Ok(())
}

fn parse_replace_args(role_str: &str, new_serial: &str) -> Result<DiskRole> {
    let target_role = match role_str {
        "primary" => DiskRole::Primary,
        "fallback" => DiskRole::Fallback,
        other => bail!("invalid --role '{other}' (expected primary|fallback)"),
    };
    ensure!(
        !new_serial.is_empty()
            && new_serial.len() <= 64
            && new_serial
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid replacement disk serial '{new_serial}'"
    );
    Ok(target_role)
}

fn resolve_replace_devices(
    persist_root: &Path,
    target_role: DiskRole,
    role_str: &str,
    new_serial: &str,
) -> Result<(DiskLayoutMember, PathBuf, PathBuf)> {
    let layout_before = load_disk_layout(persist_root)?;
    let target_member = layout_before
        .members
        .iter()
        .find(|m| m.role == target_role)
        .cloned()
        .with_context(|| format!("disk-layout.json missing role '{role_str}'"))?;
    let peer_member = layout_before
        .members
        .iter()
        .find(|m| m.role != target_role)
        .cloned()
        .context("disk-layout.json missing surviving peer member")?;
    ensure!(
        new_serial != peer_member.serial,
        "replacement serial '{new_serial}' matches surviving peer member '{}'",
        peer_member.serial
    );
    let peer_dev = discover_block_dev_by_serial(&peer_member.serial, DISCOVERY_TIMEOUT)
        .with_context(|| {
            format!(
                "discovering surviving peer disk (serial={})",
                peer_member.serial
            )
        })?;
    let new_dev = discover_block_dev_by_serial(new_serial, DISCOVERY_TIMEOUT)
        .with_context(|| format!("discovering replacement disk (serial={new_serial})"))?;
    ensure!(
        new_dev != peer_dev,
        "replacement disk {} resolves to surviving peer {}",
        new_dev.display(),
        peer_dev.display()
    );
    Ok((target_member, peer_dev, new_dev))
}

#[allow(clippy::too_many_arguments)]
fn finalize_replacement_esp_and_layout(
    anchor: &crate::settle::TrustAnchor,
    boot_identity: &BootIdentity,
    persist_root: &Path,
    target_role: DiskRole,
    new_serial: &str,
    new_fat_uuid: &str,
    new_dev: &Path,
    new_esp_part: &Path,
    esp_mount: &str,
) -> Result<Vec<String>> {
    // Acquire esp.lock (3) -> authorized.lock (5) to atomically update disk-layout.json,
    // then hold esp.lock while mounting ESP, installing BIOS+UEFI GRUB, and converging ESPs.
    let _esp_lock = acquire_esp_lock(LOCK_TIMEOUT)?;
    let (updated_layout, authorized) = {
        let _auth_lock = BoundedFlock::acquire_under(
            persist_root,
            Path::new(AUTHORIZED_LOCK_REL_PATH),
            LOCK_TIMEOUT,
        )
        .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for disk-layout update: {e}"))?;
        let mut layout = load_disk_layout(persist_root)?;
        for m in &mut layout.members {
            if m.role == target_role {
                m.serial = new_serial.to_string();
                m.esp_fat_uuid = new_fat_uuid.to_string();
            }
        }
        layout.validate()?;
        write_atomic_durable_under(
            persist_root,
            Path::new(DISK_LAYOUT_REL_PATH),
            &to_jcs_bytes(&layout)?,
            0o644,
        )?;
        let auth_raw =
            read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
        let auth = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
        (layout, auth)
    };

    ensure_replacement_esp_mounted(new_esp_part, Path::new(esp_mount))?;
    install_hybrid_grub_on_esp(new_dev, Path::new(esp_mount))?;

    let exp = build_canonical_esp_expectation(
        persist_root,
        &authorized,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let synced_esps = repair_mounted_esps(
        persist_root,
        &updated_layout,
        &exp,
        authorized.trial.is_none(),
    )?;
    let audit = audit_mounted_esps(&updated_layout, &exp, &NextEntryExpectation::Empty)?;
    ensure!(
        !audit.esp_degraded && !audit.esp_divergent,
        "post-replace ESP audit failed: degraded={} divergent={} reasons={:?}",
        audit.esp_degraded,
        audit.esp_divergent,
        audit.divergence_reasons
    );
    Ok(synced_esps)
}

fn prepare_replacement_disk(
    boot_identity: &BootIdentity,
    target_member: &DiskLayoutMember,
    peer_dev: &Path,
    new_dev: &Path,
    new_serial: &str,
) -> Result<(PathBuf, PathBuf, Option<PathBuf>, String)> {
    let blank = is_disk_prefix_zeroed(new_dev)?;
    let already_matching_replay = if blank {
        false
    } else {
        is_safe_interrupted_replay(boot_identity, target_member, new_dev, new_serial)?
    };

    ensure!(
        blank || already_matching_replay,
        "refusing to overwrite non-blank foreign disk {} (serial={new_serial})",
        new_dev.display()
    );

    if !already_matching_replay {
        let bios_mib = read_partition_size_mib(peer_dev, 1)?.max(1);
        let esp_mib = read_partition_size_mib(peer_dev, boot_identity.esp_part_num)?.max(256);
        let raid_kib = match boot_identity.raid_part_num {
            Some(rn) => Some(read_partition_size_kib(peer_dev, rn)?),
            None => None,
        };
        partition_disk_gpt(
            new_dev,
            bios_mib,
            esp_mib,
            boot_identity.store_backend,
            raid_kib,
        )?;
    }

    let new_esp_part =
        wait_for_partition_node(new_dev, boot_identity.esp_part_num, DISCOVERY_TIMEOUT)?;
    let new_zfs_part =
        wait_for_partition_node(new_dev, boot_identity.zfs_part_num, DISCOVERY_TIMEOUT)?;
    let new_raid_part = match boot_identity.raid_part_num {
        Some(rn) => Some(wait_for_partition_node(new_dev, rn, DISCOVERY_TIMEOUT)?),
        None => None,
    };

    let fat_uuid = if already_matching_replay
        && let Ok(existing_uuid) = read_fat32_volume_uuid(&new_esp_part)
    {
        existing_uuid
    } else {
        let _ = run_cmd_stdout(
            "/usr/bin/mkfs.vfat",
            &[
                "-F",
                "32",
                "-n",
                &target_member.esp_label,
                new_esp_part.to_string_lossy().as_ref(),
            ],
            "mkfs.vfat replacement ESP",
        )?;
        read_fat32_volume_uuid(&new_esp_part)?
    };

    Ok((new_esp_part, new_zfs_part, new_raid_part, fat_uuid))
}

fn is_safe_interrupted_replay(
    boot_identity: &BootIdentity,
    target_member: &DiskLayoutMember,
    new_dev: &Path,
    new_serial: &str,
) -> Result<bool> {
    let lba_size = read_logical_block_size(new_dev);
    let esp_ok = read_gpt_partition_type_guid(new_dev, boot_identity.esp_part_num, lba_size)
        .ok()
        .flatten()
        == Some(GPT_GUID_EF00_ESP);
    let zfs_ok = read_gpt_partition_type_guid(new_dev, boot_identity.zfs_part_num, lba_size)
        .ok()
        .flatten()
        == Some(GPT_GUID_BF00_ZFS);
    let raid_ok = match boot_identity.raid_part_num {
        Some(rn) => {
            read_gpt_partition_type_guid(new_dev, rn, lba_size)
                .ok()
                .flatten()
                == Some(GPT_GUID_FD00_RAID)
        }
        None => true,
    };
    if !(esp_ok && zfs_ok && raid_ok) {
        return Ok(false);
    }
    let zfs_part = partition_node_path(new_dev, boot_identity.zfs_part_num);
    let status = run_cmd_stdout(
        "/usr/bin/zpool",
        &["status", "-P", &boot_identity.pool_name],
        "zpool status -P",
    )?;
    if is_active_pool_member(&status, zfs_part.to_string_lossy().as_ref()) {
        return Ok(true);
    }
    Ok(new_serial == target_member.serial)
}

fn read_logical_block_size(disk_dev: &Path) -> u64 {
    let Some(name) = disk_dev.file_name().and_then(|s| s.to_str()) else {
        return 512;
    };
    fs::read_to_string(format!("/sys/block/{name}/queue/logical_block_size"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(512)
}

fn read_partition_size_sectors(disk_dev: &Path, part_num: u32) -> Result<u64> {
    let part = partition_node_path(disk_dev, part_num);
    let part_name = part
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid partition node name")?;
    let raw = fs::read_to_string(format!("/sys/class/block/{part_name}/size"))
        .with_context(|| format!("reading /sys/class/block/{part_name}/size"))?;
    let sectors: u64 = raw
        .trim()
        .parse()
        .context("parsing partition sector size")?;
    ensure!(sectors > 0, "partition {part_name} reported 0 sectors");
    Ok(sectors)
}

fn read_partition_size_kib(disk_dev: &Path, part_num: u32) -> Result<u64> {
    let sectors = read_partition_size_sectors(disk_dev, part_num)?;
    Ok(sectors.div_ceil(2))
}

fn read_partition_size_mib(disk_dev: &Path, part_num: u32) -> Result<u32> {
    let sectors = read_partition_size_sectors(disk_dev, part_num)?;
    Ok((sectors / 2048).max(1) as u32)
}

fn replace_and_resilver_zfs(
    pool_name: &str,
    peer_zfs_part: &Path,
    new_zfs_part: &Path,
    timeout: Duration,
) -> Result<()> {
    let new_part_s = new_zfs_part.to_string_lossy();
    let status_p = run_cmd_stdout(
        "/usr/bin/zpool",
        &["status", "-P", pool_name],
        "zpool status -P",
    )?;
    if !is_active_pool_member(&status_p, new_part_s.as_ref()) {
        let status_g = run_cmd_stdout(
            "/usr/bin/zpool",
            &["status", "-g", "-P", pool_name],
            "zpool status -g -P",
        )?;
        if let Some(dead_vdev) = find_degraded_mirror_vdev(&status_g, pool_name) {
            let _ = run_cmd_stdout(
                "/usr/bin/zpool",
                &["replace", "-f", pool_name, &dead_vdev, new_part_s.as_ref()],
                "zpool replace mirror member",
            )?;
        } else {
            let attach_target = find_online_leaf_vdev(&status_g, pool_name)
                .unwrap_or_else(|| peer_zfs_part.to_string_lossy().into_owned());
            let _ = run_cmd_stdout(
                "/usr/bin/zpool",
                &[
                    "attach",
                    "-f",
                    pool_name,
                    &attach_target,
                    new_part_s.as_ref(),
                ],
                "zpool attach mirror member",
            )?;
        }
    }

    let deadline = Instant::now() + timeout;
    loop {
        let health = run_cmd_stdout(
            "/usr/bin/zpool",
            &["get", "-Hp", "-o", "value", "health", pool_name],
            "zpool get health",
        )?;
        let st = run_cmd_stdout("/usr/bin/zpool", &["status", pool_name], "zpool status")?;
        let resilvering = st.contains("resilver in progress");
        if health.trim() == "ONLINE" && !resilvering {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for ZFS pool '{pool_name}' resilver to ONLINE (health={}):\n{st}",
                health.trim()
            );
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// Returns `true` iff `dev_path` appears as an active leaf vdev token (first
/// column of a `config:` row, NOT in a trailing `was /dev/...` annotation) in
/// `zpool status -P` output.
fn is_active_pool_member(status_p: &str, dev_path: &str) -> bool {
    let mut in_table = false;
    for line in status_p.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("NAME") && trimmed.contains("STATE") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("errors:") {
            break;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(token) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if token == dev_path && matches!(state, "ONLINE" | "DEGRADED") {
            return true;
        }
    }
    false
}

/// Parses `zpool status -g -P <pool>` to extract the numeric GUID (or device
/// token) of a missing/faulted/unavail leaf vdev. Works whether OpenZFS prints
/// the mirror vdev as `mirror-0` or as its numeric GUID (`-g`).
fn find_degraded_mirror_vdev(status_g: &str, pool_name: &str) -> Option<String> {
    let mut in_table = false;
    for line in status_g.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("NAME") && trimmed.contains("STATE") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("errors:") {
            break;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(token) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if token == pool_name || token.starts_with("mirror-") {
            continue;
        }
        if matches!(state, "UNAVAIL" | "FAULTED" | "OFFLINE" | "REMOVED") {
            return Some(token.to_string());
        }
    }
    None
}

/// Parses `zpool status -g -P <pool>` to extract the numeric GUID (or device
/// path) of an `ONLINE` leaf vdev as fallback attach target.
fn find_online_leaf_vdev(status_g: &str, pool_name: &str) -> Option<String> {
    let mut in_table = false;
    for line in status_g.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("NAME") && trimmed.contains("STATE") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("errors:") {
            break;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(token) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if token == pool_name || token.starts_with("mirror-") {
            continue;
        }
        if state == "ONLINE" {
            return Some(token.to_string());
        }
    }
    None
}

fn norm_md_uuid(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn resolve_live_mdraid_device(expected_uuid: &str) -> Result<String> {
    let want = norm_md_uuid(expected_uuid);
    let mut candidates = vec![MDRAID_DEV.to_string()];
    for dir in ["/dev/md", "/dev"] {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if dir == "/dev" && !name.starts_with("md") {
                    continue;
                }
                let p = entry.path();
                if p.is_dir() {
                    continue;
                }
                let s = p.to_string_lossy().into_owned();
                if !candidates.contains(&s) {
                    candidates.push(s);
                }
            }
        }
    }
    for cand in &candidates {
        if Path::new(cand).exists()
            && let Ok(observed) = read_mdraid_uuid(cand)
            && norm_md_uuid(&observed) == want
        {
            return Ok(cand.clone());
        }
    }
    bail!("unable to locate live mdraid1 array matching uuid '{expected_uuid}'");
}

fn rebuild_mdraid1_mirror(
    expected_uuid: &str,
    new_raid_part: &Path,
    timeout: Duration,
) -> Result<()> {
    let md_dev = resolve_live_mdraid_device(expected_uuid)?;
    let _ = Command::new("/usr/bin/mdadm")
        .args(["--manage", &md_dev, "--remove", "detached"])
        .status();
    let _ = Command::new("/usr/bin/mdadm")
        .args(["--manage", &md_dev, "--remove", "failed"])
        .status();

    let detail = run_cmd_stdout("/usr/bin/mdadm", &["--detail", &md_dev], "mdadm --detail")?;
    let new_part_s = new_raid_part.to_string_lossy();
    if !detail.contains(new_part_s.as_ref()) {
        let _ = run_cmd_stdout(
            "/usr/bin/mdadm",
            &["--manage", &md_dev, "--add", new_part_s.as_ref()],
            "mdadm --add replacement member",
        )?;
    }

    let deadline = Instant::now() + timeout;
    loop {
        let det = run_cmd_stdout("/usr/bin/mdadm", &["--detail", &md_dev], "mdadm --detail")?;
        if is_mdraid1_healthy_two_disk(&det) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for mdraid1 rebuild to [UU] on {md_dev}:\n{det}");
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn is_mdraid1_healthy_two_disk(detail: &str) -> bool {
    let mut active = 0usize;
    let mut working = 0usize;
    let mut failed = 1usize;
    let mut state_ok = false;
    for line in detail.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Active Devices :") {
            active = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = t.strip_prefix("Working Devices :") {
            working = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = t.strip_prefix("Failed Devices :") {
            failed = v.trim().parse().unwrap_or(1);
        } else if let Some(v) = t.strip_prefix("State :") {
            let s = v.to_ascii_lowercase();
            state_ok = !s.contains("degraded")
                && !s.contains("recovering")
                && !s.contains("resyncing")
                && (s.contains("clean") || s.contains("active"));
        }
    }
    active == 2 && working == 2 && failed == 0 && state_ok
}

fn ensure_replacement_esp_mounted(esp_part: &Path, esp_mount: &Path) -> Result<()> {
    fs::create_dir_all(esp_mount)?;
    let _ = unmount(esp_mount, UnmountFlags::DETACH);
    mount(
        esp_part,
        esp_mount,
        "vfat",
        MountFlags::NOEXEC | MountFlags::NOSUID | MountFlags::NODEV,
        Some(c"umask=0077"),
    )
    .with_context(|| {
        format!(
            "mounting replacement ESP {} at {}",
            esp_part.display(),
            esp_mount.display()
        )
    })?;
    Ok(())
}

fn install_hybrid_grub_on_esp(disk_dev: &Path, esp_mount: &Path) -> Result<()> {
    let mp = esp_mount.to_string_lossy();
    let _ = run_cmd_stdout(
        "/usr/bin/grub-install",
        &[
            "--target=i386-pc",
            &format!("--boot-directory={mp}"),
            "--recheck",
            disk_dev.to_string_lossy().as_ref(),
        ],
        "grub-install i386-pc on replacement disk",
    )?;
    let _ = run_cmd_stdout(
        "/usr/bin/grub-install",
        &[
            "--target=x86_64-efi",
            &format!("--efi-directory={mp}"),
            &format!("--boot-directory={mp}"),
            "--removable",
            "--no-nvram",
        ],
        "grub-install x86_64-efi removable on replacement disk",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_degraded_mirror_vdev_and_healthy_mdraid1_detail() {
        // Real `zpool status -g -P` prints numeric GUIDs for BOTH mirror-0 and leaf vdevs.
        let zfs_guid_out = "\
  pool: rpool
 state: DEGRADED
config:

        NAME                                          STATE     READ WRITE CKSUM
        rpool                                         DEGRADED     0     0     0
          99887766554433221100                        DEGRADED     0     0     0
            11223344556677889900                      UNAVAIL      0     0     0  was /dev/vdb4
            55667788990011223344                      ONLINE       0     0     0
";
        assert_eq!(
            find_degraded_mirror_vdev(zfs_guid_out, "rpool").as_deref(),
            Some("11223344556677889900")
        );
        assert_eq!(
            find_online_leaf_vdev(zfs_guid_out, "rpool").as_deref(),
            Some("55667788990011223344")
        );
        // Trailing `was /dev/vdb4` must NOT count as an active member.
        assert!(!is_active_pool_member(zfs_guid_out, "/dev/vdb4"));
        assert!(is_active_pool_member(
            "\
config:
        NAME        STATE     READ WRITE CKSUM
        rpool       ONLINE       0     0     0
          mirror-0  ONLINE       0     0     0
            /dev/vda4 ONLINE     0     0     0
            /dev/vdb4 ONLINE     0     0     0
",
            "/dev/vdb4"
        ));

        let md_recovering = "\
             State : clean, degraded, recovering
    Active Devices : 1
   Working Devices : 2
    Failed Devices : 0
";
        assert!(!is_mdraid1_healthy_two_disk(md_recovering));

        let md_ok = "\
             State : clean
    Active Devices : 2
   Working Devices : 2
    Failed Devices : 0
";
        assert!(is_mdraid1_healthy_two_disk(md_ok));
    }
}
