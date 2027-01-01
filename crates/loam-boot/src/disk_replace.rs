//! Degraded-mirror full-topology disk replacement (`loam-boot disk-replace`,
//! `M3_SPEC.md` §8 `M3-E6` & §9 Step 4):
//!
//! 1. Holds `esp.lock` for the full operation (`esp.lock -> authorized.lock`,
//!    obeying §7.2 global lock order) so competing `disk-replace`, `trial`,
//!    `stage`, and `repair-esp` operations are strictly serialized (`R2-1`).
//! 2. Inside a single `esp.lock -> authorized.lock` admission critical section,
//!    verifies no trial is active, validates pinned pool GUID, degraded 2-way
//!    mirror topology, required disk capacity (`R2-2`), blankness/signatures (`S2`),
//!    or intent-bound replay (`S3`/`S4`), and atomically persists
//!    `/persist/var/lib/loam/disk-replace-intent.json` BEFORE partitioning.
//! 3. Partitions GPT to match surviving peer sizes (`EF02`, `EF00`, `BF00` or
//!    `FD00`+`BF00`), formats FAT32 ESP, runs `zpool replace -f` + resilver wait
//!    to `ONLINE`, and if `Mdraid1`, rebuilds RAID1 mirror to `[UU]`.
//! 4. Re-verifies `authorized.trial.is_none()` under `authorized.lock` BEFORE
//!    committing updated `/persist/var/lib/loam/disk-layout.json` (`R2-1`),
//!    mounts replacement ESP, installs hybrid BIOS+UEFI GRUB, converges & audits
//!    both ESPs clean, and clears `disk-replace-intent.json`.

use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::{AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments};
use loam_core::boot_trial::{
    DISK_LAYOUT_REL_PATH, DISK_REPLACE_INTENT_REL_PATH, DISK_REPLACE_INTENT_SCHEMA,
    DiskReplaceIntent, acquire_esp_lock,
};
use loam_core::disk::{BootIdentity, DiskLayoutMember, DiskRole, StoreBackend};
use loam_core::disk_ops::{
    MDRAID_DEV, discover_block_dev_by_serial, partition_disk_gpt, partition_node_path,
    read_fat32_volume_uuid, read_mdraid_uuid, run_cmd_stdout, wait_for_partition_node,
};
use loam_core::durable::{
    BoundedFlock, open_parent_dir_under, read_confined_file_checked,
    read_confined_root_owned_file_under, write_atomic_durable_under,
};
use loam_core::jcs::to_jcs_bytes;
use rustix::fs::{AtFlags, fsync, unlinkat};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

use crate::disk_replace_check::{
    DiskReplaceAdmission, ZfsReplacePlan, disk_gpt_matches_layout, evaluate_disk_replace_admission,
    is_disk_blank_and_signature_free, read_disk_total_bytes, read_partition_size_kib,
    read_partition_size_mib, read_partition_size_sectors, required_replacement_disk_bytes,
    serial_is_attached, validate_mirror_topology_for_replace,
};
use crate::esp::{
    NextEntryExpectation, audit_mounted_esps, build_canonical_esp_expectation, load_disk_layout,
    repair_mounted_esps,
};
use crate::settle::{LOCK_TIMEOUT, load_trust_anchor};

const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const RESILVER_TIMEOUT: Duration = Duration::from_secs(180);

struct AdmittedReplacement {
    target_member: DiskLayoutMember,
    new_dev: PathBuf,
    bios_mib: u32,
    esp_mib: u32,
    raid_kib: Option<u64>,
    zfs_plan: ZfsReplacePlan,
    gpt_already_matches: bool,
}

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

    // R2-1: Hold esp.lock for the entire replacement (strict §7.2 order:
    // esp.lock (3) -> authorized.lock (5)) to serialize against competing
    // disk-replace, trial arming, stage, and repair-esp.
    let _esp_lock = acquire_esp_lock(LOCK_TIMEOUT)?;

    let admitted = admit_and_reserve_replacement(
        persist_root,
        boot_identity,
        target_role,
        role_str,
        new_serial,
    )?;

    let (new_esp_part, new_zfs_part, new_raid_part, new_fat_uuid) =
        partition_and_format_replacement(boot_identity, &admitted)?;

    replace_and_resilver_zfs(
        &boot_identity.pool_name,
        &admitted.zfs_plan,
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

    let synced_esps = finalize_replacement_esp_and_layout_locked(
        &anchor,
        boot_identity,
        persist_root,
        target_role,
        new_serial,
        &new_fat_uuid,
        &admitted.new_dev,
        &new_esp_part,
        &admitted.target_member.esp_mount,
    )?;

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "disk_replaced",
                "role": role_str,
                "new_serial": new_serial,
                "new_device": admitted.new_dev.display().to_string(),
                "new_esp_fat_uuid": new_fat_uuid,
                "pool_name": boot_identity.pool_name,
                "mdraid_rebuilt": mdraid_rebuilt,
                "synced_esps": synced_esps,
            })
        );
    } else {
        println!(
            "replaced {role_str} disk with serial={new_serial} ({}) fat_uuid={new_fat_uuid}",
            admitted.new_dev.display()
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

/// Runs inside held `esp.lock`: acquires `authorized.lock`, verifies zero active
/// trial, validates devices, topology, capacity, blankness/signatures, and
/// existing intent, and atomically persists `DiskReplaceIntent` before
/// releasing `authorized.lock` (`S2`/`S3`/`S4`/`R2-1`/`R2-2`).
fn admit_and_reserve_replacement(
    persist_root: &Path,
    boot_identity: &BootIdentity,
    target_role: DiskRole,
    role_str: &str,
    new_serial: &str,
) -> Result<AdmittedReplacement> {
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for disk-replace admission: {e}"))?;

    let auth_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let auth = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
    ensure!(
        auth.trial.is_none(),
        "refusing disk-replace while a trial boot record is active"
    );

    let (target_member, peer_dev, new_dev) =
        resolve_replace_devices(persist_root, target_role, role_str, new_serial)?;
    let existing_intent = load_disk_replace_intent(persist_root)?;

    let peer_zfs_part = partition_node_path(&peer_dev, boot_identity.zfs_part_num);
    let expected_new_zfs_part = partition_node_path(&new_dev, boot_identity.zfs_part_num);
    let zfs_plan = validate_mirror_topology_for_replace(
        boot_identity,
        &peer_zfs_part,
        &expected_new_zfs_part,
    )?;

    let bios_mib = read_partition_size_mib(&peer_dev, 1)?.max(1);
    let esp_mib = read_partition_size_mib(&peer_dev, boot_identity.esp_part_num)?.max(256);
    let raid_kib = match boot_identity.raid_part_num {
        Some(rn) => Some(read_partition_size_kib(&peer_dev, rn)?),
        None => None,
    };
    let peer_zfs_bytes =
        read_partition_size_sectors(&peer_dev, boot_identity.zfs_part_num)?.saturating_mul(512);
    let required_bytes =
        required_replacement_disk_bytes(bios_mib, esp_mib, raid_kib, peer_zfs_bytes);
    let new_disk_bytes = read_disk_total_bytes(&new_dev)?;

    let is_blank = is_disk_blank_and_signature_free(&new_dev)?;
    let gpt_matches = !is_blank && disk_gpt_matches_layout(boot_identity, &new_dev);
    let old_serial_to_check = existing_intent
        .as_ref()
        .filter(|i| i.role == target_member.role)
        .map(|i| i.old_serial.as_str())
        .unwrap_or(target_member.serial.as_str());
    let old_disk_attached = serial_is_attached(old_serial_to_check)?;
    let prior_intent_disk_attached = match existing_intent.as_ref() {
        Some(i) => serial_is_attached(&i.new_serial)?,
        None => false,
    };

    let admission = evaluate_disk_replace_admission(
        boot_identity,
        &target_member,
        existing_intent.as_ref(),
        new_serial,
        new_disk_bytes,
        required_bytes,
        is_blank,
        gpt_matches,
        old_disk_attached,
        prior_intent_disk_attached,
        zfs_plan,
    )?;

    let (zfs_plan, gpt_already_matches) = match admission {
        DiskReplaceAdmission::Fresh {
            zfs_plan,
            old_serial_for_intent,
        } => {
            let intent = DiskReplaceIntent {
                schema: DISK_REPLACE_INTENT_SCHEMA,
                pool_name: boot_identity.pool_name.clone(),
                pool_guid: boot_identity.pool_guid.clone(),
                role: target_member.role,
                old_serial: old_serial_for_intent,
                new_serial: new_serial.to_string(),
            };
            intent.validate()?;
            write_atomic_durable_under(
                persist_root,
                Path::new(DISK_REPLACE_INTENT_REL_PATH),
                &to_jcs_bytes(&intent)?,
                0o644,
            )?;
            (zfs_plan, false)
        }
        DiskReplaceAdmission::InterruptedReplay {
            zfs_plan,
            gpt_already_matches,
        } => (zfs_plan, gpt_already_matches),
    };

    Ok(AdmittedReplacement {
        target_member,
        new_dev,
        bios_mib,
        esp_mib,
        raid_kib,
        zfs_plan,
        gpt_already_matches,
    })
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

fn partition_and_format_replacement(
    boot_identity: &BootIdentity,
    admitted: &AdmittedReplacement,
) -> Result<(PathBuf, PathBuf, Option<PathBuf>, String)> {
    if !admitted.gpt_already_matches {
        partition_disk_gpt(
            &admitted.new_dev,
            admitted.bios_mib,
            admitted.esp_mib,
            boot_identity.store_backend,
            admitted.raid_kib,
        )?;
    }

    let new_esp_part = wait_for_partition_node(
        &admitted.new_dev,
        boot_identity.esp_part_num,
        DISCOVERY_TIMEOUT,
    )?;
    let new_zfs_part = wait_for_partition_node(
        &admitted.new_dev,
        boot_identity.zfs_part_num,
        DISCOVERY_TIMEOUT,
    )?;
    let new_raid_part = match boot_identity.raid_part_num {
        Some(rn) => Some(wait_for_partition_node(
            &admitted.new_dev,
            rn,
            DISCOVERY_TIMEOUT,
        )?),
        None => None,
    };

    let fat_uuid = if admitted.gpt_already_matches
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
                &admitted.target_member.esp_label,
                new_esp_part.to_string_lossy().as_ref(),
            ],
            "mkfs.vfat replacement ESP",
        )?;
        read_fat32_volume_uuid(&new_esp_part)?
    };

    Ok((new_esp_part, new_zfs_part, new_raid_part, fat_uuid))
}

fn load_disk_replace_intent(persist_root: &Path) -> Result<Option<DiskReplaceIntent>> {
    let Some(raw) = read_confined_file_checked(
        persist_root,
        Path::new(DISK_REPLACE_INTENT_REL_PATH),
        true,
        true,
    )?
    else {
        return Ok(None);
    };
    let intent: DiskReplaceIntent =
        serde_json::from_slice(&raw).context("parsing disk-replace-intent.json")?;
    intent.validate()?;
    Ok(Some(intent))
}

fn clear_disk_replace_intent_locked(persist_root: &Path) -> Result<()> {
    let (parent_fd, leaf) = open_parent_dir_under(
        persist_root,
        Path::new(DISK_REPLACE_INTENT_REL_PATH),
        false,
        0,
    )?;
    match unlinkat(parent_fd.as_fd(), leaf.as_str(), AtFlags::empty()) {
        Ok(()) => {
            fsync(parent_fd.as_fd()).context("fsync parent after removing disk-replace-intent")?;
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(anyhow::Error::new(e).context("removing disk-replace-intent.json")),
    }
    Ok(())
}

/// Runs inside caller's held `esp.lock`: verifies `authorized.trial.is_none()`
/// BEFORE writing updated `disk-layout.json` (`R2-1`), installs BIOS+UEFI GRUB,
/// converges & audits both ESPs, and clears `disk-replace-intent.json`.
#[allow(clippy::too_many_arguments)]
fn finalize_replacement_esp_and_layout_locked(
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
    let (updated_layout, authorized) = {
        let _auth_lock = BoundedFlock::acquire_under(
            persist_root,
            Path::new(AUTHORIZED_LOCK_REL_PATH),
            LOCK_TIMEOUT,
        )
        .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for disk-layout update: {e}"))?;
        let auth_raw =
            read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
        let auth = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
        ensure!(
            auth.trial.is_none(),
            "refusing disk-replace layout commit while a trial boot record is active"
        );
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
    let synced_esps = repair_mounted_esps(persist_root, &updated_layout, &exp, true)?;
    let audit = audit_mounted_esps(&updated_layout, &exp, &NextEntryExpectation::Empty)?;
    ensure!(
        !audit.esp_degraded && !audit.esp_divergent,
        "post-replace ESP audit failed: degraded={} divergent={} reasons={:?}",
        audit.esp_degraded,
        audit.esp_divergent,
        audit.divergence_reasons
    );

    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| anyhow::anyhow!("acquiring authorized.lock to clear disk-replace-intent: {e}"))?;
    clear_disk_replace_intent_locked(persist_root)?;
    Ok(synced_esps)
}

fn replace_and_resilver_zfs(
    pool_name: &str,
    plan: &ZfsReplacePlan,
    new_zfs_part: &Path,
    timeout: Duration,
) -> Result<()> {
    if let ZfsReplacePlan::ReplaceDeadLeaf { dead_vdev_guid } = plan {
        let _ = run_cmd_stdout(
            "/usr/bin/zpool",
            &[
                "replace",
                "-f",
                pool_name,
                dead_vdev_guid,
                new_zfs_part.to_string_lossy().as_ref(),
            ],
            "zpool replace mirror member",
        )?;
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
    let mode = fs::metadata(esp_mount)
        .with_context(|| format!("stat mounted replacement ESP {}", esp_mount.display()))?
        .permissions()
        .mode()
        & 0o777;
    ensure!(
        mode == 0o700,
        "mounted replacement ESP {} mode 0{:o} != required 0700 (umask=0077)",
        esp_mount.display(),
        mode
    );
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
    fn mdraid1_health_parser_requires_clean_two_active_devices() {
        assert!(!is_mdraid1_healthy_two_disk(
            "State : clean, degraded, recovering\nActive Devices : 1\nWorking Devices : 2\nFailed Devices : 0\n"
        ));
        assert!(is_mdraid1_healthy_two_disk(
            "State : clean\nActive Devices : 2\nWorking Devices : 2\nFailed Devices : 0\n"
        ));
    }
}
