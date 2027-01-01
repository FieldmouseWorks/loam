//! Degraded-mirror full-topology disk replacement (`loam-boot disk-replace`,
//! `M3_SPEC.md` §8 `M3-E6` & §9 Step 4):
//!
//! 1. Validates pool GUID, exact degraded 2-way mirror topology, surviving peer
//!    membership, and missing target role BEFORE any destructive step (`S3`).
//! 2. Verifies replacement disk blankness across both first & last 1 MiB AND
//!    empty `wipefs` signature scan (`S2`), or safe idempotent replay bound to
//!    durable `/persist/var/lib/loam/disk-replace-intent.json` (`S4`).
//! 3. Persists `DiskReplaceIntent` before partitioning GPT to match surviving
//!    peer sizes (`EF02`, `EF00`, `BF00` or `FD00`+`BF00`), formats FAT32 ESP,
//!    runs `zpool replace -f` + resilver wait to `ONLINE`, and if `Mdraid1`,
//!    rebuilds RAID1 mirror to `[UU]`.
//! 4. Atomically updates `/persist/var/lib/loam/disk-layout.json` under
//!    `esp.lock -> authorized.lock`, mounts replacement ESP, installs hybrid
//!    BIOS (`i386-pc`) + UEFI (`x86_64-efi --removable --no-nvram`) GRUB,
//!    converges & audits both ESPs clean, and removes `disk-replace-intent.json`.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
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
    GPT_GUID_BF00_ZFS, GPT_GUID_EF00_ESP, GPT_GUID_FD00_RAID, MDRAID_DEV,
    discover_block_dev_by_serial, partition_disk_gpt, partition_node_path, read_fat32_volume_uuid,
    read_gpt_partition_type_guid, read_mdraid_uuid, run_cmd_stdout, wait_for_partition_node,
};
use loam_core::durable::{
    BoundedFlock, open_parent_dir_under, read_confined_file_checked,
    read_confined_root_owned_file_under, write_atomic_durable_under,
};
use loam_core::jcs::to_jcs_bytes;
use rustix::fs::{AtFlags, fsync, unlinkat};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

use crate::esp::{
    NextEntryExpectation, audit_mounted_esps, build_canonical_esp_expectation, load_disk_layout,
    repair_mounted_esps,
};
use crate::settle::{LOCK_TIMEOUT, load_trust_anchor};

const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const RESILVER_TIMEOUT: Duration = Duration::from_secs(180);
const BLANK_EDGE_BYTES: usize = 1024 * 1024;
const MIN_REPLACEMENT_DISK_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ZfsReplacePlan {
    ReplaceDeadLeaf { dead_vdev_guid: String },
    AlreadyReplacedReplay,
}

#[derive(Debug, Clone)]
struct LeafVdevRow {
    token: String,
    state: String,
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
    let auth_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let auth_pre = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
    ensure!(
        auth_pre.trial.is_none(),
        "refusing disk-replace while a trial boot record is active"
    );

    let (target_member, peer_dev, new_dev) =
        resolve_replace_devices(persist_root, target_role, role_str, new_serial)?;
    let peer_zfs_part = partition_node_path(&peer_dev, boot_identity.zfs_part_num);
    let expected_new_zfs_part = partition_node_path(&new_dev, boot_identity.zfs_part_num);

    // S3: Validate pinned pool GUID, degraded 2-way mirror topology, surviving
    // peer membership, and missing target role BEFORE any destructive write!
    let zfs_plan = validate_mirror_topology_for_replace(
        boot_identity,
        &target_member,
        &peer_zfs_part,
        &expected_new_zfs_part,
        new_serial,
    )?;

    // S2 + S4: Verify blankness + signature-free disk (or durable intent replay),
    // persist DiskReplaceIntent before partitioning, partition GPT, format ESP.
    let (new_esp_part, new_zfs_part, new_raid_part, new_fat_uuid) = prepare_replacement_disk(
        persist_root,
        boot_identity,
        &target_member,
        &peer_dev,
        &new_dev,
        new_serial,
    )?;

    replace_and_resilver_zfs(
        &boot_identity.pool_name,
        &zfs_plan,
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

fn validate_mirror_topology_for_replace(
    boot_identity: &BootIdentity,
    target_member: &DiskLayoutMember,
    peer_zfs_part: &Path,
    new_zfs_part: &Path,
    new_serial: &str,
) -> Result<ZfsReplacePlan> {
    // 1. Verify pinned pool GUID matches boot-identity.json.
    let observed_guid = run_cmd_stdout(
        "/usr/bin/zpool",
        &[
            "get",
            "-Hp",
            "-o",
            "value",
            "guid",
            &boot_identity.pool_name,
        ],
        "zpool get guid",
    )?;
    ensure!(
        observed_guid.trim() == boot_identity.pool_guid,
        "pool '{}' guid '{}' != pinned '{}'",
        boot_identity.pool_name,
        observed_guid.trim(),
        boot_identity.pool_guid
    );

    // 2. When replacing with a new serial, ensure the old role disk is genuinely absent.
    if new_serial != target_member.serial {
        ensure!(
            discover_block_dev_by_serial(&target_member.serial, Duration::from_millis(50)).is_err(),
            "refusing disk-replace: old {} disk (serial={}) is still attached",
            target_member.esp_mount,
            target_member.serial
        );
    }

    // 3. Parse BOTH device-path and GUID status tables to verify exact 2-way mirror
    //    topology, surviving peer membership, and missing/replaced target leaf (`S3`).
    let status_p = run_cmd_stdout(
        "/usr/bin/zpool",
        &["status", "-P", &boot_identity.pool_name],
        "zpool status -P",
    )?;
    let status_g = run_cmd_stdout(
        "/usr/bin/zpool",
        &["status", "-g", "-P", &boot_identity.pool_name],
        "zpool status -g -P",
    )?;

    let peer_rdev = block_rdev(peer_zfs_part)?;
    let new_rdev = block_rdev(new_zfs_part).ok();
    evaluate_mirror_replace_plan(
        &boot_identity.pool_name,
        &status_p,
        &status_g,
        |tok| Path::new(tok).is_absolute() && block_rdev(Path::new(tok)).ok() == Some(peer_rdev),
        |tok| {
            new_rdev.is_some()
                && Path::new(tok).is_absolute()
                && block_rdev(Path::new(tok)).ok() == new_rdev
        },
    )
}

fn block_rdev(dev: &Path) -> Result<u64> {
    let meta = fs::metadata(dev).with_context(|| format!("stat block device {}", dev.display()))?;
    Ok(meta.rdev())
}

fn parse_leaf_vdev_rows(status: &str, pool_name: &str) -> Result<(bool, bool, Vec<LeafVdevRow>)> {
    let mut in_table = false;
    let mut has_mirror = false;
    let mut has_replacing = false;
    let mut leaves = Vec::new();
    let mut top_indent: Option<usize> = None;
    let mut vdev_indent: Option<usize> = None;

    for line in status.lines() {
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
        let indent = line.len() - line.trim_start().len();
        let mut parts = trimmed.split_whitespace();
        let Some(token) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if token == pool_name {
            top_indent = Some(indent);
            continue;
        }
        let Some(ti) = top_indent else {
            continue;
        };
        if indent <= ti {
            continue;
        }
        match vdev_indent {
            None => {
                vdev_indent = Some(indent);
                if token.starts_with("mirror-") || token.bytes().all(|b| b.is_ascii_digit()) {
                    has_mirror = true;
                }
            }
            Some(vi) if indent == vi => {
                bail!(
                    "unsupported multi-vdev ZFS topology for disk-replace (unexpected vdev '{token}')"
                );
            }
            Some(_) => {
                if token.starts_with("replacing-") {
                    has_replacing = true;
                    continue;
                }
                leaves.push(LeafVdevRow {
                    token: token.to_string(),
                    state: state.to_string(),
                });
            }
        }
    }
    Ok((has_mirror, has_replacing, leaves))
}

fn evaluate_mirror_replace_plan<FP, FN>(
    pool_name: &str,
    status_p: &str,
    status_g: &str,
    is_peer_dev: FP,
    is_new_dev: FN,
) -> Result<ZfsReplacePlan>
where
    FP: Fn(&str) -> bool,
    FN: Fn(&str) -> bool,
{
    let (has_mirror_p, has_replacing_p, leaves_p) = parse_leaf_vdev_rows(status_p, pool_name)?;
    let (has_mirror_g, _, leaves_g) = parse_leaf_vdev_rows(status_g, pool_name)?;
    ensure!(
        has_mirror_p && has_mirror_g,
        "pool '{pool_name}' is not a validated mirror topology"
    );
    let peer_online = leaves_p
        .iter()
        .any(|r| r.state == "ONLINE" && is_peer_dev(&r.token));
    ensure!(
        peer_online,
        "surviving peer ZFS partition is not an ONLINE member of pool '{pool_name}'"
    );

    if has_replacing_p && leaves_p.len() == 3 {
        let has_degraded = leaves_p.iter().any(|r| {
            matches!(
                r.state.as_str(),
                "UNAVAIL" | "FAULTED" | "OFFLINE" | "REMOVED"
            )
        });
        let has_new = leaves_p.iter().any(|r| is_new_dev(&r.token));
        ensure!(
            has_degraded && has_new,
            "pool '{pool_name}' replacing topology is not an active replacement of the target disk"
        );
        return Ok(ZfsReplacePlan::AlreadyReplacedReplay);
    }

    ensure!(
        leaves_p.len() == 2 && leaves_g.len() == 2,
        "pool '{pool_name}' mirror expected exactly 2 leaves, found {} (path) / {} (guid)",
        leaves_p.len(),
        leaves_g.len()
    );

    let mut degraded_guids = Vec::new();
    let mut online_non_peer = Vec::new();
    for (p_row, g_row) in leaves_p.iter().zip(leaves_g.iter()) {
        if matches!(
            p_row.state.as_str(),
            "UNAVAIL" | "FAULTED" | "OFFLINE" | "REMOVED"
        ) {
            degraded_guids.push(g_row.token.clone());
        } else if p_row.state == "ONLINE" && !is_peer_dev(&p_row.token) {
            online_non_peer.push(p_row.token.clone());
        }
    }

    if degraded_guids.len() == 1 && online_non_peer.is_empty() {
        return Ok(ZfsReplacePlan::ReplaceDeadLeaf {
            dead_vdev_guid: degraded_guids.remove(0),
        });
    }
    if degraded_guids.is_empty() && online_non_peer.len() == 1 && is_new_dev(&online_non_peer[0]) {
        return Ok(ZfsReplacePlan::AlreadyReplacedReplay);
    }
    bail!(
        "refusing disk-replace on pool '{pool_name}': mirror is not in a replaceable degraded state (degraded={degraded_guids:?}, other_online={online_non_peer:?})"
    )
}

fn prepare_replacement_disk(
    persist_root: &Path,
    boot_identity: &BootIdentity,
    target_member: &DiskLayoutMember,
    peer_dev: &Path,
    new_dev: &Path,
    new_serial: &str,
) -> Result<(PathBuf, PathBuf, Option<PathBuf>, String)> {
    let existing_intent = load_disk_replace_intent(persist_root)?;
    if let Some(intent) = &existing_intent {
        ensure!(
            intent_matches(intent, boot_identity, target_member, new_serial),
            "another disk-replace intent is active (pool={}, role={:?}, serial={}); refusing conflicting replacement",
            intent.pool_name,
            intent.role,
            intent.new_serial
        );
    }

    let blank = is_disk_blank_and_signature_free(new_dev)?;
    let already_matching_replay = if blank {
        false
    } else {
        is_safe_interrupted_replay(
            boot_identity,
            target_member,
            existing_intent.as_ref(),
            new_dev,
            new_serial,
        )?
    };

    ensure!(
        blank || already_matching_replay,
        "refusing to overwrite non-blank foreign disk {} (serial={new_serial})",
        new_dev.display()
    );

    // S4: Persist durable DiskReplaceIntent BEFORE destructive partitioning so
    // an interruption after GPT creation and before ZFS attachment can resume.
    if existing_intent.is_none() {
        persist_disk_replace_intent(
            persist_root,
            &DiskReplaceIntent {
                schema: DISK_REPLACE_INTENT_SCHEMA,
                pool_name: boot_identity.pool_name.clone(),
                pool_guid: boot_identity.pool_guid.clone(),
                role: target_member.role,
                old_serial: target_member.serial.clone(),
                new_serial: new_serial.to_string(),
            },
        )?;
    }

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

/// Verifies `dev` is blank across BOTH the first 1 MiB (MBR, primary GPT,
/// mdraid 1.1/1.2, ZFS L0/L1, filesystems) AND last 1 MiB (backup GPT,
/// ZFS L2/L3, mdraid 0.9/1.0), AND that `wipefs` detects zero signatures (`S2`).
fn is_disk_blank_and_signature_free(dev: &Path) -> Result<bool> {
    if !is_disk_head_and_tail_zeroed(dev)? {
        return Ok(false);
    }
    let sigs = run_cmd_stdout(
        "/usr/bin/wipefs",
        &[
            "--noheadings",
            "--output",
            "OFFSET,TYPE",
            dev.to_string_lossy().as_ref(),
        ],
        "wipefs blankness signature scan",
    )?;
    Ok(sigs.trim().is_empty())
}

fn is_disk_head_and_tail_zeroed(dev: &Path) -> Result<bool> {
    let mut f = File::open(dev).with_context(|| format!("opening {}", dev.display()))?;
    let total_len = f
        .seek(SeekFrom::End(0))
        .with_context(|| format!("seeking end of {}", dev.display()))?;
    ensure!(
        total_len >= MIN_REPLACEMENT_DISK_BYTES,
        "replacement disk {} is too small ({total_len} bytes < {MIN_REPLACEMENT_DISK_BYTES})",
        dev.display()
    );
    let mut buf = vec![0u8; BLANK_EDGE_BYTES];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut buf)?;
    if !buf.iter().all(|&b| b == 0) {
        return Ok(false);
    }
    f.seek(SeekFrom::Start(total_len - BLANK_EDGE_BYTES as u64))?;
    f.read_exact(&mut buf)?;
    Ok(buf.iter().all(|&b| b == 0))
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

fn intent_matches(
    intent: &DiskReplaceIntent,
    boot_identity: &BootIdentity,
    target_member: &DiskLayoutMember,
    new_serial: &str,
) -> bool {
    intent.pool_name == boot_identity.pool_name
        && intent.pool_guid == boot_identity.pool_guid
        && intent.role == target_member.role
        && intent.new_serial == new_serial
}

fn persist_disk_replace_intent(persist_root: &Path, intent: &DiskReplaceIntent) -> Result<()> {
    intent.validate()?;
    let _esp_lock = acquire_esp_lock(LOCK_TIMEOUT)?;
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for disk-replace-intent: {e}"))?;
    write_atomic_durable_under(
        persist_root,
        Path::new(DISK_REPLACE_INTENT_REL_PATH),
        &to_jcs_bytes(intent)?,
        0o644,
    )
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

fn is_safe_interrupted_replay(
    boot_identity: &BootIdentity,
    target_member: &DiskLayoutMember,
    intent: Option<&DiskReplaceIntent>,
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
    if intent.is_some_and(|i| intent_matches(i, boot_identity, target_member, new_serial)) {
        return Ok(true);
    }
    let zfs_part = partition_node_path(new_dev, boot_identity.zfs_part_num);
    if let Ok(new_rdev) = block_rdev(&zfs_part) {
        let status = run_cmd_stdout(
            "/usr/bin/zpool",
            &["status", "-P", &boot_identity.pool_name],
            "zpool status -P",
        )?;
        if let Ok((_, _, leaves)) = parse_leaf_vdev_rows(&status, &boot_identity.pool_name)
            && leaves.iter().any(|r| {
                matches!(r.state.as_str(), "ONLINE" | "DEGRADED")
                    && Path::new(&r.token).is_absolute()
                    && block_rdev(Path::new(&r.token)).ok() == Some(new_rdev)
            })
        {
            return Ok(true);
        }
    }
    Ok(new_serial == target_member.serial)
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
        ensure!(
            auth.trial.is_none(),
            "refusing disk-replace layout commit while a trial boot record is active"
        );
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

    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| anyhow::anyhow!("acquiring authorized.lock to clear disk-replace-intent: {e}"))?;
    clear_disk_replace_intent_locked(persist_root)?;
    Ok(synced_esps)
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
    use std::io::Write;

    #[test]
    fn blank_check_rejects_trailing_backup_gpt_or_zfs_label_even_when_head_zeroed() {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let img = base.join(format!("s2-blank-{}.raw", std::process::id()));
        let _ = fs::remove_file(&img);
        {
            let f = File::create(&img).unwrap();
            f.set_len(MIN_REPLACEMENT_DISK_BYTES).unwrap();
        }
        assert!(is_disk_head_and_tail_zeroed(&img).unwrap());

        // Write non-zero bytes in trailing 256 KiB (simulating backup GPT / ZFS L2 label)
        // while keeping the entire first 1 MiB zeroed -> MUST be rejected!
        {
            let mut f = fs::OpenOptions::new().write(true).open(&img).unwrap();
            f.seek(SeekFrom::Start(MIN_REPLACEMENT_DISK_BYTES - 256 * 1024))
                .unwrap();
            f.write_all(b"EFI PART").unwrap();
        }
        assert!(!is_disk_head_and_tail_zeroed(&img).unwrap());
        let _ = fs::remove_file(&img);
    }

    #[test]
    fn mirror_topology_validator_rejects_healthy_mirror_and_wrong_peer_and_plans_replace() {
        let degraded_p = "\
  pool: rpool
 state: DEGRADED
config:

        NAME                                          STATE     READ WRITE CKSUM
        rpool                                         DEGRADED     0     0     0
          mirror-0                                    DEGRADED     0     0     0
            11223344556677889900                      UNAVAIL      0     0     0  was /dev/vdb4
            /dev/vda4                                 ONLINE       0     0     0
";
        let degraded_g = "\
  pool: rpool
 state: DEGRADED
config:

        NAME                                          STATE     READ WRITE CKSUM
        rpool                                         DEGRADED     0     0     0
          99887766554433221100                        DEGRADED     0     0     0
            11223344556677889900                      UNAVAIL      0     0     0  was /dev/vdb4
            55667788990011223344                      ONLINE       0     0     0
";
        // Valid degraded mirror with matching peer -> ReplaceDeadLeaf.
        let plan = evaluate_mirror_replace_plan(
            "rpool",
            degraded_p,
            degraded_g,
            |t| t == "/dev/vda4",
            |_| false,
        )
        .unwrap();
        assert_eq!(
            plan,
            ZfsReplacePlan::ReplaceDeadLeaf {
                dead_vdev_guid: "11223344556677889900".into()
            }
        );

        // Wrong surviving peer -> REJECTED!
        assert!(
            evaluate_mirror_replace_plan(
                "rpool",
                degraded_p,
                degraded_g,
                |t| t == "/dev/vdc4",
                |_| false,
            )
            .is_err()
        );

        // Healthy 2-way ONLINE mirror where second disk is NOT the replacement -> REJECTED!
        let healthy = "\
  pool: rpool
 state: ONLINE
config:

        NAME        STATE     READ WRITE CKSUM
        rpool       ONLINE       0     0     0
          mirror-0  ONLINE       0     0     0
            /dev/vda4 ONLINE     0     0     0
            /dev/vdb4 ONLINE     0     0     0
";
        assert!(
            evaluate_mirror_replace_plan(
                "rpool",
                healthy,
                healthy,
                |t| t == "/dev/vda4",
                |t| t == "/dev/vdc4",
            )
            .is_err()
        );

        // Already-replaced replay where second ONLINE leaf IS new_zfs_part -> AlreadyReplacedReplay.
        assert_eq!(
            evaluate_mirror_replace_plan(
                "rpool",
                healthy,
                healthy,
                |t| t == "/dev/vda4",
                |t| t == "/dev/vdb4",
            )
            .unwrap(),
            ZfsReplacePlan::AlreadyReplacedReplay
        );

        assert!(!is_mdraid1_healthy_two_disk(
            "State : clean, degraded, recovering\nActive Devices : 1\nWorking Devices : 2\nFailed Devices : 0\n"
        ));
        assert!(is_mdraid1_healthy_two_disk(
            "State : clean\nActive Devices : 2\nWorking Devices : 2\nFailed Devices : 0\n"
        ));
    }

    #[test]
    fn mirror_topology_validator_resumes_mid_resilver_replacing_vdev() {
        let mid_resilver = "\
  pool: rpool
 state: DEGRADED
config:

        NAME                                          STATE     READ WRITE CKSUM
        rpool                                         DEGRADED     0     0     0
          mirror-0                                    DEGRADED     0     0     0
            /dev/vda4                                 ONLINE       0     0     0
            replacing-1                               DEGRADED     0     0     0
              11223344556677889900                    UNAVAIL      0     0     0
              /dev/vdb4                               ONLINE       0     0     0  (resilvering)
";
        assert_eq!(
            evaluate_mirror_replace_plan(
                "rpool",
                mid_resilver,
                mid_resilver,
                |t| t == "/dev/vda4",
                |t| t == "/dev/vdb4",
            )
            .unwrap(),
            ZfsReplacePlan::AlreadyReplacedReplay
        );
    }

    #[test]
    fn intent_matching_validates_pool_guid_role_and_new_serial() {
        let id = BootIdentity {
            schema: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            host_id: "654b177f".into(),
            pool_name: "rpool".into(),
            pool_guid: "123456".into(),
            root_dataset_guid: "234567".into(),
            blank_snapshot_guid: "345678".into(),
            store_backend: StoreBackend::Zvol,
            store_fs_uuid: "01234567-89ab-cdef-0123-456789abcdef".into(),
            mdraid_uuid: None,
            esp_part_num: 2,
            raid_part_num: None,
            zfs_part_num: 3,
            initial_member_serials: vec!["a".into(), "b".into()],
            pool_compatibility: "openzfs-2.2-linux".into(),
            pinned_profile_feature_guids: std::collections::BTreeSet::new(),
            arc_max_bytes: 268_435_456,
            extra_datasets: Vec::new(),
            watchdog: loam_core::disk::WatchdogSpec {
                driver: "i6300esb".into(),
                identity: "i6300ESB timer".into(),
                initrd_timeout_secs: 60,
                runtime_timeout_secs: 30,
                trial_settle_secs: 30,
            },
        };
        let member = DiskLayoutMember {
            role: DiskRole::Primary,
            serial: "loam-disk-a".into(),
            esp_part_num: 2,
            raid_part_num: None,
            zfs_part_num: 3,
            esp_mount: "/boot".into(),
            esp_label: "LOAM-ESP-A".into(),
            esp_fat_uuid: "1234-5678".into(),
        };
        let good = DiskReplaceIntent {
            schema: DISK_REPLACE_INTENT_SCHEMA,
            pool_name: "rpool".into(),
            pool_guid: "123456".into(),
            role: DiskRole::Primary,
            old_serial: "loam-disk-a".into(),
            new_serial: "loam-disk-a2".into(),
        };
        assert!(intent_matches(&good, &id, &member, "loam-disk-a2"));
        assert!(!intent_matches(&good, &id, &member, "loam-disk-a3"));
        let mut wrong_role = good.clone();
        wrong_role.role = DiskRole::Fallback;
        assert!(!intent_matches(&wrong_role, &id, &member, "loam-disk-a2"));
    }
}
