//! Pure topology, blankness, capacity, and durable-intent admission checks for
//! `loam-boot disk-replace` (`M3_SPEC.md` §8 `M3-E6`, `S2`/`S3`/`S4`/`R2-1`/`R2-2`).

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_trial::DiskReplaceIntent;
use loam_core::disk::{BootIdentity, DiskLayoutMember};
use loam_core::disk_ops::{
    GPT_GUID_BF00_ZFS, GPT_GUID_EF00_ESP, GPT_GUID_FD00_RAID, partition_node_path,
    probe_block_devs_by_serial_under, read_gpt_partition_type_guid, run_cmd_stdout,
};

const BLANK_EDGE_BYTES: usize = 1024 * 1024;
pub(crate) const MIN_REPLACEMENT_DISK_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ZfsReplacePlan {
    ReplaceDeadLeaf { dead_vdev_guid: String },
    AlreadyReplacedReplay,
}

#[derive(Debug, Clone)]
pub(crate) struct LeafVdevRow {
    pub(crate) token: String,
    pub(crate) state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DiskReplaceAdmission {
    /// Fresh replacement of a blank, sufficiently large disk (either no prior
    /// intent existed, or an abandoned intent whose previous target disk was
    /// removed while the layout stayed on `old_serial` is safely superseded).
    Fresh {
        zfs_plan: ZfsReplacePlan,
        old_serial_for_intent: String,
    },
    /// Validated replay bound strictly to an active matching `DiskReplaceIntent`.
    InterruptedReplay {
        zfs_plan: ZfsReplacePlan,
        gpt_already_matches: bool,
    },
}

/// Computes the exact minimum byte capacity required on a replacement disk to
/// host `bios_mib`, `esp_mib`, optional `raid_kib`, a ZFS partition at least as
/// large as `peer_zfs_bytes`, plus 1 MiB primary GPT alignment and 33-sector
/// backup GPT table (`R2-2`).
pub(crate) fn required_replacement_disk_bytes(
    bios_mib: u32,
    esp_mib: u32,
    raid_kib: Option<u64>,
    peer_zfs_bytes: u64,
) -> u64 {
    let mib = 1024u64 * 1024;
    let mut cursor = mib;
    cursor = cursor.saturating_add(u64::from(bios_mib).saturating_mul(mib));
    cursor = cursor.saturating_add(u64::from(esp_mib).saturating_mul(mib));
    if let Some(rk) = raid_kib {
        cursor = cursor.saturating_add(rk.saturating_mul(1024));
        cursor = cursor.div_ceil(mib).saturating_mul(mib);
    }
    cursor
        .saturating_add(peer_zfs_bytes)
        .saturating_add(33 * 512)
}

pub(crate) fn read_disk_total_bytes(dev: &Path) -> Result<u64> {
    let mut f = File::open(dev).with_context(|| format!("opening {}", dev.display()))?;
    f.seek(SeekFrom::End(0))
        .with_context(|| format!("seeking end of {}", dev.display()))
}

/// Binds an active `DiskReplaceIntent` strictly to pool name, pool GUID, role,
/// replacement serial, AND current `disk-layout.json` member serial: the layout
/// MUST still carry `intent.old_serial` (pre-layout-commit interruption) OR
/// already carry `intent.new_serial` (post-layout-commit interruption, `S4`).
pub(crate) fn intent_matches(
    intent: &DiskReplaceIntent,
    boot_identity: &BootIdentity,
    target_member: &DiskLayoutMember,
    new_serial: &str,
) -> bool {
    intent.pool_name == boot_identity.pool_name
        && intent.pool_guid == boot_identity.pool_guid
        && intent.role == target_member.role
        && intent.new_serial == new_serial
        && (target_member.serial == intent.old_serial || target_member.serial == intent.new_serial)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_disk_replace_admission(
    boot_identity: &BootIdentity,
    target_member: &DiskLayoutMember,
    existing_intent: Option<&DiskReplaceIntent>,
    new_serial: &str,
    new_disk_bytes: u64,
    required_bytes: u64,
    is_blank: bool,
    gpt_matches: bool,
    old_disk_attached: bool,
    prior_intent_disk_attached: bool,
    zfs_plan: ZfsReplacePlan,
) -> Result<DiskReplaceAdmission> {
    if let Some(intent) = existing_intent {
        if intent_matches(intent, boot_identity, target_member, new_serial) {
            let layout_already_updated = target_member.serial == intent.new_serial;
            if !layout_already_updated {
                ensure!(
                    !old_disk_attached,
                    "refusing disk-replace replay: old {} disk (serial={}) is still attached",
                    target_member.esp_mount,
                    intent.old_serial
                );
            } else {
                // Layout was already committed to `new_serial`: the mirror MUST
                // already contain the replacement leaf (no fresh destructive replace).
                ensure!(
                    zfs_plan == ZfsReplacePlan::AlreadyReplacedReplay,
                    "refusing post-layout-commit replay: pool '{}' does not show replacement disk '{}' as active/resilvering member",
                    boot_identity.pool_name,
                    new_serial
                );
            }
            if !gpt_matches {
                ensure!(
                    is_blank && !layout_already_updated,
                    "refusing replay on non-blank disk '{new_serial}' whose GPT layout does not match expected replacement partitions"
                );
                ensure!(
                    new_disk_bytes >= required_bytes,
                    "replacement disk '{new_serial}' capacity {new_disk_bytes} bytes < required {required_bytes} bytes"
                );
            }
            return Ok(DiskReplaceAdmission::InterruptedReplay {
                zfs_plan,
                gpt_already_matches: gpt_matches,
            });
        }

        // R2-2: Allow safe recovery from a stale/failed intent ONLY when it was
        // for the SAME pool + role, disk-layout.json is STILL on `old_serial`,
        // the previously reserved replacement disk is no longer attached, AND
        // the mirror is still degraded on the original dead leaf.
        let same_pool_and_role = intent.pool_name == boot_identity.pool_name
            && intent.pool_guid == boot_identity.pool_guid
            && intent.role == target_member.role
            && target_member.serial == intent.old_serial;
        ensure!(
            same_pool_and_role
                && !prior_intent_disk_attached
                && matches!(zfs_plan, ZfsReplacePlan::ReplaceDeadLeaf { .. }),
            "another disk-replace intent is active (pool={}, role={:?}, old_serial={}, new_serial={}); detach failed replacement disk or resume it before replacing with '{new_serial}'",
            intent.pool_name,
            intent.role,
            intent.old_serial,
            intent.new_serial
        );
    }

    // Fresh replacement (no matching intent): NEVER allow same-serial replay or
    // healthy-mirror replacement without a durable matching intent (`S3`/`S4`).
    ensure!(
        new_serial != target_member.serial,
        "refusing fresh disk-replace with existing member serial '{new_serial}' without matching durable disk-replace intent"
    );
    ensure!(
        !old_disk_attached,
        "refusing disk-replace: old {} disk (serial={}) is still attached",
        target_member.esp_mount,
        target_member.serial
    );
    ensure!(
        matches!(zfs_plan, ZfsReplacePlan::ReplaceDeadLeaf { .. }),
        "refusing fresh disk-replace: pool '{}' is not in a degraded replaceable 2-way mirror state",
        boot_identity.pool_name
    );
    ensure!(
        new_disk_bytes >= required_bytes,
        "replacement disk '{new_serial}' capacity {new_disk_bytes} bytes < required {required_bytes} bytes"
    );
    ensure!(
        is_blank,
        "refusing to overwrite non-blank foreign disk (serial={new_serial})"
    );

    Ok(DiskReplaceAdmission::Fresh {
        zfs_plan,
        old_serial_for_intent: target_member.serial.clone(),
    })
}

pub(crate) fn validate_mirror_topology_for_replace(
    boot_identity: &BootIdentity,
    peer_zfs_part: &Path,
    new_zfs_part: &Path,
) -> Result<ZfsReplacePlan> {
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

pub(crate) fn block_rdev(dev: &Path) -> Result<u64> {
    let meta = fs::metadata(dev).with_context(|| format!("stat block device {}", dev.display()))?;
    Ok(meta.rdev())
}

pub(crate) fn parse_leaf_vdev_rows(
    status: &str,
    pool_name: &str,
) -> Result<(bool, bool, Vec<LeafVdevRow>)> {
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

pub(crate) fn evaluate_mirror_replace_plan<FP, FN>(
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

/// Verifies `dev` is blank across BOTH the first 1 MiB and last 1 MiB AND that
/// `wipefs` detects zero signatures (`S2`).
pub(crate) fn is_disk_blank_and_signature_free(dev: &Path) -> Result<bool> {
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

pub(crate) fn is_disk_head_and_tail_zeroed(dev: &Path) -> Result<bool> {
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

pub(crate) fn disk_gpt_matches_layout(boot_identity: &BootIdentity, dev: &Path) -> bool {
    let lba_size = read_logical_block_size(dev);
    let esp_ok = read_gpt_partition_type_guid(dev, boot_identity.esp_part_num, lba_size)
        .ok()
        .flatten()
        == Some(GPT_GUID_EF00_ESP);
    let zfs_ok = read_gpt_partition_type_guid(dev, boot_identity.zfs_part_num, lba_size)
        .ok()
        .flatten()
        == Some(GPT_GUID_BF00_ZFS);
    let raid_ok = match boot_identity.raid_part_num {
        Some(rn) => {
            read_gpt_partition_type_guid(dev, rn, lba_size)
                .ok()
                .flatten()
                == Some(GPT_GUID_FD00_RAID)
        }
        None => true,
    };
    esp_ok && zfs_ok && raid_ok
}

/// Distinguishes confirmed absence (`Ok(false)`) and unique attachment
/// (`Ok(true)`) from ambiguous duplicate serials or `/sys/block` read failures
/// (`Err`, failing closed so ambiguity can never masquerade as absence, `R2-2`).
pub(crate) fn serial_is_attached(serial: &str) -> Result<bool> {
    serial_is_attached_under(Path::new("/sys/block"), serial)
}

fn serial_is_attached_under(sys_block_root: &Path, serial: &str) -> Result<bool> {
    let found = probe_block_devs_by_serial_under(sys_block_root, serial)?;
    match found.len() {
        0 => Ok(false),
        1 => Ok(true),
        _ => bail!("ambiguous block devices matching serial '{serial}': {found:?}"),
    }
}

pub(crate) fn read_logical_block_size(disk_dev: &Path) -> u64 {
    let Some(name) = disk_dev.file_name().and_then(|s| s.to_str()) else {
        return 512;
    };
    fs::read_to_string(format!("/sys/block/{name}/queue/logical_block_size"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(512)
}

pub(crate) fn read_partition_size_sectors(disk_dev: &Path, part_num: u32) -> Result<u64> {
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

pub(crate) fn read_partition_size_kib(disk_dev: &Path, part_num: u32) -> Result<u64> {
    Ok(read_partition_size_sectors(disk_dev, part_num)?.div_ceil(2))
}

pub(crate) fn read_partition_size_mib(disk_dev: &Path, part_num: u32) -> Result<u32> {
    Ok((read_partition_size_sectors(disk_dev, part_num)? / 2048).max(1) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::boot_trial::DISK_REPLACE_INTENT_SCHEMA;
    use loam_core::disk::{DiskRole, StoreBackend};
    use std::collections::BTreeSet;
    use std::io::Write;
    use std::path::PathBuf;

    fn sample_identity() -> BootIdentity {
        BootIdentity {
            schema: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            host_id: "654b177f".into(),
            pool_name: "rpool".into(),
            pool_guid: "123456".into(),
            root_dataset_guid: "234567".into(),
            blank_snapshot_guid: "345678".into(),
            store_backend: StoreBackend::Mdraid1,
            store_fs_uuid: "01234567-89ab-cdef-0123-456789abcdef".into(),
            mdraid_uuid: Some("11111111:22222222:33333333:44444444".into()),
            esp_part_num: 2,
            raid_part_num: Some(3),
            zfs_part_num: 4,
            initial_member_serials: vec!["loam-disk-a".into(), "loam-disk-b".into()],
            pool_compatibility: "openzfs-2.2-linux".into(),
            pinned_profile_feature_guids: BTreeSet::new(),
            arc_max_bytes: 268_435_456,
            extra_datasets: Vec::new(),
            watchdog: loam_core::disk::WatchdogSpec {
                driver: "i6300esb".into(),
                identity: "i6300ESB timer".into(),
                initrd_timeout_secs: 60,
                runtime_timeout_secs: 30,
                trial_settle_secs: 30,
            },
        }
    }

    fn sample_member(serial: &str) -> DiskLayoutMember {
        DiskLayoutMember {
            role: DiskRole::Primary,
            serial: serial.into(),
            esp_part_num: 2,
            raid_part_num: Some(3),
            zfs_part_num: 4,
            esp_mount: "/boot".into(),
            esp_label: "LOAM-ESP-A".into(),
            esp_fat_uuid: "1234-5678".into(),
        }
    }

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
    fn mirror_topology_validator_rejects_healthy_mirror_and_plans_replace_and_mid_resilver() {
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
        assert_eq!(
            evaluate_mirror_replace_plan(
                "rpool",
                degraded_p,
                degraded_g,
                |t| t == "/dev/vda4",
                |_| false,
            )
            .unwrap(),
            ZfsReplacePlan::ReplaceDeadLeaf {
                dead_vdev_guid: "11223344556677889900".into()
            }
        );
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

        // R3-2: Healthy 2-way ONLINE mirror where second disk is NOT replacement -> REJECTED!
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

        // R3-2: Already-replaced ONLINE mirror where second leaf IS new_zfs_part -> AlreadyReplacedReplay.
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
    fn admission_enforces_intent_old_serial_capacity_and_dead_intent_recovery() {
        let id = sample_identity();
        let member_old = sample_member("loam-disk-a");
        let member_new = sample_member("loam-disk-a2");
        let dead = ZfsReplacePlan::ReplaceDeadLeaf {
            dead_vdev_guid: "112233".into(),
        };
        let ten_gib = 10u64 * 1024 * 1024 * 1024;
        let req = required_replacement_disk_bytes(
            1,
            512,
            Some(4096 * 1024),
            ten_gib - 4610 * 1024 * 1024 - 33 * 512,
        );
        assert_eq!(req, ten_gib);

        // S3: Healthy mirror with same serial and NO intent MUST be rejected!
        assert!(
            evaluate_disk_replace_admission(
                &id,
                &member_old,
                None,
                "loam-disk-a",
                ten_gib,
                req,
                false,
                true,
                true,
                false,
                ZfsReplacePlan::AlreadyReplacedReplay,
            )
            .is_err()
        );

        // R2-2: Undersized blank disk MUST be rejected BEFORE reserving intent!
        assert!(
            evaluate_disk_replace_admission(
                &id,
                &member_old,
                None,
                "loam-disk-a2",
                ten_gib - 1024 * 1024,
                req,
                true,
                false,
                false,
                false,
                dead.clone(),
            )
            .is_err()
        );

        // S4: intent_matches enforces old_serial binding when layout != new_serial.
        let wrong_old = DiskReplaceIntent {
            schema: DISK_REPLACE_INTENT_SCHEMA,
            pool_name: "rpool".into(),
            pool_guid: "123456".into(),
            role: DiskRole::Primary,
            old_serial: "loam-disk-other".into(),
            new_serial: "loam-disk-a2".into(),
        };
        assert!(!intent_matches(
            &wrong_old,
            &id,
            &member_old,
            "loam-disk-a2"
        ));

        let good_intent = DiskReplaceIntent {
            schema: DISK_REPLACE_INTENT_SCHEMA,
            pool_name: "rpool".into(),
            pool_guid: "123456".into(),
            role: DiskRole::Primary,
            old_serial: "loam-disk-a".into(),
            new_serial: "loam-disk-a2".into(),
        };
        assert!(intent_matches(
            &good_intent,
            &id,
            &member_old,
            "loam-disk-a2"
        ));
        assert!(intent_matches(
            &good_intent,
            &id,
            &member_new,
            "loam-disk-a2"
        ));
        // R3-2: Explicit wrong-new-serial and wrong-role rejection assertions.
        assert!(!intent_matches(
            &good_intent,
            &id,
            &member_old,
            "loam-disk-a3"
        ));
        let mut wrong_role = good_intent;
        wrong_role.role = DiskRole::Fallback;
        assert!(!intent_matches(
            &wrong_role,
            &id,
            &member_old,
            "loam-disk-a2"
        ));
    }

    #[test]
    fn serial_attachment_check_distinguishes_absent_unique_and_ambiguous_duplicates() {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        let sys_block = base.join(format!("r2-2-sys-block-{}", std::process::id()));
        let _ = fs::remove_dir_all(&sys_block);
        fs::create_dir_all(sys_block.join("vda")).unwrap();
        fs::write(sys_block.join("vda/serial"), "loam-disk-a2\n").unwrap();

        assert!(!serial_is_attached_under(&sys_block, "loam-disk-missing").unwrap());
        assert!(serial_is_attached_under(&sys_block, "loam-disk-a2").unwrap());

        // Duplicate matching serials MUST return Err (never Ok(false) confirmed absence!).
        fs::create_dir_all(sys_block.join("vdb")).unwrap();
        fs::write(sys_block.join("vdb/serial"), "loam-disk-a2\n").unwrap();
        let err = serial_is_attached_under(&sys_block, "loam-disk-a2")
            .expect_err("duplicate serials must fail closed");
        assert!(format!("{err:#}").contains("ambiguous block devices"));

        // Missing /sys/block directory MUST fail closed (never Ok(false)).
        assert!(serial_is_attached_under(&sys_block.join("nonexistent"), "loam-disk-a2").is_err());

        // R2-2: Unreadable per-device serial attribute (non-NotFound error, e.g. EISDIR)
        // MUST fail closed instead of returning Ok(false) confirmed absence.
        let unreadable_root = base.join(format!("r2-2-unreadable-{}", std::process::id()));
        let _ = fs::remove_dir_all(&unreadable_root);
        fs::create_dir_all(unreadable_root.join("vdc/serial")).unwrap();
        let err = serial_is_attached_under(&unreadable_root, "loam-disk-a2")
            .expect_err("non-NotFound serial read error must fail closed");
        assert!(format!("{err:#}").contains("reading block device serial"));

        let _ = fs::remove_dir_all(&unreadable_root);
        let _ = fs::remove_dir_all(&sys_block);
    }

    #[test]
    fn admission_handles_interrupted_replay_and_dead_intent_recovery() {
        let id = sample_identity();
        let member_old = sample_member("loam-disk-a");
        let dead = ZfsReplacePlan::ReplaceDeadLeaf {
            dead_vdev_guid: "112233".into(),
        };
        let ten_gib = 10u64 * 1024 * 1024 * 1024;
        let req = ten_gib;
        let good_intent = DiskReplaceIntent {
            schema: DISK_REPLACE_INTENT_SCHEMA,
            pool_name: "rpool".into(),
            pool_guid: "123456".into(),
            role: DiskRole::Primary,
            old_serial: "loam-disk-a".into(),
            new_serial: "loam-disk-a2".into(),
        };

        // S4: Post-GPT pre-ZFS interrupted replay succeeds ONLY with matching intent.
        assert_eq!(
            evaluate_disk_replace_admission(
                &id,
                &member_old,
                Some(&good_intent),
                "loam-disk-a2",
                ten_gib,
                req,
                false,
                true,
                false,
                true,
                dead.clone(),
            )
            .unwrap(),
            DiskReplaceAdmission::InterruptedReplay {
                zfs_plan: dead.clone(),
                gpt_already_matches: true,
            }
        );

        // R2-2: Conflicting active intent fails while prior disk is still attached,
        // and recovers cleanly once the failed replacement disk is detached.
        assert!(
            evaluate_disk_replace_admission(
                &id,
                &member_old,
                Some(&good_intent),
                "loam-disk-a3",
                ten_gib,
                req,
                true,
                false,
                false,
                true,
                dead.clone(),
            )
            .is_err()
        );
        assert_eq!(
            evaluate_disk_replace_admission(
                &id,
                &member_old,
                Some(&good_intent),
                "loam-disk-a3",
                ten_gib,
                req,
                true,
                false,
                false,
                false,
                dead.clone(),
            )
            .unwrap(),
            DiskReplaceAdmission::Fresh {
                zfs_plan: dead,
                old_serial_for_intent: "loam-disk-a".into(),
            }
        );
    }
}
