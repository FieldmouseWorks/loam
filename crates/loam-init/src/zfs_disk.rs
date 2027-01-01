//! Pure-Rust GPT/ext4/FAT32 header verification, ZFS pool/ZVOL/mdraid1
//! discovery helpers, and suite-gated M3 cold-boot smoke probe (`M3_SPEC.md`
//! §5.1).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::disk::BootIdentity;
use loam_core::manifests::TrustedInitrdProbe;
use loam_core::seed::sha256_hex;

use crate::sys;

pub(crate) const MDRAID_DEV: &str = "/dev/md/loam-seed-store";
const MIRROR_SETTLE_GRACE: Duration = Duration::from_secs(2);

/// Mixed-endian GPT Partition Type GUID bytes.
/// - `BF00` Solaris Root (`6A85CF4D-1DD2-11B2-99A6-080020736631`, written by `sgdisk -t N:BF00`).
/// - `FD00` Linux RAID (`A19D880F-05FC-4D3B-A006-743F0F84911E`, written by `sgdisk -t N:FD00`).
/// - `EF00` EFI System (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`, written by `sgdisk -t N:EF00`).
pub(crate) const GPT_GUID_BF00_ZFS: [u8; 16] = [
    0x4D, 0xCF, 0x85, 0x6A, 0xD2, 0x1D, 0xB2, 0x11, 0x99, 0xA6, 0x08, 0x00, 0x20, 0x73, 0x66, 0x31,
];
pub(crate) const GPT_GUID_FD00_RAID: [u8; 16] = [
    0x0F, 0x88, 0x9D, 0xA1, 0xFC, 0x05, 0x3B, 0x4D, 0xA0, 0x06, 0x74, 0x3F, 0x0F, 0x84, 0x91, 0x1E,
];
pub(crate) const GPT_GUID_EF00_ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemberDiscoveryState {
    /// Target pool / RAID identity not yet observed on any scanned partition
    /// (foreign disks alone stay `NotFound` and never start degraded grace).
    NotFound,
    /// Target pool / RAID identity observed with fewer than expected members
    /// (or ZFS `DEGRADED`); wait out `MIRROR_SETTLE_GRACE` before accepting.
    Partial,
    /// Target pool / RAID identity is complete (`ONLINE` / all expected members).
    Complete,
}

fn wait_for_identified_members<F>(
    timeout: Duration,
    settle_grace: Duration,
    poll_interval: Duration,
    mut probe: F,
) -> Result<Vec<PathBuf>>
where
    F: FnMut() -> Result<(MemberDiscoveryState, Vec<PathBuf>)>,
{
    let deadline = Instant::now() + timeout;
    let mut first_partial: Option<Instant> = None;
    loop {
        let (state, found) = probe()?;
        match state {
            MemberDiscoveryState::Complete => return Ok(found),
            MemberDiscoveryState::Partial => {
                let since = *first_partial.get_or_insert_with(Instant::now);
                if since.elapsed() >= settle_grace || Instant::now() >= deadline {
                    return Ok(found);
                }
            }
            MemberDiscoveryState::NotFound => {
                if Instant::now() >= deadline {
                    return Ok(Vec::new());
                }
            }
        }
        thread::sleep(poll_interval);
    }
}

/// Parses read-only `zpool import -d <import_dir>` discovery output for an
/// exact `pool_guid` match, distinguishing `NotFound` (only foreign pools),
/// `Partial` (`DEGRADED` / incomplete mirror), and `Complete` (`ONLINE`).
fn parse_zpool_import_probe_state(stdout: &str, expected_pool_guid: &str) -> MemberDiscoveryState {
    let mut cur_id: Option<&str> = None;
    let mut cur_state: Option<&str> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("pool:") {
            cur_id = None;
            cur_state = None;
        } else if let Some(rest) = trimmed.strip_prefix("id:") {
            cur_id = Some(rest.trim());
        } else if let Some(rest) = trimmed.strip_prefix("state:") {
            cur_state = Some(rest.trim());
        }
        if cur_id == Some(expected_pool_guid)
            && let Some(st) = cur_state
        {
            return if st == "ONLINE" {
                MemberDiscoveryState::Complete
            } else {
                MemberDiscoveryState::Partial
            };
        }
    }
    MemberDiscoveryState::NotFound
}

fn probe_zpool_guid_state(import_dir: &Path, pool_guid: &str) -> MemberDiscoveryState {
    let import_dir_s = import_dir.to_string_lossy();
    let Ok(out) = Command::new("/usr/bin/zpool")
        .args(["import", "-d", &import_dir_s])
        .output()
    else {
        return MemberDiscoveryState::NotFound;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_zpool_import_probe_state(&stdout, pool_guid)
}

/// Refreshes private `import_dir` with symlinks matching the currently visible
/// validated GPT `BF00` partition nodes at `zfs_part_num`.
pub(crate) fn sync_staged_import_devs(
    zfs_part_num: u32,
    import_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let found = scan_gpt_partitions_by_guid(zfs_part_num, &GPT_GUID_BF00_ZFS);
    let mut expected_names = BTreeSet::new();
    for dev in &found {
        if let Some(fname) = dev.file_name() {
            let name = fname.to_string_lossy().into_owned();
            expected_names.insert(name.clone());
            let link = import_dir.join(&name);
            if fs::symlink_metadata(&link).is_err() {
                symlink(dev, &link)?;
            }
        }
    }
    if let Ok(entries) = fs::read_dir(import_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !expected_names.contains(&name) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    Ok(found)
}

/// Scans `/sys/block/{vd*,nvme*,sd*}` for validated GPT `BF00` partition nodes
/// at `zfs_part_num`, staging them into private `import_dir` and probing ZFS
/// pool identity (`pool_guid`) so foreign BF00 disks never bypass the mirror
/// settle grace window before the target pool's members enumerate.
pub(crate) fn discover_and_stage_bf00_members(
    zfs_part_num: u32,
    pool_guid: &str,
    import_dir: &Path,
    timeout: Duration,
) -> Result<Vec<PathBuf>> {
    let _ = fs::remove_dir_all(import_dir);
    fs::create_dir_all(import_dir)?;
    fs::set_permissions(import_dir, fs::Permissions::from_mode(0o700))?;

    wait_for_identified_members(
        timeout,
        MIRROR_SETTLE_GRACE,
        Duration::from_millis(50),
        || {
            let found = sync_staged_import_devs(zfs_part_num, import_dir)?;
            if found.is_empty() {
                return Ok((MemberDiscoveryState::NotFound, found));
            }
            let state = probe_zpool_guid_state(import_dir, pool_guid);
            Ok((state, found))
        },
    )
}

/// Imports a ZFS pool strictly by 64-bit `pool_guid` from `import_dir` (never
/// `-f`), refreshing `import_dir` across bounded retries so staggered or
/// foreign-disk-first enumeration still discovers the target pool, and verifies
/// `zpool get -Hp -o value guid <pool_name> == pool_guid`.
pub(crate) fn import_and_verify_pool_by_guid(
    pool_name: &str,
    pool_guid: &str,
    zfs_part_num: u32,
    import_dir: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let import_dir_s = import_dir.to_string_lossy();
    loop {
        let _ = sync_staged_import_devs(zfs_part_num, import_dir);
        let out = Command::new("/usr/bin/zpool")
            .args([
                "import",
                "-N",
                "-o",
                "cachefile=none",
                "-d",
                &import_dir_s,
                pool_guid,
            ])
            .output()
            .context("spawning zpool import by guid")?;
        if out.status.success() {
            break;
        }
        if Instant::now() >= deadline {
            bail!(
                "zpool import {pool_guid} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        thread::sleep(Duration::from_millis(100));
    }

    // Query strictly by expected pool NAME (not numeric GUID!) and assert exact GUID match.
    let actual_guid = run_cmd_stdout(
        "/usr/bin/zpool",
        &["get", "-Hp", "-o", "value", "guid", pool_name],
        "zpool get guid by pool_name",
    )?;
    ensure!(
        actual_guid.trim() == pool_guid,
        "imported pool '{pool_name}' guid '{}' != pinned '{pool_guid}'",
        actual_guid.trim()
    );
    Ok(())
}

pub(crate) fn discover_zvol_device(expected_zvol: &str, timeout: Duration) -> Result<PathBuf> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir("/dev") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with("zd") || name.contains('p') {
                    continue;
                }
                let dev = entry.path();
                if let Ok(out) = Command::new("/usr/lib/udev/zvol_id").arg(&dev).output()
                    && out.status.success()
                    && String::from_utf8_lossy(&out.stdout).trim() == expected_zvol
                {
                    return Ok(dev);
                }
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    bail!("timed out waiting for ZVOL matching '{expected_zvol}'");
}

fn mdadm_examine_matches_uuid(stdout: &str, expected_uuid: &str) -> bool {
    let norm = |s: &str| {
        s.chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let want = norm(expected_uuid);
    if want.is_empty() {
        return false;
    }
    for token in stdout.split_whitespace() {
        if let Some(val) = token
            .strip_prefix("UUID=")
            .or_else(|| token.strip_prefix("uuid="))
            && norm(val) == want
        {
            return true;
        }
    }
    false
}

fn filter_mdraid_members_by_uuid(candidates: &[PathBuf], md_uuid: &str) -> Vec<PathBuf> {
    let mut matched = Vec::new();
    for dev in candidates {
        if let Ok(out) = Command::new("/usr/bin/mdadm")
            .args(["--examine", "--brief"])
            .arg(dev)
            .output()
            && out.status.success()
            && mdadm_examine_matches_uuid(&String::from_utf8_lossy(&out.stdout), md_uuid)
        {
            matched.push(dev.clone());
        }
    }
    matched
}

pub(crate) fn assemble_mdraid_store(
    boot_identity: &BootIdentity,
    timeout: Duration,
) -> Result<PathBuf> {
    let raid_part_num = boot_identity
        .raid_part_num
        .context("boot_identity missing raid_part_num for mdraid1")?;
    let md_uuid = boot_identity
        .mdraid_uuid
        .as_deref()
        .context("boot_identity missing mdraid_uuid for mdraid1")?;
    let expected_members = boot_identity.initial_member_serials.len().max(1);
    let deadline = Instant::now() + timeout;
    let mut devs = wait_for_identified_members(
        timeout,
        MIRROR_SETTLE_GRACE,
        Duration::from_millis(50),
        || {
            let candidates = scan_gpt_partitions_by_guid(raid_part_num, &GPT_GUID_FD00_RAID);
            let matched = filter_mdraid_members_by_uuid(&candidates, md_uuid);
            let state = if matched.len() >= expected_members {
                MemberDiscoveryState::Complete
            } else if !matched.is_empty() {
                MemberDiscoveryState::Partial
            } else {
                MemberDiscoveryState::NotFound
            };
            Ok((state, matched))
        },
    )?;
    ensure!(
        !devs.is_empty(),
        "no validated FD00 RAID1 partitions matching uuid '{md_uuid}' found"
    );
    fs::create_dir_all("/dev/md")?;

    loop {
        let mut args = vec![
            "--assemble".to_string(),
            format!("--uuid={md_uuid}"),
            "--run".to_string(),
            MDRAID_DEV.to_string(),
        ];
        for d in &devs {
            args.push(d.to_string_lossy().into_owned());
        }
        let out = Command::new("/usr/bin/mdadm")
            .args(&args)
            .output()
            .context("spawning mdadm --assemble")?;
        if out.status.success() {
            break;
        }
        if Instant::now() >= deadline {
            bail!(
                "mdadm --assemble failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        thread::sleep(Duration::from_millis(100));
        let candidates = scan_gpt_partitions_by_guid(raid_part_num, &GPT_GUID_FD00_RAID);
        let refreshed = filter_mdraid_members_by_uuid(&candidates, md_uuid);
        if !refreshed.is_empty() {
            devs = refreshed;
        }
    }
    sys::wait_for_device(Path::new(MDRAID_DEV), timeout)?;
    Ok(PathBuf::from(MDRAID_DEV))
}

pub(crate) fn scan_gpt_partitions_by_guid(part_num: u32, expected_guid: &[u8; 16]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("vd") || name.starts_with("nvme") || name.starts_with("sd")) {
            continue;
        }
        let disk_dev = PathBuf::from("/dev").join(&name);
        let lba_size = fs::read_to_string(entry.path().join("queue/logical_block_size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(512);
        if let Ok(Some(guid)) = read_gpt_partition_type_guid(&disk_dev, part_num, lba_size)
            && guid == *expected_guid
        {
            let sep = if name.ends_with(|c: char| c.is_ascii_digit()) {
                "p"
            } else {
                ""
            };
            let part_dev = PathBuf::from(format!("/dev/{name}{sep}{part_num}"));
            if part_dev.exists() {
                out.push(part_dev);
            }
        }
    }
    out.sort();
    out
}

pub(crate) fn read_gpt_partition_type_guid(
    disk_dev: &Path,
    part_num: u32,
    lba_size: u64,
) -> Result<Option<[u8; 16]>> {
    ensure!(part_num >= 1 && lba_size >= 512, "invalid GPT geometry");
    let mut f = File::open(disk_dev)?;
    let mut hdr = vec![0u8; 92];
    f.seek(SeekFrom::Start(lba_size))?;
    f.read_exact(&mut hdr)?;
    if &hdr[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().expect("8"));
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().expect("4"));
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().expect("4"));
    if part_num > num_entries || entry_size < 128 {
        return Ok(None);
    }
    let off = entries_lba
        .checked_mul(lba_size)
        .and_then(|base| base.checked_add(u64::from(part_num - 1) * u64::from(entry_size)))
        .context("GPT entry offset overflow")?;
    let mut guid = [0u8; 16];
    f.seek(SeekFrom::Start(off))?;
    f.read_exact(&mut guid)?;
    if guid == [0u8; 16] {
        return Ok(None);
    }
    Ok(Some(guid))
}

pub(crate) fn read_ext4_superblock_uuid(dev: &Path) -> Result<String> {
    let mut f = File::open(dev)?;
    let mut sb = [0u8; 128];
    f.seek(SeekFrom::Start(1024))?;
    f.read_exact(&mut sb)?;
    let magic = u16::from_le_bytes([sb[56], sb[57]]);
    ensure!(
        magic == 0xEF53,
        "device {} is not ext4 (magic=0x{magic:04x})",
        dev.display()
    );
    let b = &sb[104..120];
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

pub(crate) fn read_fat32_volume_uuid(dev: &Path) -> Result<String> {
    let mut f = File::open(dev)?;
    let mut sector = [0u8; 512];
    f.read_exact(&mut sector)?;
    ensure!(
        sector[510] == 0x55 && sector[511] == 0xAA && &sector[82..90] == b"FAT32   ",
        "device {} does not have a FAT32 boot sector",
        dev.display()
    );
    Ok(format!(
        "{:02X}{:02X}-{:02X}{:02X}",
        sector[70], sector[69], sector[68], sector[67]
    ))
}

pub(crate) fn run_cmd_stdout(bin: &str, args: &[&str], label: &str) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("spawning {label}"))?;
    ensure!(
        out.status.success(),
        "{label} failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Stages the suite-gated M3 cold-boot / `@blank` / SeaBIOS+OVMF smoke probe
/// unit (ONLY when `/etc/loam/m2/fault-suite-enabled` is embedded in a test
/// initrd).
pub(crate) fn stage_m3_smoke_probe(
    run_unit_dir: &Path,
    probe_unit_name: &str,
    probe_socket: &str,
    message: &str,
    runtime_exec: &str,
) -> Result<TrustedInitrdProbe> {
    let script_path = Path::new("/run/loam/m3-smoke-probe.sh");
    fs::write(script_path, M3_SMOKE_PROBE_SCRIPT)?;
    fs::set_permissions(script_path, fs::Permissions::from_mode(0o755))?;
    fs::write("/run/loam/expected-message.txt", message)?;
    fs::write("/run/loam/probe-exec.txt", runtime_exec)?;

    let unit_text = format!(
        "[Unit]\n\
         Description=Loam M3 Cold-Boot & Wipe-On-Boot Verification Probe\n\
         After=multi-user.target loam-boot-verify.service loam-boot-settle.service {probe_unit_name}\n\
         SuccessAction=poweroff-immediate\n\
         FailureAction=poweroff-immediate\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Environment=LOAM_PROBE_UNIT={probe_unit_name}\n\
         Environment=LOAM_PROBE_SOCKET={probe_socket}\n\
         ExecStart=/run/loam/m3-smoke-probe.sh\n\
         StandardOutput=tty\n\
         StandardError=tty\n\
         TTYPath=/dev/ttyS0\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    let unit_name = "loam-m3-smoke-probe.service".to_string();
    let unit_sha256 = sha256_hex(unit_text.as_bytes());
    let wants_dir = run_unit_dir.join("multi-user.target.wants");
    fs::create_dir_all(&wants_dir)?;
    let dst = run_unit_dir.join(&unit_name);
    fs::write(&dst, &unit_text)?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))?;
    symlink(format!("../{unit_name}"), wants_dir.join(&unit_name))?;
    Ok(TrustedInitrdProbe {
        unit_name,
        unit_sha256,
        ordered_after_service: probe_unit_name.to_string(),
        wanted_by_basic: false,
    })
}

const M3_SMOKE_PROBE_SCRIPT: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
PID1_COMM="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
STEP="init"
emit_fail() {
  local bv=""
  if [ -r /run/loam/boot-verify-result.json ]; then
    bv=" bv=$(tr -d '\n' </run/loam/boot-verify-result.json)"
  fi
  local msg="failed at step ${STEP}${bv}"
  msg="${msg//\"/\'}"
  msg="${msg//\\/\/}"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m3-smoke-probe","kernel_release":"%s","pid1_comm":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' \
    "$KREL" "$PID1_COMM" "$STEP" "$msg"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

STEP="wait_boot_verify_and_settle"
systemctl is-active --quiet loam-boot-verify.service
systemctl is-active --quiet loam-boot-settle.service

STEP="check_zfs_and_arc"
POOL_HEALTH="$(zpool get -Hp -o value health rpool)"
[ "$POOL_HEALTH" = "ONLINE" ]
ARC_MAX="$(cat /sys/module/zfs/parameters/zfs_arc_max)"
[ -n "$ARC_MAX" ]

STEP="check_efi_or_bios"
FIRMWARE="bios"
if [ -d /sys/firmware/efi ]; then
  FIRMWARE="uefi"
fi

STEP="check_watchdog_conf"
[ -s /run/systemd/system.conf.d/10-loam-watchdog.conf ]

STEP="check_store_rw_0700"
STORE_RW_STAT="$(stat -c '%u:%g:%a' /run/loam/store-rw)"
[ "$STORE_RW_STAT" = "0:0:700" ]

STEP="check_esps_and_identities"
[ -s /boot/grub/grub.cfg ]
[ -s /boot-fallback/grub/grub.cfg ]
cmp -s /boot/grub/grub.cfg /boot-fallback/grub/grub.cfg
[ -s /etc/machine-id ]
[ -s /etc/hostid ]
[ -s /etc/ssh/ssh_host_ed25519_key ]

STEP="check_wipe_on_boot"
VANISH_PRESENT=false
if [ -e /should-vanish ]; then
  VANISH_PRESENT=true
fi
PERSIST_PROBE_PRESENT=false
if [ -s /persist/m3-smoke-probe.txt ]; then
  PERSIST_PROBE_PRESENT=true
fi
echo "ephemeral" > /should-vanish
echo "durable" > /persist/m3-smoke-probe.txt
sync

STEP="check_loam_boot_status_pre_repair"
PRE_STATUS_JSON="$(/usr/bin/loam-boot status --json)"

STEP="check_loam_boot_repair_esp"
REPAIR_ESP_JSON="$(/usr/bin/loam-boot repair-esp --json)"

STEP="check_loam_boot_status_post_repair"
BOOT_STATUS_JSON="$(/usr/bin/loam-boot status --json)"

STEP="check_probe_service"
LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
for _ in $(seq 1 40); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && [ -S "$LOAM_PROBE_SOCKET" ]; then
    break
  fi
  sleep 0.1
done
systemctl is-active --quiet "$LOAM_PROBE_UNIT"
PROBE_MSG_JSON="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" --expect-message-file /run/loam/expected-message.txt)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m3-smoke-probe","kernel_release":"%s","pid1_comm":"%s","firmware":"%s","pool_health":"%s","zfs_arc_max":%s,"store_rw_stat":"%s","should_vanish_present":%s,"persist_probe_present":%s,"probe_message":%s,"pre_repair_status":%s,"repair_esp":%s,"boot_status":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$FIRMWARE" "$POOL_HEALTH" "$ARC_MAX" "$STORE_RW_STAT" "$VANISH_PRESENT" "$PERSIST_PROBE_PRESENT" "$PROBE_MSG_JSON" "$PRE_STATUS_JSON" "$REPAIR_ESP_JSON" "$BOOT_STATUS_JSON"
sync
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zpool_import_probe_and_mdadm_uuid_ignore_foreign_disks_during_settle() {
        let foreign_only = "\
   pool: foreign
     id: 9999999999999999999
  state: ONLINE
";
        assert_eq!(
            parse_zpool_import_probe_state(foreign_only, "1234567890"),
            MemberDiscoveryState::NotFound
        );

        let foreign_plus_degraded = "\
   pool: foreign
     id: 9999999999999999999
  state: ONLINE

   pool: rpool
     id: 1234567890
  state: DEGRADED
";
        assert_eq!(
            parse_zpool_import_probe_state(foreign_plus_degraded, "1234567890"),
            MemberDiscoveryState::Partial
        );

        let online_target = "\
   pool: rpool
     id: 1234567890
  state: ONLINE
";
        assert_eq!(
            parse_zpool_import_probe_state(online_target, "1234567890"),
            MemberDiscoveryState::Complete
        );

        assert!(mdadm_examine_matches_uuid(
            "ARRAY /dev/md/loam-seed-store metadata=1.2 UUID=11223344:55667788:99aabbcc:ddeeff00\n",
            "11223344:55667788:99aabbcc:ddeeff00"
        ));
        assert!(!mdadm_examine_matches_uuid(
            "ARRAY /dev/md/other metadata=1.2 UUID=aaaaaaaa:bbbbbbbb:cccccccc:dddddddd\n",
            "11223344:55667788:99aabbcc:ddeeff00"
        ));

        // Foreign disk alone (NotFound), then foreign+member1 (Partial), then
        // member2 arrives (Complete) within settle grace — must wait for Complete!
        let mut calls = 0usize;
        let devs = wait_for_identified_members(
            Duration::from_millis(500),
            Duration::from_millis(120),
            Duration::from_millis(10),
            || {
                calls += 1;
                match calls {
                    1 => Ok((
                        MemberDiscoveryState::NotFound,
                        vec![PathBuf::from("/dev/vdc3")],
                    )),
                    2 | 3 => Ok((
                        MemberDiscoveryState::Partial,
                        vec![PathBuf::from("/dev/vdc3"), PathBuf::from("/dev/vda3")],
                    )),
                    _ => Ok((
                        MemberDiscoveryState::Complete,
                        vec![
                            PathBuf::from("/dev/vdc3"),
                            PathBuf::from("/dev/vda3"),
                            PathBuf::from("/dev/vdb3"),
                        ],
                    )),
                }
            },
        )
        .unwrap();
        assert_eq!(devs.len(), 3);

        // True single-disk degraded mirror succeeds once settle grace elapses.
        let degraded = wait_for_identified_members(
            Duration::from_millis(500),
            Duration::from_millis(40),
            Duration::from_millis(10),
            || {
                Ok((
                    MemberDiscoveryState::Partial,
                    vec![PathBuf::from("/dev/vda3")],
                ))
            },
        )
        .unwrap();
        assert_eq!(degraded, vec![PathBuf::from("/dev/vda3")]);

        // Foreign-only BF00 disks reaching timeout MUST return empty so callers
        // fail closed instead of entering a second import loop without grace.
        let foreign_timeout = wait_for_identified_members(
            Duration::from_millis(40),
            Duration::from_millis(20),
            Duration::from_millis(10),
            || {
                Ok((
                    MemberDiscoveryState::NotFound,
                    vec![PathBuf::from("/dev/vdc3")],
                ))
            },
        )
        .unwrap();
        assert!(foreign_timeout.is_empty());
    }

    #[test]
    fn binary_header_parsers_extract_gpt_ext4_and_fat32_ids() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("loam-hdr-test-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        // 1. GPT BF00 at partition 3.
        let gpt_img = dir.join("gpt.raw");
        let mut buf = vec![0u8; 4096];
        buf[512..520].copy_from_slice(b"EFI PART");
        buf[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes()); // entries_lba = 2
        buf[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        buf[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        let p3_off = 2 * 512 + 2 * 128;
        buf[p3_off..p3_off + 16].copy_from_slice(&GPT_GUID_BF00_ZFS);
        fs::write(&gpt_img, &buf).unwrap();
        assert_eq!(
            read_gpt_partition_type_guid(&gpt_img, 3, 512).unwrap(),
            Some(GPT_GUID_BF00_ZFS)
        );
        assert_eq!(
            read_gpt_partition_type_guid(&gpt_img, 2, 512).unwrap(),
            None
        );

        // 2. ext4 superblock UUID.
        let ext4_img = dir.join("ext4.raw");
        let mut sb = vec![0u8; 2048];
        sb[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[1024 + 104..1024 + 120].copy_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ]);
        fs::write(&ext4_img, &sb).unwrap();
        assert_eq!(
            read_ext4_superblock_uuid(&ext4_img).unwrap(),
            "11223344-5566-4788-99aa-bbccddeeff00"
        );

        // 3. FAT32 volume serial UUID.
        let fat_img = dir.join("fat.raw");
        let mut sec = [0u8; 512];
        sec[82..90].copy_from_slice(b"FAT32   ");
        sec[510] = 0x55;
        sec[511] = 0xAA;
        sec[67..71].copy_from_slice(&[0x4D, 0x3C, 0x2B, 0x1A]); // LE -> 1A2B-3C4D
        fs::write(&fat_img, sec).unwrap();
        assert_eq!(read_fat32_volume_uuid(&fat_img).unwrap(), "1A2B-3C4D");

        let _ = fs::remove_dir_all(&dir);
    }
}
