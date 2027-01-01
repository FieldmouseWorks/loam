//! Single shared owner of pure-Rust GPT/ext4/FAT32 binary header verification,
//! udev-free serial/partition/ZVOL/mdraid1/ZFS discovery, GUID-pinned pool
//! import, `ext4 -O verity` formatting, and root-only `0700` mount enforcement
//! (`CANON.md` §8, `M3_SPEC.md` §4–§5).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat};

use crate::disk::{BootIdentity, StoreBackend};

pub const MDRAID_DEV: &str = "/dev/md/loam-seed-store";
const MIRROR_SETTLE_GRACE: Duration = Duration::from_secs(2);

/// Mixed-endian GPT Partition Type GUID bytes.
/// - `BF00` Solaris Root (`6A85CF4D-1DD2-11B2-99A6-080020736631`, `sgdisk -t N:BF00`).
/// - `FD00` Linux RAID (`A19D880F-05FC-4D3B-A006-743F0F84911E`, `sgdisk -t N:FD00`).
/// - `EF00` EFI System (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`, `sgdisk -t N:EF00`).
pub const GPT_GUID_BF00_ZFS: [u8; 16] = [
    0x4D, 0xCF, 0x85, 0x6A, 0xD2, 0x1D, 0xB2, 0x11, 0x99, 0xA6, 0x08, 0x00, 0x20, 0x73, 0x66, 0x31,
];
pub const GPT_GUID_FD00_RAID: [u8; 16] = [
    0x0F, 0x88, 0x9D, 0xA1, 0xFC, 0x05, 0x3B, 0x4D, 0xA0, 0x06, 0x74, 0x3F, 0x0F, 0x84, 0x91, 0x1E,
];
pub const GPT_GUID_EF00_ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemberDiscoveryState {
    /// Target pool / RAID identity not yet observed on any scanned partition.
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
pub fn sync_staged_import_devs(zfs_part_num: u32, import_dir: &Path) -> Result<Vec<PathBuf>> {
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
pub fn discover_and_stage_bf00_members(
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
/// `-f`), refreshing `import_dir` across bounded retries, and verifies
/// `zpool get -Hp -o value guid <pool_name> == pool_guid`.
pub fn import_and_verify_pool_by_guid(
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

/// Discovers a ZVOL device node `/dev/zd<N>` strictly via `/usr/lib/udev/zvol_id`
/// matching `expected_zvol` (e.g., `rpool/local/seed-store`).
pub fn discover_zvol_device(expected_zvol: &str, timeout: Duration) -> Result<PathBuf> {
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

/// Discovers validated GPT `FD00` partitions carrying `boot_identity.mdraid_uuid`
/// and assembles `/dev/md/loam-seed-store` (degraded-safe read-write).
pub fn assemble_mdraid_store(boot_identity: &BootIdentity, timeout: Duration) -> Result<PathBuf> {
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
    wait_for_device_node(Path::new(MDRAID_DEV), timeout)?;
    Ok(PathBuf::from(MDRAID_DEV))
}

/// Discovers a unique physical block device (`/dev/{vd*,nvme*,sd*}`) whose
/// `/sys/block/<dev>/serial` (or `device/serial`) equals `serial`.
/// Scans `sys_block_root` (normally `/sys/block`) for all block devices whose
/// `serial` or `device/serial` matches `serial`, propagating directory-read
/// failures so callers never mistake I/O failure for confirmed absence (`R2-2`).
pub fn probe_block_devs_by_serial_under(
    sys_block_root: &Path,
    serial: &str,
) -> Result<Vec<PathBuf>> {
    let entries = fs::read_dir(sys_block_root)
        .with_context(|| format!("reading {}", sys_block_root.display()))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("iterating {}", sys_block_root.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("vd") || name.starts_with("nvme") || name.starts_with("sd")) {
            continue;
        }
        let p = entry.path();
        let observed = match read_optional_sysfs_serial(&p.join("serial"))? {
            Some(s) => Some(s),
            None => read_optional_sysfs_serial(&p.join("device/serial"))?,
        };
        if observed.as_deref() == Some(serial) {
            found.push(PathBuf::from("/dev").join(name));
        }
    }
    found.sort();
    Ok(found)
}

fn read_optional_sysfs_serial(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s.trim().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::Error::new(e)
            .context(format!("reading block device serial {}", path.display()))),
    }
}

/// Scans `/sys/block` once for block devices matching `serial` (`R2-2`).
pub fn probe_block_devs_by_serial(serial: &str) -> Result<Vec<PathBuf>> {
    probe_block_devs_by_serial_under(Path::new("/sys/block"), serial)
}

pub fn discover_block_dev_by_serial(serial: &str, timeout: Duration) -> Result<PathBuf> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut found = probe_block_devs_by_serial(serial)?;
        if found.len() == 1 && found[0].exists() {
            return Ok(found.pop().expect("len 1"));
        }
        ensure!(
            found.len() <= 1,
            "ambiguous block devices matching serial '{serial}': {found:?}"
        );
        if Instant::now() >= deadline {
            bail!("timed out waiting for block device with serial '{serial}'");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

pub fn partition_node_path(disk_dev: &Path, part_num: u32) -> PathBuf {
    let s = disk_dev.to_string_lossy();
    let sep = if s.ends_with(|c: char| c.is_ascii_digit()) {
        "p"
    } else {
        ""
    };
    PathBuf::from(format!("{s}{sep}{part_num}"))
}

pub fn wait_for_device_node(dev: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if dev.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    bail!("timed out waiting for device node {}", dev.display());
}

pub fn wait_for_partition_node(
    disk_dev: &Path,
    part_num: u32,
    timeout: Duration,
) -> Result<PathBuf> {
    let part = partition_node_path(disk_dev, part_num);
    wait_for_device_node(&part, timeout)?;
    Ok(part)
}

/// Partitions a target disk into Loam's GPT layout (`EF02`, `EF00`, and either
/// `BF00` for `Zvol` or `FD00` sized to `raid_size_kib` + `BF00` for `Mdraid1`).
pub fn partition_disk_gpt(
    dev: &Path,
    bios_boot_mib: u32,
    esp_mib: u32,
    backend: StoreBackend,
    raid_size_kib: Option<u64>,
) -> Result<()> {
    let dev_s = dev.to_string_lossy();
    let _ = run_cmd_stdout(
        "/usr/bin/sgdisk",
        &["--zap-all", &dev_s],
        "sgdisk --zap-all",
    )?;
    let p1 = format!("1:0:+{bios_boot_mib}M");
    let p2 = format!("2:0:+{esp_mib}M");
    match backend {
        StoreBackend::Zvol => {
            let _ = run_cmd_stdout(
                "/usr/bin/sgdisk",
                &[
                    "-n", &p1, "-t", "1:EF02", "-n", &p2, "-t", "2:EF00", "-n", "3:0:0", "-t",
                    "3:BF00", &dev_s,
                ],
                "sgdisk partition zvol layout",
            )?;
        }
        StoreBackend::Mdraid1 => {
            let kib = raid_size_kib
                .filter(|&k| k > 0)
                .context("raid_size_kib required for mdraid1 partitioning")?;
            let p3 = format!("3:0:+{kib}K");
            let _ = run_cmd_stdout(
                "/usr/bin/sgdisk",
                &[
                    "-n", &p1, "-t", "1:EF02", "-n", &p2, "-t", "2:EF00", "-n", &p3, "-t",
                    "3:FD00", "-n", "4:0:0", "-t", "4:BF00", &dev_s,
                ],
                "sgdisk partition mdraid1 layout",
            )?;
        }
    }
    let _ = Command::new("/usr/bin/blockdev")
        .args(["--rereadpt", &dev_s])
        .status();
    Ok(())
}

/// Formats `dev` with `ext4 -O verity,^metadata_csum_seed -b 4096` and pinned UUID.
pub fn format_ext4_verity_store(dev: &Path, uuid: &str) -> Result<()> {
    let _ = run_cmd_stdout(
        "/usr/bin/mkfs.ext4",
        &[
            "-F",
            "-O",
            "verity,^metadata_csum_seed",
            "-b",
            "4096",
            "-U",
            uuid,
            "-L",
            "loam-store",
            dev.to_string_lossy().as_ref(),
        ],
        "mkfs.ext4 -O verity seed-store",
    )?;
    Ok(())
}

/// Returns `true` iff the first 64 KiB of `dev` are all zero bytes.
pub fn is_disk_prefix_zeroed(dev: &Path) -> Result<bool> {
    let mut f = File::open(dev).with_context(|| format!("opening {}", dev.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    f.read_exact(&mut buf)?;
    Ok(buf.iter().all(|&b| b == 0))
}

/// Reads `MD_UUID=` from `mdadm --detail --export <md_dev>`.
pub fn read_mdraid_uuid(md_dev: &str) -> Result<String> {
    let out = run_cmd_stdout(
        "/usr/bin/mdadm",
        &["--detail", "--export", md_dev],
        "mdadm --detail --export",
    )?;
    for line in out.lines() {
        if let Some(val) = line.strip_prefix("MD_UUID=") {
            return Ok(val.trim().to_string());
        }
    }
    bail!("MD_UUID missing from mdadm --detail --export {md_dev}");
}

/// Enforces and verifies root ownership (`0:0`) and strict `0700` permissions
/// on a mounted directory descriptor via `fstat` -> `fchmod` -> `fstat`.
pub fn enforce_mounted_dir_root_0700(dir: &Path) -> Result<()> {
    let fd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening mounted root '{}'", dir.display()))?;
    let st_before = fstat(fd.as_fd())?;
    ensure!(
        FileType::from_raw_mode(st_before.st_mode) == FileType::Directory
            && st_before.st_uid == 0
            && st_before.st_gid == 0,
        "mounted root '{}' must be a root-owned directory (uid={}, gid={})",
        dir.display(),
        st_before.st_uid,
        st_before.st_gid
    );
    fchmod(fd.as_fd(), Mode::from_raw_mode(0o700))
        .with_context(|| format!("fchmod 0700 on mounted root '{}'", dir.display()))?;
    let st_after = fstat(fd.as_fd())?;
    ensure!(
        FileType::from_raw_mode(st_after.st_mode) == FileType::Directory
            && st_after.st_uid == 0
            && st_after.st_gid == 0
            && (st_after.st_mode & 0o7777) == 0o700,
        "mounted root '{}' failed 0700 verification (uid={}, gid={}, mode=0{:o})",
        dir.display(),
        st_after.st_uid,
        st_after.st_gid,
        st_after.st_mode & 0o7777
    );
    Ok(())
}

pub fn scan_gpt_partitions_by_guid(part_num: u32, expected_guid: &[u8; 16]) -> Vec<PathBuf> {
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

pub fn read_gpt_partition_type_guid(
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

pub fn read_ext4_superblock_uuid(dev: &Path) -> Result<String> {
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

pub fn read_fat32_volume_uuid(dev: &Path) -> Result<String> {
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

pub fn run_cmd_stdout(bin: &str, args: &[&str], label: &str) -> Result<String> {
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

        let gpt_img = dir.join("gpt.raw");
        let mut buf = vec![0u8; 4096];
        buf[512..520].copy_from_slice(b"EFI PART");
        buf[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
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

        let fat_img = dir.join("fat.raw");
        let mut sec = [0u8; 512];
        sec[82..90].copy_from_slice(b"FAT32   ");
        sec[510] = 0x55;
        sec[511] = 0xAA;
        sec[67..71].copy_from_slice(&[0x4D, 0x3C, 0x2B, 0x1A]);
        fs::write(&fat_img, sec).unwrap();
        assert_eq!(read_fat32_volume_uuid(&fat_img).unwrap(), "1A2B-3C4D");

        let _ = fs::remove_dir_all(&dir);
    }
}
