//! Low-level disk partitioning, serial discovery, ZVOL/mdraid1 formatting,
//! verified composefs repo copy, and command helpers for `loam-agent` install.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use composefs::erofs::reader::collect_objects;
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::repository::Repository;
use loam_core::disk::{DiskConfig, StoreBackend};
use loam_core::seed::{sha256_hex, strip_digest_prefix};

pub(crate) fn copy_verified_image_between_repos(
    src: &Repository<Sha256HashValue>,
    dst: &Repository<Sha256HashValue>,
    verity_digest: &str,
) -> Result<()> {
    let hex = strip_digest_prefix(verity_digest, "fsverity-sha256:")?;
    let expected = Sha256HashValue::from_hex(hex)
        .map_err(|e| anyhow::anyhow!("invalid verity digest '{hex}': {e}"))?;

    let (img_fd, _) = src
        .open_digest(&expected)
        .with_context(|| format!("opening source image {hex}"))?;
    let mut img_bytes = Vec::new();
    fs::File::from(img_fd).read_to_end(&mut img_bytes)?;

    let referenced = collect_objects::<Sha256HashValue>(&img_bytes)
        .with_context(|| format!("collecting backing objects for image {hex}"))?;
    for obj_id in &referenced {
        let obj_fd = src
            .open_object(obj_id)
            .with_context(|| format!("opening verified source object {}", obj_id.to_hex()))?;
        let mut obj_file = fs::File::from(obj_fd);
        let obj_len = obj_file.metadata()?.len();
        let written = dst
            .ensure_object_from_reader(&mut obj_file, obj_len)
            .with_context(|| format!("ingesting backing object {}", obj_id.to_hex()))?;
        ensure!(
            written == *obj_id,
            "ingested backing object digest mismatch: {} != {}",
            written.to_hex(),
            obj_id.to_hex()
        );
    }

    let written_img = dst
        .write_image(None, &img_bytes)
        .with_context(|| format!("writing target image {hex}"))?;
    ensure!(
        written_img == expected,
        "written target image digest mismatch: {} != {hex}",
        written_img.to_hex()
    );

    // Readback verification on target repo (open_digest + open_object for every backing object).
    let (_verify_fd, _) = dst
        .open_digest(&expected)
        .with_context(|| format!("readback open_digest failed for {hex}"))?;
    for obj_id in &referenced {
        let _ = dst
            .open_object(obj_id)
            .with_context(|| format!("readback open_object failed for {}", obj_id.to_hex()))?;
    }
    Ok(())
}

pub(crate) fn create_core_and_extra_datasets(cfg: &DiskConfig) -> Result<()> {
    let p = &cfg.pool.name;
    for (ds, mp) in [
        (format!("{p}/local"), "none"),
        (format!("{p}/local/root"), "legacy"),
        (format!("{p}/safe"), "none"),
        (format!("{p}/safe/persist"), "legacy"),
        (format!("{p}/safe/home"), "legacy"),
        (format!("{p}/safe/data"), "legacy"),
    ] {
        run_checked(
            "/usr/bin/zfs",
            &["create", "-o", &format!("mountpoint={mp}"), &ds],
            &format!("zfs create {ds}"),
        )?;
    }

    let pool_size: u64 = zpool_get_single(p, "size")?
        .parse()
        .context("parsing zpool size")?;
    let reserved_ds = format!("{p}/reserved");
    if pool_size >= cfg.datasets.min_pool_bytes_for_reserve && cfg.datasets.reserved_bytes > 0 {
        let res_arg = format!("refreservation={}", cfg.datasets.reserved_bytes);
        run_checked(
            "/usr/bin/zfs",
            &[
                "create",
                "-o",
                "mountpoint=none",
                "-o",
                &res_arg,
                &reserved_ds,
            ],
            "zfs create reserved",
        )?;
    } else {
        run_checked(
            "/usr/bin/zfs",
            &["create", "-o", "mountpoint=none", &reserved_ds],
            "zfs create reserved (below threshold)",
        )?;
    }

    for extra in &cfg.datasets.extra {
        let ds = format!("{p}/{}", extra.name);
        run_checked(
            "/usr/bin/zfs",
            &["create", "-o", "mountpoint=legacy", &ds],
            &format!("zfs create extra {ds}"),
        )?;
    }
    Ok(())
}

pub(crate) fn partition_single_disk(
    dev: &Path,
    bios_boot_mib: u32,
    esp_mib: u32,
    store: &loam_core::disk::StoreSpec,
) -> Result<()> {
    let dev_s = dev.to_string_lossy();
    run_checked(
        "/usr/bin/sgdisk",
        &["--zap-all", &dev_s],
        "sgdisk --zap-all",
    )?;
    let p1 = format!("1:0:+{bios_boot_mib}M");
    let p2 = format!("2:0:+{esp_mib}M");
    match store.backend {
        StoreBackend::Zvol => {
            run_checked(
                "/usr/bin/sgdisk",
                &[
                    "-n", &p1, "-t", "1:EF02", "-n", &p2, "-t", "2:EF00", "-n", "3:0:0", "-t",
                    "3:BF00", &dev_s,
                ],
                "sgdisk partition zvol layout",
            )?;
        }
        StoreBackend::Mdraid1 => {
            let p3 = format!("3:0:+{}M", store.size_mib);
            run_checked(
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

pub(crate) fn discover_block_dev_by_serial(serial: &str, timeout: Duration) -> Result<PathBuf> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut found = Vec::new();
        if let Ok(entries) = fs::read_dir("/sys/block") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !(name.starts_with("vd") || name.starts_with("nvme") || name.starts_with("sd")) {
                    continue;
                }
                let p = entry.path();
                let observed = fs::read_to_string(p.join("serial"))
                    .or_else(|_| fs::read_to_string(p.join("device/serial")))
                    .ok()
                    .map(|s| s.trim().to_string());
                if observed.as_deref() == Some(serial) {
                    found.push(PathBuf::from("/dev").join(name));
                }
            }
        }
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

pub(crate) fn partition_node_path(disk_dev: &Path, part_num: u32) -> PathBuf {
    let s = disk_dev.to_string_lossy();
    let sep = if s.ends_with(|c: char| c.is_ascii_digit()) {
        "p"
    } else {
        ""
    };
    PathBuf::from(format!("{s}{sep}{part_num}"))
}

pub(crate) fn wait_for_partition_node(
    disk_dev: &Path,
    part_num: u32,
    timeout: Duration,
) -> Result<PathBuf> {
    let part = partition_node_path(disk_dev, part_num);
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if part.exists() {
            return Ok(part);
        }
        thread::sleep(Duration::from_millis(50));
    }
    bail!("timed out waiting for partition node {}", part.display());
}

pub(crate) fn wait_for_zvol_device(expected_zvol: &str, timeout: Duration) -> Result<PathBuf> {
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
    bail!("timed out waiting for ZVOL device matching '{expected_zvol}'");
}

pub(crate) fn format_ext4_verity_store(dev: &Path, uuid: &str) -> Result<()> {
    run_checked(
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
    )
}

pub(crate) fn is_disk_prefix_zeroed(dev: &Path) -> Result<bool> {
    let mut f = fs::File::open(dev)?;
    let mut buf = vec![0u8; 64 * 1024];
    f.read_exact(&mut buf)?;
    Ok(buf.iter().all(|&b| b == 0))
}

pub(crate) fn read_blkid_uuid(dev: &Path) -> Result<String> {
    let raw = run_checked_output(
        "/usr/bin/blkid",
        &["-s", "UUID", "-o", "value", dev.to_string_lossy().as_ref()],
        "blkid ESP UUID",
    )?;
    let uuid = raw.trim().to_ascii_uppercase();
    ensure!(!uuid.is_empty(), "empty FAT UUID for {}", dev.display());
    Ok(uuid)
}

pub(crate) fn read_mdraid_uuid(md_dev: &str) -> Result<String> {
    let out = run_checked_output(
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

pub(crate) fn zpool_get_single(pool: &str, prop: &str) -> Result<String> {
    let out = run_checked_output(
        "/usr/bin/zpool",
        &["get", "-Hp", "-o", "value", prop, pool],
        &format!("zpool get {prop} {pool}"),
    )?;
    Ok(out.trim().to_string())
}

pub(crate) fn zfs_get_single(ds: &str, prop: &str) -> Result<String> {
    let out = run_checked_output(
        "/usr/bin/zfs",
        &["get", "-Hp", "-o", "value", prop, ds],
        &format!("zfs get {prop} {ds}"),
    )?;
    Ok(out.trim().to_string())
}

pub(crate) fn read_verified_file(path: &Path, expected_sha: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("reading staged {}", path.display()))?;
    let actual = sha256_hex(&bytes);
    ensure!(
        actual == expected_sha,
        "staged {} sha256 mismatch: got {actual}, expected {expected_sha}",
        path.display()
    );
    Ok(bytes)
}

pub(crate) fn run_checked(bin: &str, args: &[&str], label: &str) -> Result<()> {
    let _ = run_checked_output(bin, args, label)?;
    Ok(())
}

pub(crate) fn run_checked_output(bin: &str, args: &[&str], label: &str) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("spawning {label} ({bin} {args:?})"))?;
    ensure!(
        out.status.success(),
        "{label} failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
