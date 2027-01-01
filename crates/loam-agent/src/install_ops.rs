//! Installer dataset creation, verified composefs repo copy/bundle export, and
//! command helpers for `loam-agent`.
//!
//! Low-level GPT partitioning, serial/partition/ZVOL/mdraid1 discovery, and
//! `ext4 -O verity` formatting are delegated to `loam_core::disk_ops`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use composefs::erofs::reader::collect_objects;
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::repository::Repository;
use loam_core::disk::DiskConfig;
pub(crate) use loam_core::disk_ops::{
    discover_block_dev_by_serial, discover_zvol_device as wait_for_zvol_device,
    format_ext4_verity_store, is_disk_prefix_zeroed, partition_disk_gpt, partition_node_path,
    read_mdraid_uuid, wait_for_partition_node,
};
use loam_core::rpc::AgentPayload;
use loam_core::seed::{sha256_hex, strip_digest_prefix};
use sha2::{Digest, Sha256};

const PACK_OUT_MNT: &str = "/mnt/out";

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
    File::from(img_fd).read_to_end(&mut img_bytes)?;

    let referenced = collect_objects::<Sha256HashValue>(&img_bytes)
        .with_context(|| format!("collecting backing objects for image {hex}"))?;
    for obj_id in &referenced {
        let obj_fd = src
            .open_object(obj_id)
            .with_context(|| format!("opening verified source object {}", obj_id.to_hex()))?;
        let mut obj_file = File::from(obj_fd);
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

/// Streams verified EROFS images and all referenced external backing objects
/// from `src` into a single POSIX tar archive under `/mnt/out/<dest_tar_name>`
/// (`images/<hex>`, `objects/<2>/<62>`) for offline `loam-boot stage` and
/// `rescue-rebuild-store` bundles.
pub(crate) fn handle_export_store_bundle(
    src: &Repository<Sha256HashValue>,
    erofs_verity_digests: &[String],
    dest_tar_name: &str,
) -> Result<AgentPayload> {
    ensure!(
        !erofs_verity_digests.is_empty(),
        "ExportStoreBundle requires at least one erofs_verity_digest"
    );
    ensure!(
        !dest_tar_name.is_empty()
            && !dest_tar_name.contains('/')
            && !dest_tar_name.contains("..")
            && dest_tar_name.ends_with(".tar"),
        "invalid ExportStoreBundle dest_tar_name '{dest_tar_name}'"
    );
    src.require_verity()?;

    let out_dir = Path::new(PACK_OUT_MNT);
    ensure!(
        out_dir.is_dir(),
        "ExportStoreBundle requires writable {PACK_OUT_MNT} 9p mount"
    );
    let tar_path = out_dir.join(dest_tar_name);
    let out_file =
        File::create(&tar_path).with_context(|| format!("creating {}", tar_path.display()))?;
    let mut builder = tar::Builder::new(out_file);

    let mut seen_images = BTreeSet::new();
    let mut seen_objects = BTreeSet::new();

    for digest_str in erofs_verity_digests {
        let hex = strip_digest_prefix(digest_str, "fsverity-sha256:")?;
        if !seen_images.insert(hex.to_string()) {
            continue;
        }
        let expected = Sha256HashValue::from_hex(hex)
            .map_err(|e| anyhow::anyhow!("invalid verity digest '{hex}': {e}"))?;
        let (img_fd, _) = src
            .open_digest(&expected)
            .with_context(|| format!("opening verified image {hex} for bundle export"))?;
        let mut img_bytes = Vec::new();
        File::from(img_fd).read_to_end(&mut img_bytes)?;

        let referenced = collect_objects::<Sha256HashValue>(&img_bytes)
            .with_context(|| format!("collecting objects for image {hex}"))?;
        for obj_id in referenced {
            let obj_hex = obj_id.to_hex();
            if !seen_objects.insert(obj_hex.clone()) {
                continue;
            }
            let obj_fd = src
                .open_object(&obj_id)
                .with_context(|| format!("opening verified backing object {obj_hex}"))?;
            let mut obj_file = File::from(obj_fd);
            let obj_len = obj_file.metadata()?.len();
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(obj_len);
            hdr.set_mode(0o444);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_mtime(0);
            hdr.set_cksum();
            let tar_rel = format!("objects/{}/{}", &obj_hex[..2], &obj_hex[2..]);
            builder
                .append_data(&mut hdr, &tar_rel, &mut obj_file)
                .with_context(|| format!("appending {tar_rel} to store bundle tar"))?;
        }

        let mut img_hdr = tar::Header::new_gnu();
        img_hdr.set_size(img_bytes.len() as u64);
        img_hdr.set_mode(0o444);
        img_hdr.set_uid(0);
        img_hdr.set_gid(0);
        img_hdr.set_mtime(0);
        img_hdr.set_cksum();
        let img_rel = format!("images/{hex}");
        builder
            .append_data(&mut img_hdr, &img_rel, img_bytes.as_slice())
            .with_context(|| format!("appending {img_rel} to store bundle tar"))?;
    }

    let out_file = builder.into_inner().context("finishing store bundle tar")?;
    out_file.sync_all().context("fsyncing store bundle tar")?;
    drop(out_file);

    // Stream-hash the written tar file so host verifies transfer integrity.
    let mut reader = File::open(&tar_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let tar_sha256 = hex::encode(hasher.finalize());

    Ok(AgentPayload::StoreBundleExported {
        tar_sha256,
        images_exported: seen_images.len(),
        objects_exported: seen_objects.len(),
    })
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
    let raid_kib = match store.backend {
        loam_core::disk::StoreBackend::Zvol => None,
        loam_core::disk::StoreBackend::Mdraid1 => Some(store.size_mib.saturating_mul(1024)),
    };
    partition_disk_gpt(dev, bios_boot_mib, esp_mib, store.backend, raid_kib)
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
