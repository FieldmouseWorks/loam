//! Disposable KVM two-disk ZFS mirror installer (`InstallTwoDiskPrepare` and
//! `InstallTwoDiskFinalize`, `M3_SPEC.md` §4.3–§4.4).

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use composefs::fsverity::{Algorithm, Sha256HashValue};
use composefs::repository::{IntegrityPolicy, Repository, RepositoryConfig, VerityState};
use loam_core::boot_auth::{
    AUTHORIZED_REL_PATH, AuthorizedDeployments, SEEDS_REL_DIR, compute_boot_id,
};
use loam_core::boot_trial::{BOOT_PAYLOADS_REL_DIR, DISK_LAYOUT_REL_PATH, RescueManifest};
use loam_core::disk::{
    BOOT_IDENTITY_SCHEMA, BootIdentity, DISK_LAYOUT_SCHEMA, DiskConfig, DiskLayout,
    DiskLayoutMember, StoreBackend, host_id_to_le_bytes,
};
use loam_core::durable::{
    random_uuid, write_atomic_durable_no_chmod_under, write_atomic_durable_under,
};
use loam_core::grub_cfg::{GrubBootEntry, GrubCfgInputs, render_grub_cfg};
use loam_core::grubenv::{GrubEnv, write_grubenv_atomic};
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::{AgentPayload, decode_base64};
use loam_core::seed::{SeedManifest, sha256_hex, strip_digest_prefix};
use loam_core::zfs_compat::{
    ZFS_FEATURES_USR_REL, ZfsFeaturesManifest, parse_zpool_get_all_output,
    verify_pool_feature_compatibility,
};
use rustix::fs::CWD;
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

use crate::install_ops::{
    copy_verified_image_between_repos, create_core_and_extra_datasets,
    discover_block_dev_by_serial, format_ext4_verity_store, is_disk_prefix_zeroed,
    partition_node_path, partition_single_disk, read_blkid_uuid, read_mdraid_uuid,
    read_verified_file, run_checked, run_checked_output, wait_for_partition_node,
    wait_for_zvol_device, zfs_get_single, zpool_get_single,
};

const TARGET_STORE_MNT: &str = "/mnt/target-store";
const TARGET_PERSIST_MNT: &str = "/mnt/target-persist";
const TARGET_ESP_MNT: &str = "/mnt/target-esp";
const MDRAID_DEV: &str = "/dev/md/loam-seed-store";
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);

/// Phase A (`M3_SPEC.md` §4.4): udev-free serial discovery, GPT partitioning,
/// FAT32 ESP formatting, mirrored `rpool` + `@blank` creation, `seed-store`
/// (`zvol` or `mdraid1`) formatting, `I9` verification, and non-destructive
/// `boot-identity.json` emission.
pub(crate) fn handle_install_prepare(disk_config_json: &str, wipe: bool) -> Result<AgentPayload> {
    let cfg: DiskConfig =
        serde_json::from_str(disk_config_json).context("parsing DiskConfig JSON")?;
    cfg.validate()?;

    let (zfs_features_json, zfs_features, pinned_profile_feature_guids) =
        load_installer_zfs_features(&cfg.pool.compatibility)?;

    fs::create_dir_all("/etc")?;
    fs::write("/etc/hostid", host_id_to_le_bytes(&cfg.host_id)?)
        .context("writing /etc/hostid before zpool create")?;

    let (esp_part_num, raid_part_num, zfs_part_num) = match cfg.store.backend {
        StoreBackend::Zvol => (2u32, None, 3u32),
        StoreBackend::Mdraid1 => (2u32, Some(3u32), 4u32),
    };
    let (layout_members, zfs_parts, raid_parts) =
        partition_and_format_target_disks(&cfg, wipe, esp_part_num, raid_part_num, zfs_part_num)?;

    let (pool_guid, root_dataset_guid, blank_snapshot_guid) = create_rpool_and_verify_i9(
        &cfg,
        &zfs_parts,
        &pinned_profile_feature_guids,
        &zfs_features,
    )?;

    let (store_fs_uuid, mdraid_uuid) = provision_seed_store(&cfg, &raid_parts)?;

    let boot_identity = BootIdentity {
        schema: BOOT_IDENTITY_SCHEMA,
        host: cfg.host.clone(),
        target: cfg.target.clone(),
        host_id: cfg.host_id.clone(),
        pool_name: cfg.pool.name.clone(),
        pool_guid,
        pool_compatibility: cfg.pool.compatibility.clone(),
        pinned_profile_feature_guids,
        root_dataset_guid,
        blank_snapshot_guid,
        store_backend: cfg.store.backend,
        store_fs_uuid,
        mdraid_uuid,
        initial_member_serials: cfg.disks.iter().map(|d| d.serial.clone()).collect(),
        esp_part_num,
        zfs_part_num,
        raid_part_num,
        watchdog: cfg.watchdog.clone(),
        arc_max_bytes: cfg.pool.arc_max_bytes,
        extra_datasets: cfg.datasets.extra.clone(),
    };
    boot_identity.validate()?;

    let disk_layout = DiskLayout {
        schema: DISK_LAYOUT_SCHEMA,
        host: cfg.host,
        target: cfg.target,
        pool_name: cfg.pool.name,
        store_backend: cfg.store.backend,
        members: layout_members,
    };
    disk_layout.validate()?;

    Ok(AgentPayload::InstallTwoDiskPrepared {
        boot_identity_json: String::from_utf8(to_jcs_bytes(&boot_identity)?)?,
        disk_layout_json: String::from_utf8(to_jcs_bytes(&disk_layout)?)?,
        zfs_features_json,
    })
}

fn load_installer_zfs_features(
    compatibility: &str,
) -> Result<(String, ZfsFeaturesManifest, BTreeSet<String>)> {
    let zfs_feat_path = Path::new("/usr").join(ZFS_FEATURES_USR_REL);
    let zfs_features_json = fs::read_to_string(&zfs_feat_path)
        .with_context(|| format!("reading {}", zfs_feat_path.display()))?;
    let zfs_features: ZfsFeaturesManifest = serde_json::from_str(&zfs_features_json)
        .context("parsing installer /usr/share/loam/zfs-features.json")?;
    zfs_features.validate()?;

    let profile_features = zfs_features
        .compatibility_profiles
        .get(compatibility)
        .with_context(|| {
            format!("pool compatibility profile '{compatibility}' missing from zfs-features.json")
        })?;
    let mut pinned = BTreeSet::new();
    for feat_name in profile_features {
        let guid = zfs_features
            .supported_rw_features
            .get(feat_name)
            .with_context(|| {
                format!("compatibility profile '{compatibility}' feature '{feat_name}' missing")
            })?;
        pinned.insert(guid.clone());
    }
    Ok((zfs_features_json, zfs_features, pinned))
}

fn partition_and_format_target_disks(
    cfg: &DiskConfig,
    wipe: bool,
    esp_part_num: u32,
    raid_part_num: Option<u32>,
    zfs_part_num: u32,
) -> Result<(Vec<DiskLayoutMember>, Vec<PathBuf>, Vec<PathBuf>)> {
    let mut disk_devs: Vec<(String, PathBuf)> = Vec::with_capacity(2);
    for member in &cfg.disks {
        let dev = discover_block_dev_by_serial(&member.serial, DISCOVERY_TIMEOUT)?;
        if !wipe {
            ensure!(
                is_disk_prefix_zeroed(&dev)?,
                "refusing to partition non-empty disk {} (serial={}) without wipe=true",
                dev.display(),
                member.serial
            );
        }
        disk_devs.push((member.serial.clone(), dev));
    }
    ensure!(
        disk_devs[0].1 != disk_devs[1].1,
        "primary and fallback serials resolved to the same block device {}",
        disk_devs[0].1.display()
    );

    let mut layout_members = Vec::with_capacity(2);
    let mut zfs_parts = Vec::with_capacity(2);
    let mut raid_parts = Vec::with_capacity(2);
    for (member, (_, dev)) in cfg.disks.iter().zip(disk_devs.iter()) {
        partition_single_disk(dev, member.bios_boot_mib, member.esp_mib, &cfg.store)?;
        let esp_part = wait_for_partition_node(dev, esp_part_num, DISCOVERY_TIMEOUT)?;
        let zfs_part = wait_for_partition_node(dev, zfs_part_num, DISCOVERY_TIMEOUT)?;
        if let Some(rn) = raid_part_num {
            raid_parts.push(wait_for_partition_node(dev, rn, DISCOVERY_TIMEOUT)?);
        }
        zfs_parts.push(zfs_part);

        run_checked(
            "/usr/bin/mkfs.vfat",
            &[
                "-F",
                "32",
                "-n",
                &member.esp_label,
                esp_part.to_string_lossy().as_ref(),
            ],
            "mkfs.vfat ESP",
        )?;
        let fat_uuid = read_blkid_uuid(&esp_part)?;
        layout_members.push(DiskLayoutMember {
            role: member.role,
            serial: member.serial.clone(),
            esp_mount: member.esp_mount.clone(),
            esp_label: member.esp_label.clone(),
            esp_fat_uuid: fat_uuid,
            esp_part_num,
            zfs_part_num,
            raid_part_num,
        });
    }
    Ok((layout_members, zfs_parts, raid_parts))
}

fn create_rpool_and_verify_i9(
    cfg: &DiskConfig,
    zfs_parts: &[PathBuf],
    pinned_profile_feature_guids: &BTreeSet<String>,
    zfs_features: &ZfsFeaturesManifest,
) -> Result<(String, String, String)> {
    let ashift_arg = format!("ashift={}", cfg.pool.ashift);
    let autotrim_arg = format!("autotrim={}", if cfg.pool.autotrim { "on" } else { "off" });
    let compat_arg = format!("compatibility={}", cfg.pool.compatibility);
    let comp_arg = format!("compression={}", cfg.pool.compression);
    let acl_arg = format!("acltype={}", cfg.pool.acltype);
    let xattr_arg = format!("xattr={}", cfg.pool.xattr);
    let dnode_arg = format!("dnodesize={}", cfg.pool.dnodesize);
    let atime_arg = format!("atime={}", cfg.pool.atime);
    fs::create_dir_all("/mnt/install-root")?;

    run_checked(
        "/usr/bin/zpool",
        &[
            "create",
            "-f",
            "-o",
            &ashift_arg,
            "-o",
            &autotrim_arg,
            "-o",
            &compat_arg,
            "-o",
            "cachefile=none",
            "-O",
            &comp_arg,
            "-O",
            &acl_arg,
            "-O",
            &xattr_arg,
            "-O",
            &dnode_arg,
            "-O",
            &atime_arg,
            "-O",
            "mountpoint=none",
            "-R",
            "/mnt/install-root",
            &cfg.pool.name,
            "mirror",
            zfs_parts[0].to_string_lossy().as_ref(),
            zfs_parts[1].to_string_lossy().as_ref(),
        ],
        "zpool create mirror",
    )?;
    create_core_and_extra_datasets(cfg)?;

    let pool_guid = zpool_get_single(&cfg.pool.name, "guid")?;
    let root_ds = format!("{}/local/root", cfg.pool.name);
    let blank_snap = format!("{root_ds}@blank");
    run_checked(
        "/usr/bin/zfs",
        &["snapshot", &blank_snap],
        "zfs snapshot @blank",
    )?;
    let root_dataset_guid = zfs_get_single(&root_ds, "guid")?;
    let blank_snapshot_guid = zfs_get_single(&blank_snap, "guid")?;

    let props_out = run_checked_output(
        "/usr/bin/zpool",
        &["get", "-Hp", "-o", "property,value", "all", &cfg.pool.name],
        "zpool get all",
    )?;
    let parsed_pool = parse_zpool_get_all_output(&props_out)?;
    verify_pool_feature_compatibility(
        &parsed_pool,
        &cfg.pool.compatibility,
        pinned_profile_feature_guids,
        &zfs_features.supported_rw_features,
        &[("installer base", &zfs_features.supported_rw_features)],
    )?;
    Ok((pool_guid, root_dataset_guid, blank_snapshot_guid))
}

fn provision_seed_store(
    cfg: &DiskConfig,
    raid_parts: &[PathBuf],
) -> Result<(String, Option<String>)> {
    let store_fs_uuid = random_uuid()?;
    let mdraid_uuid = match cfg.store.backend {
        StoreBackend::Zvol => {
            let zvol_ds = format!("{}/local/seed-store", cfg.pool.name);
            let volsize = format!("{}M", cfg.store.size_mib);
            let volblock = format!(
                "volblocksize={}",
                cfg.store.volblocksize.as_deref().unwrap_or("16K")
            );
            run_checked(
                "/usr/bin/zfs",
                &[
                    "create",
                    "-V",
                    &volsize,
                    "-o",
                    &volblock,
                    "-o",
                    "primarycache=metadata",
                    "-o",
                    "logbias=throughput",
                    &zvol_ds,
                ],
                "zfs create seed-store zvol",
            )?;
            let zvol_dev = wait_for_zvol_device(&zvol_ds, DISCOVERY_TIMEOUT)?;
            format_ext4_verity_store(&zvol_dev, &store_fs_uuid)?;
            None
        }
        StoreBackend::Mdraid1 => {
            fs::create_dir_all("/dev/md")?;
            run_checked(
                "/usr/bin/mdadm",
                &[
                    "--create",
                    "--run",
                    "--metadata=1.2",
                    "--level=1",
                    "--raid-devices=2",
                    "--name=loam-seed-store",
                    MDRAID_DEV,
                    raid_parts[0].to_string_lossy().as_ref(),
                    raid_parts[1].to_string_lossy().as_ref(),
                ],
                "mdadm create RAID1 seed-store",
            )?;
            let uuid = read_mdraid_uuid(MDRAID_DEV)?;
            format_ext4_verity_store(Path::new(MDRAID_DEV), &store_fs_uuid)?;
            Some(uuid)
        }
    };
    Ok((store_fs_uuid, mdraid_uuid))
}

/// Phase C (`M3_SPEC.md` §4.4): copies verified 3 products from source warm
/// store into target `seed-store` (`require_verity` + `repo.sync()`), seeds
/// `/persist`, installs hybrid BIOS (`i386-pc`) + UEFI (`x86_64-efi --removable
/// --no-nvram`) GRUB onto BOTH disks' ESPs, writes hardened `grub.cfg` +
/// clean 1024-byte `grubenv`, `fsync`s, unmounts, and exports `rpool`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_install_finalize(
    in_dir: &Path,
    source_repo: &Repository<Sha256HashValue>,
    boot_identity_json: &str,
    disk_layout_json: &str,
    seed_json_b64: &str,
    seed_sha256: &str,
    rescue_manifest_json_b64: &str,
    vmlinuz_sha256: &str,
    prod_initrd_sha256: &str,
    rescue_initrd_sha256: &str,
    machine_id: &str,
) -> Result<AgentPayload> {
    let boot_identity: BootIdentity =
        serde_json::from_str(boot_identity_json).context("parsing BootIdentity")?;
    boot_identity.validate()?;
    let disk_layout: DiskLayout =
        serde_json::from_str(disk_layout_json).context("parsing DiskLayout")?;
    disk_layout.validate()?;

    let seed_bytes = decode_base64(seed_json_b64)?;
    ensure!(
        sha256_hex(&seed_bytes) == seed_sha256,
        "seed_json_b64 sha256 mismatch"
    );
    let seed: SeedManifest = serde_json::from_slice(&seed_bytes).context("parsing SeedManifest")?;
    let active_boot_id = compute_boot_id(&seed)?;
    let boot_id_hex = strip_digest_prefix(&active_boot_id, "sha256:")?.to_string();

    let rescue_manifest_bytes = decode_base64(rescue_manifest_json_b64)?;
    let rescue_manifest: RescueManifest =
        serde_json::from_slice(&rescue_manifest_bytes).context("parsing RescueManifest")?;

    let stage_dir = in_dir.join("install-payloads");
    let vmlinuz = read_verified_file(&stage_dir.join("vmlinuz"), vmlinuz_sha256)?;
    let prod_initrd = read_verified_file(&stage_dir.join("initrd"), prod_initrd_sha256)?;
    let rescue_initrd = read_verified_file(&stage_dir.join("rescue-initrd"), rescue_initrd_sha256)?;
    let vmlinuz_prefixed = format!("sha256:{vmlinuz_sha256}");
    let prod_initrd_prefixed = format!("sha256:{prod_initrd_sha256}");
    let rescue_initrd_prefixed = format!("sha256:{rescue_initrd_sha256}");
    ensure!(
        seed.products.base.kernel_sha256 == vmlinuz_prefixed
            && seed.products.base.initrd_sha256 == prod_initrd_prefixed
            && rescue_manifest.kernel_sha256 == vmlinuz_prefixed
            && rescue_manifest.initrd_sha256 == rescue_initrd_prefixed,
        "staged payload hashes do not match signed Seed / RescueManifest"
    );

    ingest_products_into_target_store(&boot_identity, source_repo, &seed)?;
    seed_target_persist(
        &boot_identity,
        &disk_layout,
        &active_boot_id,
        &boot_id_hex,
        seed_sha256,
        &seed_bytes,
        &vmlinuz,
        &prod_initrd,
        &rescue_initrd,
        &rescue_manifest_bytes,
        machine_id,
    )?;
    let esp_grub_cfg_sha256 = install_grub_and_payloads_on_esps(
        &boot_identity,
        &disk_layout,
        &active_boot_id,
        &boot_id_hex,
        &vmlinuz,
        &prod_initrd,
        &rescue_initrd,
        &rescue_manifest_bytes,
    )?;

    if boot_identity.store_backend == StoreBackend::Mdraid1 {
        let _ = run_checked("/usr/bin/mdadm", &["--stop", MDRAID_DEV], "mdadm --stop");
    }
    run_checked(
        "/usr/bin/zpool",
        &["export", &boot_identity.pool_name],
        "zpool export rpool",
    )?;
    rustix::fs::sync();

    Ok(AgentPayload::InstallTwoDiskFinalized {
        pool_name: boot_identity.pool_name,
        pool_guid: boot_identity.pool_guid,
        store_backend: boot_identity.store_backend.as_str().to_string(),
        active_boot_id,
        esp_grub_cfg_sha256,
        esp_count: disk_layout.members.len(),
        bios_installed: true,
        uefi_installed: true,
    })
}

fn ingest_products_into_target_store(
    boot_identity: &BootIdentity,
    source_repo: &Repository<Sha256HashValue>,
    seed: &SeedManifest,
) -> Result<()> {
    let store_dev = match boot_identity.store_backend {
        StoreBackend::Zvol => wait_for_zvol_device(
            &format!("{}/local/seed-store", boot_identity.pool_name),
            DISCOVERY_TIMEOUT,
        )?,
        StoreBackend::Mdraid1 => PathBuf::from(MDRAID_DEV),
    };
    fs::create_dir_all(TARGET_STORE_MNT)?;
    mount(
        store_dev.as_path(),
        TARGET_STORE_MNT,
        "ext4",
        MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC,
        None,
    )
    .with_context(|| format!("mounting target seed-store {}", store_dev.display()))?;

    let ingest_res = (|| -> Result<()> {
        let target_repo_path = Path::new(TARGET_STORE_MNT).join("repo");
        fs::create_dir_all(&target_repo_path)?;
        let (mut target_repo, _) = Repository::<Sha256HashValue>::init_path(
            CWD,
            &target_repo_path,
            RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()),
        )
        .context("initializing target composefs repository")?;
        target_repo.require_verity()?;
        target_repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))?;

        source_repo.require_verity()?;
        for (label, digest_str) in [
            ("base", &seed.products.base.erofs_verity_digest),
            ("apps", &seed.products.apps.erofs_verity_digest),
            ("config", &seed.products.config.erofs_verity_digest),
        ] {
            copy_verified_image_between_repos(source_repo, &target_repo, digest_str).with_context(
                || format!("copying verified {label} image into target seed-store"),
            )?;
        }
        target_repo.sync().context("target repo.sync()")?;
        Ok(())
    })();
    let store_umount = unmount(TARGET_STORE_MNT, UnmountFlags::empty());
    ingest_res?;
    store_umount.context("unmounting target seed-store")
}

#[allow(clippy::too_many_arguments)]
fn seed_target_persist(
    boot_identity: &BootIdentity,
    disk_layout: &DiskLayout,
    active_boot_id: &str,
    boot_id_hex: &str,
    seed_sha256: &str,
    seed_bytes: &[u8],
    vmlinuz: &[u8],
    prod_initrd: &[u8],
    rescue_initrd: &[u8],
    rescue_manifest_bytes: &[u8],
    machine_id: &str,
) -> Result<()> {
    fs::create_dir_all(TARGET_PERSIST_MNT)?;
    let persist_ds = format!("{}/safe/persist", boot_identity.pool_name);
    mount(
        persist_ds.as_str(),
        TARGET_PERSIST_MNT,
        "zfs",
        MountFlags::empty(),
        None,
    )
    .with_context(|| format!("mounting {persist_ds}"))?;

    let persist_res = (|| -> Result<()> {
        let p_root = Path::new(TARGET_PERSIST_MNT);
        for sub in [
            "var/lib/loam/deployments",
            SEEDS_REL_DIR,
            &format!("{BOOT_PAYLOADS_REL_DIR}/boots/{boot_id_hex}"),
            &format!("{BOOT_PAYLOADS_REL_DIR}/rescue"),
            "etc/ssh",
        ] {
            fs::create_dir_all(p_root.join(sub))?;
        }

        write_atomic_durable_under(
            p_root,
            &Path::new(SEEDS_REL_DIR).join(format!("{seed_sha256}.json")),
            seed_bytes,
            0o444,
        )?;
        let boot_dst = p_root.join(format!("{BOOT_PAYLOADS_REL_DIR}/boots/{boot_id_hex}"));
        write_atomic_durable_under(&boot_dst, Path::new("vmlinuz"), vmlinuz, 0o444)?;
        write_atomic_durable_under(&boot_dst, Path::new("initrd"), prod_initrd, 0o444)?;

        let rescue_dst = p_root.join(format!("{BOOT_PAYLOADS_REL_DIR}/rescue"));
        write_atomic_durable_under(&rescue_dst, Path::new("vmlinuz"), vmlinuz, 0o444)?;
        write_atomic_durable_under(&rescue_dst, Path::new("initrd"), rescue_initrd, 0o444)?;
        write_atomic_durable_under(
            &rescue_dst,
            Path::new("rescue-manifest.json"),
            rescue_manifest_bytes,
            0o444,
        )?;

        write_atomic_durable_under(
            p_root,
            Path::new(DISK_LAYOUT_REL_PATH),
            &to_jcs_bytes(disk_layout)?,
            0o644,
        )?;
        let mid_text = format!("{}\n", machine_id.trim());
        write_atomic_durable_under(
            p_root,
            Path::new("etc/machine-id"),
            mid_text.as_bytes(),
            0o444,
        )?;
        write_atomic_durable_under(
            p_root,
            Path::new("etc/hostid"),
            &host_id_to_le_bytes(&boot_identity.host_id)?,
            0o444,
        )?;

        let ssh_key = p_root.join("etc/ssh/ssh_host_ed25519_key");
        let _ = fs::remove_file(&ssh_key);
        let _ = fs::remove_file(p_root.join("etc/ssh/ssh_host_ed25519_key.pub"));
        run_checked(
            "/usr/bin/ssh-keygen",
            &[
                "-t",
                "ed25519",
                "-N",
                "",
                "-q",
                "-f",
                ssh_key.to_string_lossy().as_ref(),
            ],
            "generating SSH Ed25519 host key",
        )?;
        fs::set_permissions(&ssh_key, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(
            p_root.join("etc/ssh/ssh_host_ed25519_key.pub"),
            fs::Permissions::from_mode(0o644),
        )?;

        let auth = AuthorizedDeployments::new_initial(
            &boot_identity.host,
            &boot_identity.target,
            active_boot_id,
            seed_sha256,
        );
        write_atomic_durable_under(
            p_root,
            Path::new(AUTHORIZED_REL_PATH),
            &auth.to_canonical_bytes()?,
            0o644,
        )?;
        Ok(())
    })();
    let persist_umount = unmount(TARGET_PERSIST_MNT, UnmountFlags::empty());
    persist_res?;
    persist_umount.context("unmounting /persist")
}

#[allow(clippy::too_many_arguments)]
fn install_grub_and_payloads_on_esps(
    boot_identity: &BootIdentity,
    disk_layout: &DiskLayout,
    active_boot_id: &str,
    boot_id_hex: &str,
    vmlinuz: &[u8],
    prod_initrd: &[u8],
    rescue_initrd: &[u8],
    rescue_manifest_bytes: &[u8],
) -> Result<String> {
    let grub_cfg_text = render_grub_cfg(&GrubCfgInputs {
        host: boot_identity.host.clone(),
        pool_name: boot_identity.pool_name.clone(),
        store_backend: boot_identity.store_backend,
        default_boot_id: active_boot_id.to_string(),
        entries: vec![GrubBootEntry {
            boot_id: active_boot_id.to_string(),
            role_label: "confirmed".to_string(),
            has_microcode: false,
        }],
        rescue_has_microcode: false,
        timeout_secs: 3,
    })?;
    let esp_grub_cfg_sha256 = sha256_hex(grub_cfg_text.as_bytes());
    let clean_env = GrubEnv::new();

    fs::create_dir_all(TARGET_ESP_MNT)?;
    for member in &disk_layout.members {
        let disk_dev = discover_block_dev_by_serial(&member.serial, DISCOVERY_TIMEOUT)?;
        let esp_part = partition_node_path(&disk_dev, member.esp_part_num);
        mount(
            esp_part.as_path(),
            TARGET_ESP_MNT,
            "vfat",
            MountFlags::empty(),
            None,
        )
        .with_context(|| format!("mounting ESP {}", esp_part.display()))?;

        let esp_res = (|| -> Result<()> {
            let esp = Path::new(TARGET_ESP_MNT);
            run_checked(
                "/usr/bin/grub-install",
                &[
                    "--target=i386-pc",
                    "--boot-directory=/mnt/target-esp",
                    "--recheck",
                    disk_dev.to_string_lossy().as_ref(),
                ],
                "grub-install i386-pc (BIOS)",
            )?;
            run_checked(
                "/usr/bin/grub-install",
                &[
                    "--target=x86_64-efi",
                    "--efi-directory=/mnt/target-esp",
                    "--boot-directory=/mnt/target-esp",
                    "--removable",
                    "--no-nvram",
                ],
                "grub-install x86_64-efi (UEFI removable)",
            )?;

            let boot_dir = esp.join("loam/boots").join(boot_id_hex);
            fs::create_dir_all(&boot_dir)?;
            write_atomic_durable_no_chmod_under(&boot_dir, Path::new("vmlinuz"), vmlinuz)?;
            write_atomic_durable_no_chmod_under(&boot_dir, Path::new("initrd"), prod_initrd)?;

            let rescue_dir = esp.join("loam/rescue");
            fs::create_dir_all(&rescue_dir)?;
            write_atomic_durable_no_chmod_under(&rescue_dir, Path::new("vmlinuz"), vmlinuz)?;
            write_atomic_durable_no_chmod_under(&rescue_dir, Path::new("initrd"), rescue_initrd)?;
            write_atomic_durable_no_chmod_under(
                &rescue_dir,
                Path::new("rescue-manifest.json"),
                rescue_manifest_bytes,
            )?;

            write_atomic_durable_no_chmod_under(
                &esp.join("grub"),
                Path::new("grub.cfg"),
                grub_cfg_text.as_bytes(),
            )?;
            write_grubenv_atomic(esp, Path::new("grub/grubenv"), &clean_env)?;
            rustix::fs::sync();
            Ok(())
        })();
        let esp_umount = unmount(TARGET_ESP_MNT, UnmountFlags::empty());
        esp_res?;
        esp_umount.context("unmounting ESP")?;
    }
    Ok(esp_grub_cfg_sha256)
}
