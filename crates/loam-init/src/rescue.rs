//! Independent out-of-band rescue boot (`loam.mode=rescue`, `M3_SPEC.md` §5.2).
//!
//! NEVER mounts, reads, or depends on `seed-store`, `composefs`, or `/usr`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use loam_core::disk::host_id_to_le_bytes;
use loam_core::zfs_compat::{
    ZFS_FEATURES_USR_REL, ZfsFeaturesManifest, parse_zpool_get_all_output,
    verify_pool_feature_compatibility,
};
use serde::Serialize;

use crate::spike0::emit_report;
use crate::sys;
use crate::zfs_boot::{load_embedded_boot_identity, load_zfs_boot_modules};
use crate::zfs_disk::{discover_and_stage_bf00_members, import_and_verify_pool_by_guid};

const M2_FAULT_CAPABILITY_PATH: &str = "/etc/loam/m2/fault-suite-enabled";
const M3_RESCUE_SMOKE_AUTO_MARKER_PATH: &str = "/etc/loam/m3/rescue-smoke-auto-enable";

#[derive(Debug, Serialize)]
struct RescueSmokeReport {
    ok: bool,
    mode: &'static str,
    kernel_release: String,
    pool_name: String,
    pool_guid: String,
    openzfs_version: String,
    i9_verified: bool,
    seed_store_mounted: bool,
    erofs_mounted: bool,
    error: Option<String>,
}

pub(crate) fn run_rescue_boot(cmdline: &BTreeMap<String, String>) -> Result<()> {
    let boot_identity = load_embedded_boot_identity()
        .context("loading embedded /etc/loam/trust/boot-identity.json in rescue")?;

    load_zfs_boot_modules(&boot_identity, true)?;
    fs::create_dir_all("/etc")?;
    fs::write("/etc/hostid", host_id_to_le_bytes(&boot_identity.host_id)?)
        .context("writing /etc/hostid in rescue")?;

    let smoke_requested = cmdline.get("loam.rescue_smoke").map(String::as_str) == Some("1");
    let has_suite_cap =
        fs::symlink_metadata(M2_FAULT_CAPABILITY_PATH).is_ok_and(|m| m.file_type().is_file());
    let auto_smoke = has_suite_cap
        && fs::symlink_metadata(M3_RESCUE_SMOKE_AUTO_MARKER_PATH)
            .is_ok_and(|m| m.file_type().is_file());

    if (smoke_requested && has_suite_cap) || auto_smoke {
        let report = execute_rescue_smoke(&boot_identity);
        emit_report(&report);
        return Ok(());
    }

    eprintln!(
        "loam-rescue: independent rescue shell ready (host={} pool={} guid={}; zero seed-store mount)",
        boot_identity.host, boot_identity.pool_name, boot_identity.pool_guid
    );
    let _ = Command::new("/usr/bin/bash")
        .env("PATH", "/usr/bin:/usr/sbin")
        .status();
    Ok(())
}

fn execute_rescue_smoke(boot_identity: &loam_core::disk::BootIdentity) -> RescueSmokeReport {
    let krel = sys::kernel_release();
    match (|| -> Result<String> {
        let import_dir = Path::new("/run/loam/import-devs");
        let expected_members = boot_identity.initial_member_serials.len().max(1);
        let members = discover_and_stage_bf00_members(
            boot_identity.zfs_part_num,
            expected_members,
            import_dir,
            Duration::from_secs(15),
        )?;
        ensure!(!members.is_empty(), "no BF00 ZFS mirror members discovered");

        import_and_verify_pool_by_guid(
            &boot_identity.pool_name,
            &boot_identity.pool_guid,
            boot_identity.zfs_part_num,
            import_dir,
            Duration::from_secs(15),
        )?;

        let props_out = Command::new("/usr/bin/zpool")
            .args([
                "get",
                "-Hp",
                "-o",
                "property,value",
                "all",
                &boot_identity.pool_name,
            ])
            .output()
            .context("zpool get all in rescue")?;
        ensure!(
            props_out.status.success(),
            "zpool get all failed: {}",
            String::from_utf8_lossy(&props_out.stderr)
        );
        let parsed = parse_zpool_get_all_output(&String::from_utf8_lossy(&props_out.stdout))?;

        let feat_bytes = fs::read(Path::new("/usr").join(ZFS_FEATURES_USR_REL))
            .context("reading rescue /usr/share/loam/zfs-features.json")?;
        let feat: ZfsFeaturesManifest = serde_json::from_slice(&feat_bytes)?;
        feat.validate()?;
        verify_pool_feature_compatibility(
            &parsed,
            &boot_identity.pool_compatibility,
            &boot_identity.pinned_profile_feature_guids,
            &feat.supported_rw_features,
            &[("independent rescue", &feat.supported_rw_features)],
        )?;

        let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
        let has_store_or_erofs = mountinfo
            .lines()
            .any(|l| l.contains(" ext4 ") || l.contains(" erofs ") || l.contains(" overlay "));
        ensure!(
            !has_store_or_erofs,
            "rescue environment unexpectedly mounted ext4/erofs/overlay"
        );

        let _ = Command::new("/usr/bin/zpool")
            .args(["export", &boot_identity.pool_name])
            .status();
        Ok(feat.openzfs_version)
    })() {
        Ok(openzfs_version) => RescueSmokeReport {
            ok: true,
            mode: "rescue-smoke",
            kernel_release: krel,
            pool_name: boot_identity.pool_name.clone(),
            pool_guid: boot_identity.pool_guid.clone(),
            openzfs_version,
            i9_verified: true,
            seed_store_mounted: false,
            erofs_mounted: false,
            error: None,
        },
        Err(err) => RescueSmokeReport {
            ok: false,
            mode: "rescue-smoke",
            kernel_release: krel,
            pool_name: boot_identity.pool_name.clone(),
            pool_guid: boot_identity.pool_guid.clone(),
            openzfs_version: String::new(),
            i9_verified: false,
            seed_store_mounted: false,
            erofs_mounted: false,
            error: Some(format!("{err:#}")),
        },
    }
}
