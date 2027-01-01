//! Single shared owner of verified composefs product mount provenance checks
//! (`base` at `/usr`, `apps` at `/opt/loam/apps/<hex>`, `config` at
//! `/opt/loam/configs/<hex>`), used by both `loam-switch` and `loam-boot`
//! (`M2_SPEC.md` §6.3, `M3_SPEC.md` §6.4).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

use crate::boot_trial::RUN_LOAM_ROOT;
use crate::durable::{read_confined_root_owned_file_under, statx_mnt_id_unique};
use crate::manifests::{MOUNT_REGISTRY_SCHEMA, VerifiedMountRegistry};
use crate::seed::strip_digest_prefix;

pub const MOUNTS_REGISTRY_FILE: &str = "mounts.json";

#[derive(Debug, PartialEq, Eq)]
pub enum MountInfoState {
    Absent,
    VerifiedSingle,
    Invalid(String),
}

/// Computes the canonical verified mountpoint path for `kind` (`base`, `apps`,
/// or `config`) and its signed `fsverity-sha256:<hex>` digest.
pub fn expected_product_mount_path(kind: &str, verity_digest: &str) -> Result<PathBuf> {
    let hex = strip_digest_prefix(verity_digest, "fsverity-sha256:")
        .with_context(|| format!("invalid {kind} verity digest"))?;
    match kind {
        "base" => Ok(PathBuf::from("/usr")),
        "apps" => Ok(PathBuf::from("/opt/loam/apps").join(hex)),
        "config" => Ok(PathBuf::from("/opt/loam/configs").join(hex)),
        other => bail!("unsupported product kind '{other}'"),
    }
}

/// Loads and validates `/run/loam/mounts.json` for `live_kboot`.
pub fn load_verified_mount_registry(live_kboot: &str) -> Result<VerifiedMountRegistry> {
    load_verified_mount_registry_under(Path::new(RUN_LOAM_ROOT), live_kboot, true)
}

pub fn load_verified_mount_registry_under(
    run_loam_root: &Path,
    live_kboot: &str,
    require_root_owned: bool,
) -> Result<VerifiedMountRegistry> {
    let raw = if require_root_owned {
        read_confined_root_owned_file_under(run_loam_root, Path::new(MOUNTS_REGISTRY_FILE))
            .context("reading /run/loam/mounts.json")?
    } else {
        fs::read(run_loam_root.join(MOUNTS_REGISTRY_FILE)).context("reading mounts.json")?
    };
    let reg: VerifiedMountRegistry =
        serde_json::from_slice(&raw).context("parsing /run/loam/mounts.json")?;
    ensure!(
        reg.schema == MOUNT_REGISTRY_SCHEMA && reg.kernel_boot_id == live_kboot,
        "mounts.json schema/kernel_boot_id mismatch (schema={}, kboot='{}', expected '{live_kboot}')",
        reg.schema,
        reg.kernel_boot_id
    );
    Ok(reg)
}

/// Verifies that `target` equals the signed digest-derived mountpoint path
/// (`/usr` for `base`, `/opt/loam/apps/<hex>` for `apps`,
/// `/opt/loam/configs/<hex>` for `config`), appears as a single verified
/// read-only `verity=require` overlay in `/proc/self/mountinfo` (with no
/// stacked or nested descendant mounts), matches `/run/loam/mounts.json`, and
/// retains the exact registered `STATX_MNT_ID_UNIQUE`.
pub fn verify_registered_mount_provenance(
    kind: &str,
    verity_digest: &str,
    target: &Path,
    registry: &VerifiedMountRegistry,
) -> Result<()> {
    let expected = expected_product_mount_path(kind, verity_digest)?;
    ensure!(
        target == expected,
        "{kind} mount target '{}' != signed digest path '{}'",
        target.display(),
        expected.display()
    );
    let target_str = target.to_string_lossy();
    let mountinfo =
        fs::read_to_string("/proc/self/mountinfo").context("reading /proc/self/mountinfo")?;
    match inspect_mountinfo_for_target(&mountinfo, target_str.as_ref()) {
        MountInfoState::VerifiedSingle => {}
        other => bail!("mount provenance check failed at '{target_str}': {other:?}"),
    }
    let rec = registry.mounts.get(target_str.as_ref()).with_context(|| {
        format!("unregistered pre-existing mount at '{target_str}' (absent from mounts.json)")
    })?;
    ensure!(
        rec.kind == kind && rec.erofs_verity_digest == verity_digest,
        "mount registry mismatch at '{target_str}': expected ({kind}, {verity_digest}), found ({}, {})",
        rec.kind,
        rec.erofs_verity_digest
    );
    let live_id = statx_mnt_id_unique(target, true)
        .with_context(|| format!("statx_mnt_id_unique('{target_str}')"))?;
    ensure!(
        live_id == rec.mnt_id_unique,
        "substituted mount at '{target_str}': live STATX_MNT_ID_UNIQUE {live_id} != registered {}",
        rec.mnt_id_unique
    );
    Ok(())
}

/// Inspects `/proc/self/mountinfo` lines for `target`, parsing literal ASCII
/// space separators (`R2-2`), rejecting stacked mounts (>1 line), nested
/// descendant mounts strictly beneath `target`, non-overlay fstypes, writable
/// mounts, missing `verity=require`, or any `upperdir=` option (`M2-E8f`).
pub fn inspect_mountinfo_for_target(mountinfo: &str, target: &str) -> MountInfoState {
    let nested_prefix = format!("{target}/");
    let mut matched: Vec<&str> = Vec::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 10 {
            continue;
        }
        let mp = unescape_mountinfo_path(fields[4]);
        if mp == target {
            matched.push(line);
        } else if mp.starts_with(&nested_prefix) {
            return MountInfoState::Invalid(format!(
                "nested descendant mount detected at '{mp}' beneath verified product root '{target}'"
            ));
        }
    }
    if matched.is_empty() {
        return MountInfoState::Absent;
    }
    if matched.len() > 1 {
        return MountInfoState::Invalid(format!(
            "stacked mounts detected ({} entries at '{target}')",
            matched.len()
        ));
    }
    let line = matched[0];
    let fields: Vec<&str> = line.split(' ').collect();
    if fields.len() < 10 {
        return MountInfoState::Invalid("malformed mountinfo line with too few fields".into());
    }
    let mount_opts: Vec<&str> = fields[5].split(',').collect();
    let Some(sep) = fields.iter().skip(6).position(|&f| f == "-").map(|i| i + 6) else {
        return MountInfoState::Invalid("malformed mountinfo line missing '-'".into());
    };
    if fields.len() < sep + 4 {
        return MountInfoState::Invalid("malformed mountinfo line after '-'".into());
    }
    let fstype = fields[sep + 1];
    let super_opts: Vec<&str> = fields[sep + 3].split(',').collect();

    if fstype != "overlay" {
        return MountInfoState::Invalid(format!("expected overlay fstype, got '{fstype}'"));
    }
    if !mount_opts.contains(&"ro") || !super_opts.contains(&"ro") {
        return MountInfoState::Invalid(format!(
            "mount is not read-only (mount_opts={}, super_opts={})",
            fields[5],
            fields[sep + 3]
        ));
    }
    if !super_opts.contains(&"verity=require") {
        return MountInfoState::Invalid(format!(
            "mount missing verity=require (super_opts={})",
            fields[sep + 3]
        ));
    }
    if super_opts.iter().any(|o| o.starts_with("upperdir=")) {
        return MountInfoState::Invalid(format!(
            "read-only composefs mount has upperdir ({})",
            fields[sep + 3]
        ));
    }
    MountInfoState::VerifiedSingle
}

fn unescape_mountinfo_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
            && let Ok(code) = u8::from_str_radix(&raw[i + 1..i + 4], 8)
        {
            out.push(char::from(code));
            i += 4;
            continue;
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_checker_accepts_verified_ro_overlay_and_rejects_stacked_rw_or_missing_verity() {
        let good = "101 29 0:55 / /opt/loam/configs/abcd ro,relatime shared:44 - overlay overlay ro,lowerdir+=/run/loam/store/repo/objects,verity=require\n";
        assert_eq!(
            inspect_mountinfo_for_target(good, "/opt/loam/configs/abcd"),
            MountInfoState::VerifiedSingle
        );
        assert_eq!(
            inspect_mountinfo_for_target(good, "/opt/loam/configs/other"),
            MountInfoState::Absent
        );

        let stacked = format!("{good}{good}");
        assert!(matches!(
            inspect_mountinfo_for_target(&stacked, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));

        let no_verity =
            "101 29 0:55 / /opt/loam/configs/abcd ro,relatime - overlay overlay ro,lowerdir+=/x\n";
        assert!(matches!(
            inspect_mountinfo_for_target(no_verity, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));

        let rw = "101 29 0:55 / /opt/loam/configs/abcd rw,relatime - overlay overlay ro,verity=require\n";
        assert!(matches!(
            inspect_mountinfo_for_target(rw, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));

        let upper = "101 29 0:55 / /opt/loam/configs/abcd ro,relatime - overlay overlay ro,verity=require,upperdir=/tmp/u\n";
        assert!(matches!(
            inspect_mountinfo_for_target(upper, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));

        let nested = format!(
            "{good}102 101 0:56 /root\u{00a0}dir /opt/loam/configs/abcd/etc ro,relatime - tmpfs tmpfs ro\n"
        );
        assert!(matches!(
            inspect_mountinfo_for_target(&nested, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));

        let h = "a".repeat(64);
        let d = format!("fsverity-sha256:{h}");
        assert_eq!(
            expected_product_mount_path("base", &d).unwrap(),
            PathBuf::from("/usr")
        );
        assert_eq!(
            expected_product_mount_path("apps", &d).unwrap(),
            PathBuf::from(format!("/opt/loam/apps/{h}"))
        );
        assert_eq!(
            expected_product_mount_path("config", &d).unwrap(),
            PathBuf::from(format!("/opt/loam/configs/{h}"))
        );
    }
}
