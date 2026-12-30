use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs};
use composefs::fsverity::{
    Algorithm, CompareVerityError, FsVerityHashValue, MeasureVerityError, Sha256HashValue,
};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::{
    ImageNotFound, IntegrityPolicy, Repository, RepositoryConfig, VerityState,
};
use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile, Stat};
use rustix::fs::CWD;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::sys;

pub const REPORT_BEGIN: &str = "LOAM_REPORT_BEGIN";
pub const REPORT_END: &str = "LOAM_REPORT_END";

const STORE_DEV: &str = "/dev/vda";
const STORE_MNT: &str = "/mnt/store";
const REPO_PATH: &str = "/mnt/store/repo";
const VIEW_MNT: &str = "/mnt/view";
const PAYLOAD_NAME: &str = "payload.bin";
const PAYLOAD_SIZE: usize = 65_536;

#[derive(Debug, Serialize)]
pub struct SetupReport {
    pub ok: bool,
    pub mode: &'static str,
    pub kernel_release: String,
    pub img_a_digest: String,
    pub img_b_digest: String,
    pub obj_a_digest: String,
    pub obj_b_digest: String,
    pub obj_a_first_block: u64,
    pub payload_a_sha256: String,
    pub payload_size: usize,
}

#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    pub detected_insecure: Option<bool>,
    pub failed_phase: Option<String>,
    pub error_kind: Option<String>,
    pub errno: Option<i32>,
    pub error: Option<String>,
    pub mount_line: Option<String>,
    pub payload_sha256: Option<String>,
    pub bytes_read: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct TamperReport {
    pub ok: bool,
    pub case_name: String,
    pub kernel_release: String,
}

#[derive(Debug, Serialize)]
pub struct FatalReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    pub error: String,
}

pub fn emit_report<T: Serialize>(report: &T) {
    let json = serde_json::to_string(report)
        .unwrap_or_else(|e| format!(r#"{{"ok":false,"error":"serialize report failed: {e}"}}"#));
    println!("\n{REPORT_BEGIN}\n{json}\n{REPORT_END}");
}

pub fn payload_a_bytes() -> Vec<u8> {
    deterministic_payload(b"LOAM-SPIKE0-EXTERNAL-PAYLOAD-A-V1\n", 131, 3, 0x5a)
}

pub fn payload_b_bytes() -> Vec<u8> {
    deterministic_payload(b"LOAM-SPIKE0-EXTERNAL-PAYLOAD-B-V1\n", 197, 5, 0xa5)
}

fn deterministic_payload(prefix: &[u8], mult: usize, shift: u32, xor_byte: u8) -> Vec<u8> {
    let mut out = vec![0u8; PAYLOAD_SIZE];
    out[..prefix.len()].copy_from_slice(prefix);
    for (i, slot) in out.iter_mut().enumerate().skip(prefix.len()) {
        *slot = ((i.wrapping_mul(mult)) ^ (i >> shift) ^ usize::from(xor_byte)) as u8;
    }
    out
}

pub fn run_setup() -> Result<SetupReport> {
    sys::wait_for_device(Path::new(STORE_DEV), Duration::from_secs(5))?;

    let mkfs = Command::new("/usr/bin/mke2fs")
        .args(["-t", "ext4", "-O", "verity", "-b", "4096", "-F", STORE_DEV])
        .output()
        .context("running /usr/bin/mke2fs")?;
    ensure!(
        mkfs.status.success(),
        "mke2fs failed ({}): {}",
        mkfs.status,
        String::from_utf8_lossy(&mkfs.stderr)
    );

    sys::mount_ext4(STORE_DEV, STORE_MNT, false)?;

    let payload_a = payload_a_bytes();
    let payload_b = payload_b_bytes();
    let payload_a_sha256 = sha256_hex(&payload_a);

    let (img_a, obj_a, img_b, obj_b) = {
        let (repo, created) = Repository::<Sha256HashValue>::init_path(
            CWD,
            REPO_PATH,
            RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()),
        )
        .context("initializing composefs repository with verity")?;
        ensure!(created, "expected freshly created composefs repository");
        repo.require_verity()
            .context("new composefs repository failed require_verity()")?;

        let (img_a, obj_a) = build_single_external_image(&repo, PAYLOAD_NAME, &payload_a)?;
        let (img_b, obj_b) = build_single_external_image(&repo, PAYLOAD_NAME, &payload_b)?;
        (img_a, obj_a, img_b, obj_b)
    };

    rustix::fs::sync();
    sys::unmount_clean(STORE_MNT)?;

    let obj_a_rel = format!("/repo/objects/{}", object_rel_path(&obj_a.to_hex())?);
    let obj_a_first_block = query_first_block_via_debugfs(STORE_DEV, &obj_a_rel)?;

    Ok(SetupReport {
        ok: true,
        mode: "spike0-setup",
        kernel_release: sys::kernel_release(),
        img_a_digest: img_a.to_hex(),
        img_b_digest: img_b.to_hex(),
        obj_a_digest: obj_a.to_hex(),
        obj_b_digest: obj_b.to_hex(),
        obj_a_first_block,
        payload_a_sha256,
        payload_size: PAYLOAD_SIZE,
    })
}

pub fn run_verify(expected_hex: &str, explicit_only: bool) -> VerifyReport {
    let mode = if explicit_only {
        "spike0-verify-explicit-only"
    } else {
        "spike0-verify"
    }
    .to_string();
    let kernel_release = sys::kernel_release();

    if let Err(err) = sys::wait_for_device(Path::new(STORE_DEV), Duration::from_secs(5))
        .and_then(|()| sys::mount_ext4(STORE_DEV, STORE_MNT, true))
    {
        return failure_to_report(mode, kernel_release, phase_err("mount_store_ro", err, None));
    }

    let report = run_verify_mounted(&mode, &kernel_release, expected_hex, explicit_only);
    let _ = sys::unmount_clean(VIEW_MNT);
    let _ = sys::unmount_clean(STORE_MNT);
    report
}

struct PhaseFailure {
    phase: &'static str,
    err: anyhow::Error,
    error_kind: Option<&'static str>,
    errno: Option<i32>,
    detected_insecure: Option<bool>,
    mount_line: Option<String>,
}

fn phase_err(
    phase: &'static str,
    err: impl Into<anyhow::Error>,
    detected_insecure: Option<bool>,
) -> PhaseFailure {
    let err = err.into();
    let error_kind = classify_error(&err);
    let errno = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .and_then(std::io::Error::raw_os_error);
    PhaseFailure {
        phase,
        err,
        error_kind,
        errno,
        detected_insecure,
        mount_line: None,
    }
}

pub(crate) fn classify_error(err: &anyhow::Error) -> Option<&'static str> {
    for cause in err.chain() {
        if let Some(cmp) = cause.downcast_ref::<CompareVerityError>() {
            return Some(match cmp {
                CompareVerityError::DigestMismatch { .. } => "verity_digest_mismatch",
                CompareVerityError::Measure(MeasureVerityError::VerityMissing) => "verity_missing",
                CompareVerityError::Measure(MeasureVerityError::FilesystemNotSupported) => {
                    "verity_fs_unsupported"
                }
                CompareVerityError::Measure(_) => "verity_measure_error",
            });
        }
        if cause.downcast_ref::<ImageNotFound>().is_some() {
            return Some("image_not_found");
        }
    }
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
            && io_err.raw_os_error() == Some(5)
        {
            return Some("io_eio");
        }
    }
    None
}

fn failure_to_report(mode: String, kernel_release: String, fail: PhaseFailure) -> VerifyReport {
    VerifyReport {
        ok: false,
        mode,
        kernel_release,
        detected_insecure: fail.detected_insecure,
        failed_phase: Some(fail.phase.to_string()),
        error_kind: fail.error_kind.map(str::to_string),
        errno: fail.errno,
        error: Some(format!("{:#}", fail.err)),
        mount_line: fail.mount_line,
        payload_sha256: None,
        bytes_read: None,
    }
}

fn run_verify_mounted(
    mode: &str,
    kernel_release: &str,
    expected_hex: &str,
    explicit_only: bool,
) -> VerifyReport {
    match verify_phases(expected_hex, explicit_only) {
        Ok((detected_insecure, mount_line, payload_sha256, bytes_read)) => VerifyReport {
            ok: true,
            mode: mode.to_string(),
            kernel_release: kernel_release.to_string(),
            detected_insecure: Some(detected_insecure),
            failed_phase: None,
            error_kind: None,
            errno: None,
            error: None,
            mount_line: Some(mount_line),
            payload_sha256: Some(payload_sha256),
            bytes_read: Some(bytes_read),
        },
        Err(fail) => failure_to_report(mode.to_string(), kernel_release.to_string(), fail),
    }
}

fn verify_phases(
    expected_hex: &str,
    explicit_only: bool,
) -> std::result::Result<(bool, String, String, usize), PhaseFailure> {
    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, REPO_PATH)
        .map_err(|e| phase_err("open_repo", e, None))?;

    let detected_insecure = repo.is_insecure();
    if explicit_only {
        // Case 9b negative probe: confirm meta.json actually downgraded to
        // insecure before exercising Explicit(VerityState::Enabled).
        if repo.require_verity().is_ok() {
            return Err(phase_err(
                "assert_meta_downgraded",
                anyhow::anyhow!("expected plain meta.json to fail require_verity()"),
                Some(detected_insecure),
            ));
        }
    } else {
        repo.require_verity()
            .map_err(|e| phase_err("require_verity", e, Some(detected_insecure)))?;
    }

    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
        .map_err(|e| phase_err("set_policy", e, Some(detected_insecure)))?;
    let expected = Sha256HashValue::from_hex(expected_hex)
        .map_err(|e| phase_err("parse_digest", e, Some(detected_insecure)))?;
    let mnt_fd = repo
        .mount_digest(&expected, &MountOptions::default())
        .map_err(|e| phase_err("mount_digest", e, Some(detected_insecure)))?;
    mount_at(mnt_fd, CWD, VIEW_MNT)
        .map_err(|e| phase_err("mount_at", e, Some(detected_insecure)))?;
    let mount_line = verify_mount_line(VIEW_MNT)
        .map_err(|e| phase_err("check_mount_opts", e, Some(detected_insecure)))?;

    let payload_path = Path::new(VIEW_MNT).join(PAYLOAD_NAME);
    let data = fs::read(&payload_path).map_err(|io_err| {
        let errno = io_err.raw_os_error();
        let err = anyhow::Error::new(io_err).context(format!("reading {}", payload_path.display()));
        PhaseFailure {
            phase: "read_payload",
            error_kind: classify_error(&err),
            errno,
            err,
            detected_insecure: Some(detected_insecure),
            mount_line: Some(mount_line.clone()),
        }
    })?;

    let actual_sha = sha256_hex(&data);
    let expected_sha = sha256_hex(&payload_a_bytes());
    if data.len() != PAYLOAD_SIZE || actual_sha != expected_sha {
        return Err(PhaseFailure {
            phase: "verify_payload_content",
            error_kind: Some("payload_mismatch"),
            errno: None,
            err: anyhow::anyhow!(
                "payload mismatch: len={} sha={actual_sha} expected_sha={expected_sha}",
                data.len()
            ),
            detected_insecure: Some(detected_insecure),
            mount_line: Some(mount_line),
        });
    }
    Ok((detected_insecure, mount_line, actual_sha, data.len()))
}

pub fn run_tamper(cmdline: &BTreeMap<String, String>) -> Result<TamperReport> {
    let case_name = cmdline
        .get("loam.tamper")
        .context("missing loam.tamper on cmdline")?
        .clone();
    sys::wait_for_device(Path::new(STORE_DEV), Duration::from_secs(5))?;
    sys::mount_ext4(STORE_DEV, STORE_MNT, false)?;

    let res = apply_tamper(&case_name, cmdline);
    rustix::fs::sync();
    let umount_res = sys::unmount_clean(STORE_MNT);
    res?;
    umount_res?;

    Ok(TamperReport {
        ok: true,
        case_name,
        kernel_release: sys::kernel_release(),
    })
}

fn apply_tamper(case_name: &str, cmdline: &BTreeMap<String, String>) -> Result<()> {
    let repo = Path::new(REPO_PATH);
    match case_name {
        "case5-sub-erofs" => {
            let img_a = req_param(cmdline, "loam.img_a")?;
            let img_b = req_param(cmdline, "loam.img_b")?;
            let img_a_link = repo.join("images").join(img_a);
            let img_b_link = repo.join("images").join(img_b);
            let target_b = fs::read_link(&img_b_link)
                .with_context(|| format!("reading symlink {}", img_b_link.display()))?;
            fs::remove_file(&img_a_link)
                .with_context(|| format!("removing {}", img_a_link.display()))?;
            symlink(&target_b, &img_a_link).with_context(|| {
                format!(
                    "symlinking {} -> {}",
                    img_a_link.display(),
                    target_b.display()
                )
            })?;
        }
        "case6-swap-verity-obj" => {
            let obj_a = repo
                .join("objects")
                .join(object_rel_path(req_param(cmdline, "loam.obj_a")?)?);
            let obj_b = repo
                .join("objects")
                .join(object_rel_path(req_param(cmdline, "loam.obj_b")?)?);
            fs::remove_file(&obj_a).with_context(|| format!("removing {}", obj_a.display()))?;
            fs::hard_link(&obj_b, &obj_a).with_context(|| {
                format!("hardlinking {} -> {}", obj_b.display(), obj_a.display())
            })?;
        }
        "case7-swap-plain-obj" => {
            let obj_a = repo
                .join("objects")
                .join(object_rel_path(req_param(cmdline, "loam.obj_a")?)?);
            replace_with_plain_copy(&obj_a)?;
        }
        "case9a-plain-meta" => {
            replace_with_plain_copy(&repo.join("meta.json"))?;
        }
        "case9b-plain-meta-and-plain-image" => {
            let img_a = req_param(cmdline, "loam.img_a")?;
            replace_with_plain_copy(&repo.join("meta.json"))?;
            replace_with_plain_copy(&repo.join("images").join(img_a))?;
        }
        other => bail!("unknown tamper case '{other}'"),
    }
    Ok(())
}

fn replace_with_plain_copy(path: &Path) -> Result<()> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let tmp = PathBuf::from(format!("{}.plain", path.display()));
    {
        let mut f = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(&bytes)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsyncing {}", tmp.display()))?;
    }
    fs::remove_file(path).with_context(|| format!("removing {}", path.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

fn build_single_external_image(
    repo: &Repository<Sha256HashValue>,
    filename: &str,
    payload: &[u8],
) -> Result<(Sha256HashValue, Sha256HashValue)> {
    let obj_id = repo
        .ensure_object(payload)
        .context("ensuring external payload object in verity repo")?;

    let mut fs = FileSystem::<Sha256HashValue>::new(dir_stat());
    let leaf_id = fs.push_leaf(
        file_stat(),
        LeafContent::Regular(RegularFile::External(obj_id.clone(), payload.len() as u64)),
    );
    fs.root.insert(OsStr::new(filename), Inode::leaf(leaf_id));

    let validated = ValidatedFileSystem::new(fs).context("validating composefs tree")?;
    let erofs_bytes = mkfs_erofs(&validated);
    let image_id = repo
        .write_image(None, &erofs_bytes)
        .context("writing composefs EROFS image to repo")?;
    Ok((image_id, obj_id))
}

fn dir_stat() -> Stat {
    Stat {
        st_mode: 0o755,
        st_uid: 0,
        st_gid: 0,
        st_mtim_sec: 0,
        st_mtim_nsec: 0,
        xattrs: BTreeMap::new(),
    }
}

fn file_stat() -> Stat {
    Stat {
        st_mode: 0o644,
        st_uid: 0,
        st_gid: 0,
        st_mtim_sec: 0,
        st_mtim_nsec: 0,
        xattrs: BTreeMap::new(),
    }
}

pub(crate) fn verify_mount_line(mountpoint: &str) -> Result<String> {
    let mounts = fs::read_to_string("/proc/mounts").context("reading /proc/mounts")?;
    let line = mounts
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some(mountpoint))
        .with_context(|| format!("mountpoint {mountpoint} not found in /proc/mounts"))?
        .to_string();
    let mut parts = line.split_whitespace();
    let fstype = parts.nth(2).unwrap_or("");
    let opts = parts.next().unwrap_or("");
    let opt_list: Vec<&str> = opts.split(',').collect();
    ensure!(
        fstype == "overlay",
        "expected overlay mount, got '{fstype}'"
    );
    ensure!(opt_list.contains(&"ro"), "expected ro mount, got '{opts}'");
    ensure!(
        opt_list.contains(&"verity=require"),
        "expected verity=require mount option, got '{opts}'"
    );
    ensure!(
        !opt_list.iter().any(|o| o.starts_with("upperdir=")),
        "read-only composefs mount must not have upperdir: '{opts}'"
    );
    Ok(line)
}

fn query_first_block_via_debugfs(device: &str, ext4_path: &str) -> Result<u64> {
    // Use `bmap <path> 0` (logical data block 0) so multi-extent files never
    // return an ext4 extent-tree metadata block.
    let out = Command::new("/usr/bin/debugfs")
        .args(["-R", &format!("bmap {ext4_path} 0"), device])
        .output()
        .context("running /usr/bin/debugfs bmap")?;
    ensure!(
        out.status.success(),
        "debugfs bmap failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_debugfs_first_block(&stdout)
        .with_context(|| format!("parsing debugfs bmap output for {ext4_path}: '{stdout}'"))
}

pub fn parse_debugfs_first_block(stdout: &str) -> Result<u64> {
    let first = stdout
        .split_whitespace()
        .next()
        .context("debugfs returned empty blocks list")?;
    let blk: u64 = first
        .parse()
        .with_context(|| format!("invalid block number '{first}'"))?;
    ensure!(blk > 0, "expected positive physical block number, got 0");
    Ok(blk)
}

fn object_rel_path(hex_digest: &str) -> Result<String> {
    ensure!(
        hex_digest.len() == 64 && hex_digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid 64-hex digest '{hex_digest}'"
    );
    Ok(format!("{}/{}", &hex_digest[..2], &hex_digest[2..]))
}

fn req_param<'a>(cmdline: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    cmdline
        .get(key)
        .map(String::as_str)
        .with_context(|| format!("missing required cmdline parameter '{key}'"))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_debugfs_block_output() {
        assert_eq!(
            parse_debugfs_first_block("33281 33282 33283\n").unwrap(),
            33281
        );
        assert!(parse_debugfs_first_block("").is_err());
        assert!(parse_debugfs_first_block("0 1 2").is_err());
    }

    #[test]
    fn payloads_are_distinct_and_non_inline_size() {
        let a = payload_a_bytes();
        let b = payload_b_bytes();
        assert_eq!(a.len(), 65_536);
        assert_eq!(b.len(), 65_536);
        assert_ne!(a, b);
    }

    #[test]
    fn classifies_typed_composefs_and_not_found_errors() {
        let mismatch = anyhow::Error::new(CompareVerityError::DigestMismatch {
            expected: "aa".into(),
            found: "bb".into(),
        })
        .context("wrapped");
        assert_eq!(classify_error(&mismatch), Some("verity_digest_mismatch"));

        let missing = anyhow::Error::new(CompareVerityError::Measure(
            MeasureVerityError::VerityMissing,
        ))
        .context("wrapped");
        assert_eq!(classify_error(&missing), Some("verity_missing"));

        let not_found = anyhow::Error::new(ImageNotFound { name: "abc".into() }).context("wrapped");
        assert_eq!(classify_error(&not_found), Some("image_not_found"));
    }
}
