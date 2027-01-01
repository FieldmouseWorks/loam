//! Dual-ESP divergence audit, canonical `grub.cfg`/`grubenv` synchronization,
//! and durable `/persist/var/lib/loam/boot-payloads/` convergence (`M3_SPEC.md`
//! §6.1, §6.2, §6.4).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use loam_core::boot_auth::{AuthorizedDeployments, SEEDS_REL_DIR};
use loam_core::boot_trial::{BOOT_PAYLOADS_REL_DIR, RescueManifest, verify_rescue_manifest};
use loam_core::disk::{BootIdentity, DiskLayout};
use loam_core::durable::{
    open_confined_dir_under, read_confined_root_owned_file_under,
    write_atomic_durable_no_chmod_under,
};
use loam_core::grub_cfg::{GrubBootEntry, GrubCfgInputs, render_grub_cfg};
use loam_core::grubenv::{GrubEnv, read_grubenv_confined, write_grubenv_atomic};
use loam_core::seed::{
    SeedManifest, TrustExpectation, sha256_hex, strip_digest_prefix, verify_seed,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct EspAuditSummary {
    pub mounted_esps: Vec<String>,
    pub missing_esps: Vec<String>,
    pub esp_degraded: bool,
    pub esp_divergent: bool,
    pub divergence_reasons: Vec<String>,
    pub canonical_grub_cfg_sha256: String,
}

#[derive(Debug, Clone)]
pub struct ExpectedBootPayload {
    pub boot_id_hex: String,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub microcode_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CanonicalEspExpectation {
    pub grub_cfg_text: String,
    pub grub_cfg_sha256: String,
    pub boots: Vec<ExpectedBootPayload>,
    pub rescue_manifest: RescueManifest,
    pub rescue_manifest_bytes: Vec<u8>,
}

/// Builds the complete canonical ESP expectation purely from `authorized.json`,
/// `boot-identity.json`, persisted signed Seeds under `/persist/var/lib/loam/seeds/`,
/// and the persisted signed `/persist/var/lib/loam/boot-payloads/rescue/rescue-manifest.json`.
pub fn build_canonical_esp_expectation(
    persist_root: &Path,
    authorized: &AuthorizedDeployments,
    boot_identity: &BootIdentity,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<CanonicalEspExpectation> {
    let mut ordered_boot_ids: Vec<(String, String, &'static str)> = Vec::new();
    let mut seen_boot_ids = BTreeSet::new();

    for (opt_id, role_label) in [
        (Some(authorized.active_boot_id.as_str()), "confirmed"),
        (authorized.previous_boot_id.as_deref(), "fallback"),
        (authorized.pinned_boot_id.as_deref(), "pinned"),
    ] {
        if let Some(id) = opt_id
            && seen_boot_ids.insert(id.to_string())
        {
            let slot = authorized
                .deployments
                .get(id)
                .with_context(|| format!("missing deployment slot for '{id}'"))?;
            ordered_boot_ids.push((id.to_string(), slot.current_confirmed.clone(), role_label));
        }
    }
    for (boot_id, staged) in &authorized.staged_boots {
        if seen_boot_ids.insert(boot_id.clone()) {
            ordered_boot_ids.push((boot_id.clone(), staged.seed_sha256.clone(), "staged"));
        }
    }

    let mut boots = Vec::with_capacity(ordered_boot_ids.len());
    let mut grub_entries = Vec::with_capacity(ordered_boot_ids.len());
    for (boot_id, seed_sha256, role_label) in ordered_boot_ids {
        let seed_rel = Path::new(SEEDS_REL_DIR).join(format!("{seed_sha256}.json"));
        let seed_bytes = read_confined_root_owned_file_under(persist_root, &seed_rel)
            .with_context(|| format!("reading persisted seed {}", seed_rel.display()))?;
        let seed: SeedManifest = verify_seed(&seed_bytes, &seed_sha256, pubkey, expectation, None)
            .map_err(|e| anyhow::anyhow!("verifying persisted seed {seed_sha256}: {e}"))?;
        let boot_id_hex = strip_digest_prefix(&boot_id, "sha256:")?.to_string();
        let has_microcode = seed.products.base.microcode_sha256.is_some();
        grub_entries.push(GrubBootEntry {
            boot_id: boot_id.clone(),
            role_label: role_label.to_string(),
            has_microcode,
        });
        boots.push(ExpectedBootPayload {
            boot_id_hex,
            kernel_sha256: seed.products.base.kernel_sha256,
            initrd_sha256: seed.products.base.initrd_sha256,
            microcode_sha256: seed.products.base.microcode_sha256,
        });
    }

    let rescue_manifest_rel = Path::new(BOOT_PAYLOADS_REL_DIR)
        .join("rescue")
        .join("rescue-manifest.json");
    let rescue_manifest_bytes =
        read_confined_root_owned_file_under(persist_root, &rescue_manifest_rel)
            .context("reading persisted rescue-manifest.json")?;
    let rescue_manifest = verify_rescue_manifest(
        &rescue_manifest_bytes,
        pubkey,
        expectation,
        authorized.min_rescue_epoch,
    )
    .context("verifying persisted rescue-manifest.json")?;

    let grub_cfg_text = render_grub_cfg(&GrubCfgInputs {
        host: boot_identity.host.clone(),
        pool_name: boot_identity.pool_name.clone(),
        store_backend: boot_identity.store_backend,
        default_boot_id: authorized.active_boot_id.clone(),
        entries: grub_entries,
        rescue_has_microcode: rescue_manifest.microcode_sha256.is_some(),
        timeout_secs: 3,
    })?;
    let grub_cfg_sha256 = sha256_hex(grub_cfg_text.as_bytes());

    Ok(CanonicalEspExpectation {
        grub_cfg_text,
        grub_cfg_sha256,
        boots,
        rescue_manifest,
        rescue_manifest_bytes,
    })
}

/// Returns the list of currently mounted ESP mountpoints and missing ESP
/// mountpoints based on `/proc/self/mountinfo` and `disk-layout.json`.
pub fn detect_mounted_esps(layout: &DiskLayout) -> Result<(Vec<String>, Vec<String>)> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .context("reading /proc/self/mountinfo for ESP mount detection")?;
    let mounted_targets: BTreeSet<&str> = mountinfo
        .lines()
        .filter_map(|line| line.split_whitespace().nth(4))
        .collect();

    let mut mounted = Vec::new();
    let mut missing = Vec::new();
    for m in &layout.members {
        if mounted_targets.contains(m.esp_mount.as_str()) {
            mounted.push(m.esp_mount.clone());
        } else {
            missing.push(m.esp_mount.clone());
        }
    }
    Ok((mounted, missing))
}

/// Audits all currently mounted ESPs against canonical shared payloads
/// (`grub.cfg`, clean `grubenv`, `/loam/boots/*`, `/loam/rescue/*`).
pub fn audit_mounted_esps(
    layout: &DiskLayout,
    expected: &CanonicalEspExpectation,
    require_empty_next_entry: bool,
) -> Result<EspAuditSummary> {
    let (mounted_esps, missing_esps) = detect_mounted_esps(layout)?;
    let esp_degraded = !missing_esps.is_empty();
    let mut reasons = Vec::new();

    if mounted_esps.is_empty() {
        reasons.push("no ESP mountpoints are currently mounted".to_string());
    }

    for esp_mp in &mounted_esps {
        let esp_root = Path::new(esp_mp);
        audit_single_esp(esp_root, expected, require_empty_next_entry, &mut reasons);
    }

    Ok(EspAuditSummary {
        mounted_esps,
        missing_esps,
        esp_degraded,
        esp_divergent: !reasons.is_empty(),
        divergence_reasons: reasons,
        canonical_grub_cfg_sha256: expected.grub_cfg_sha256.clone(),
    })
}

fn audit_single_esp(
    esp_root: &Path,
    expected: &CanonicalEspExpectation,
    require_empty_next_entry: bool,
    reasons: &mut Vec<String>,
) {
    let label = esp_root.display();
    match fs::read(esp_root.join("grub/grub.cfg")) {
        Ok(bytes) => {
            let actual = sha256_hex(&bytes);
            if actual != expected.grub_cfg_sha256 {
                reasons.push(format!(
                    "{label}/grub/grub.cfg sha256 mismatch (got {actual}, expected {})",
                    expected.grub_cfg_sha256
                ));
            }
        }
        Err(e) => reasons.push(format!("{label}/grub/grub.cfg unreadable: {e}")),
    }

    match read_grubenv_confined(esp_root, Path::new("grub/grubenv")) {
        Ok(env) => {
            if require_empty_next_entry && env.next_entry().is_some() {
                reasons.push(format!(
                    "{label}/grub/grubenv has non-empty next_entry={:?}",
                    env.next_entry()
                ));
            }
        }
        Err(e) => reasons.push(format!("{label}/grub/grubenv invalid: {e:#}")),
    }

    for boot in &expected.boots {
        let dir = esp_root.join("loam/boots").join(&boot.boot_id_hex);
        check_file_sha_prefixed(&dir.join("vmlinuz"), &boot.kernel_sha256, reasons);
        check_file_sha_prefixed(&dir.join("initrd"), &boot.initrd_sha256, reasons);
        if let Some(ucode_sha) = &boot.microcode_sha256 {
            check_file_sha_prefixed(&dir.join("microcode.img"), ucode_sha, reasons);
        }
    }

    let rescue_dir = esp_root.join("loam/rescue");
    check_file_sha_prefixed(
        &rescue_dir.join("vmlinuz"),
        &expected.rescue_manifest.kernel_sha256,
        reasons,
    );
    check_file_sha_prefixed(
        &rescue_dir.join("initrd"),
        &expected.rescue_manifest.initrd_sha256,
        reasons,
    );
    if let Some(ucode_sha) = &expected.rescue_manifest.microcode_sha256 {
        check_file_sha_prefixed(&rescue_dir.join("microcode.img"), ucode_sha, reasons);
    }
    check_file_sha_raw(
        &rescue_dir.join("rescue-manifest.json"),
        &sha256_hex(&expected.rescue_manifest_bytes),
        reasons,
    );
}

fn check_file_sha_prefixed(path: &Path, expected_prefixed: &str, reasons: &mut Vec<String>) {
    match strip_digest_prefix(expected_prefixed, "sha256:") {
        Ok(hex) => check_file_sha_raw(path, hex, reasons),
        Err(e) => reasons.push(format!(
            "{} has malformed expected digest '{expected_prefixed}': {e:#}",
            path.display()
        )),
    }
}

fn check_file_sha_raw(path: &Path, expected_hex: &str, reasons: &mut Vec<String>) {
    match fs::read(path) {
        Ok(bytes) => {
            let actual = sha256_hex(&bytes);
            if actual != expected_hex {
                reasons.push(format!(
                    "{} sha256 mismatch (got {actual}, expected {expected_hex})",
                    path.display()
                ));
            }
        }
        Err(e) => reasons.push(format!("{} unreadable: {e}", path.display())),
    }
}

/// Converges all currently mounted ESPs from durable verified
/// `/persist/var/lib/loam/boot-payloads/` plus canonical `grub.cfg` and clean
/// 1024-byte `grubenv` (`M3_SPEC.md` §6.1, §6.4). Caller must hold `esp.lock`.
pub fn repair_mounted_esps(
    persist_root: &Path,
    layout: &DiskLayout,
    expected: &CanonicalEspExpectation,
    clear_next_entry: bool,
) -> Result<Vec<String>> {
    let (mounted_esps, _) = detect_mounted_esps(layout)?;
    ensure!(
        !mounted_esps.is_empty(),
        "cannot repair ESPs: no ESP mountpoints are currently mounted"
    );

    let payloads_root = persist_root.join(BOOT_PAYLOADS_REL_DIR);
    let mut verified_boots: BTreeMap<String, Vec<(&'static str, Vec<u8>)>> = BTreeMap::new();
    for boot in &expected.boots {
        let src_dir = payloads_root.join("boots").join(&boot.boot_id_hex);
        let mut files = vec![
            (
                "vmlinuz",
                read_verified_payload(&src_dir, "vmlinuz", &boot.kernel_sha256)?,
            ),
            (
                "initrd",
                read_verified_payload(&src_dir, "initrd", &boot.initrd_sha256)?,
            ),
        ];
        if let Some(ucode_sha) = &boot.microcode_sha256 {
            files.push((
                "microcode.img",
                read_verified_payload(&src_dir, "microcode.img", ucode_sha)?,
            ));
        }
        verified_boots.insert(boot.boot_id_hex.clone(), files);
    }

    let rescue_src = payloads_root.join("rescue");
    let mut rescue_files = vec![
        (
            "vmlinuz",
            read_verified_payload(
                &rescue_src,
                "vmlinuz",
                &expected.rescue_manifest.kernel_sha256,
            )?,
        ),
        (
            "initrd",
            read_verified_payload(
                &rescue_src,
                "initrd",
                &expected.rescue_manifest.initrd_sha256,
            )?,
        ),
        (
            "rescue-manifest.json",
            expected.rescue_manifest_bytes.clone(),
        ),
    ];
    if let Some(ucode_sha) = &expected.rescue_manifest.microcode_sha256 {
        rescue_files.push((
            "microcode.img",
            read_verified_payload(&rescue_src, "microcode.img", ucode_sha)?,
        ));
    }

    let clean_env = GrubEnv::new();
    for esp_mp in &mounted_esps {
        let esp_root = Path::new(esp_mp);
        let grub_dir = esp_root.join("grub");
        fs::create_dir_all(&grub_dir)?;
        for (boot_hex, files) in &verified_boots {
            let dst_dir = esp_root.join("loam/boots").join(boot_hex);
            fs::create_dir_all(&dst_dir)?;
            for (name, data) in files {
                write_atomic_durable_no_chmod_under(&dst_dir, Path::new(name), data)?;
            }
        }
        let rescue_dst = esp_root.join("loam/rescue");
        fs::create_dir_all(&rescue_dst)?;
        for (name, data) in &rescue_files {
            write_atomic_durable_no_chmod_under(&rescue_dst, Path::new(name), data)?;
        }
        write_atomic_durable_no_chmod_under(
            &grub_dir,
            Path::new("grub.cfg"),
            expected.grub_cfg_text.as_bytes(),
        )?;
        if clear_next_entry {
            write_grubenv_atomic(esp_root, Path::new("grub/grubenv"), &clean_env)?;
        }
    }
    rustix::fs::sync();
    Ok(mounted_esps)
}

/// Clears `next_entry` on all currently mounted ESPs without touching other payloads.
pub fn clear_next_entry_on_mounted_esps(layout: &DiskLayout) -> Result<Vec<String>> {
    let (mounted_esps, _) = detect_mounted_esps(layout)?;
    let clean_env = GrubEnv::new();
    for esp_mp in &mounted_esps {
        let esp_root = Path::new(esp_mp);
        if esp_root.join("grub").is_dir() {
            write_grubenv_atomic(esp_root, Path::new("grub/grubenv"), &clean_env)?;
        }
    }
    rustix::fs::sync();
    Ok(mounted_esps)
}

fn read_verified_payload(dir: &Path, name: &str, expected_prefixed: &str) -> Result<Vec<u8>> {
    let expected_hex = strip_digest_prefix(expected_prefixed, "sha256:")
        .with_context(|| format!("invalid expected sha256 digest '{expected_prefixed}'"))?;
    let bytes = read_confined_root_owned_file_under(dir, Path::new(name))
        .with_context(|| format!("reading durable payload {}/{name}", dir.display()))?;
    let actual = sha256_hex(&bytes);
    ensure!(
        actual == expected_hex,
        "durable payload {}/{name} sha256 mismatch (got {actual}, expected {expected_hex})",
        dir.display()
    );
    Ok(bytes)
}

/// Collects a bounded summary of any crash files under `/var/lib/systemd/pstore/`.
pub fn collect_pstore_summary() -> Option<loam_core::boot_trial::PstoreSummary> {
    let dir = Path::new("/var/lib/systemd/pstore");
    let entries = fs::read_dir(dir).ok()?;
    let mut files = Vec::new();
    let mut excerpt = String::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().ok().is_some_and(|ft| ft.is_file()) {
            files.push(name.clone());
            if excerpt.len() < 2048
                && let Ok(bytes) = fs::read(entry.path())
            {
                let text = String::from_utf8_lossy(&bytes);
                let remaining = 2048usize.saturating_sub(excerpt.len());
                excerpt.push_str(&text.chars().take(remaining).collect::<String>());
            }
        }
    }
    files.sort();
    if files.is_empty() {
        None
    } else {
        Some(loam_core::boot_trial::PstoreSummary { files, excerpt })
    }
}

/// Ensures `/persist/var/lib/loam/boot-payloads` permissions and returns path.
#[allow(dead_code)]
pub fn ensure_payloads_dir(persist_root: &Path) -> Result<PathBuf> {
    let _ = open_confined_dir_under(persist_root, Path::new(BOOT_PAYLOADS_REL_DIR), true, 0o755)?;
    let p = persist_root.join(BOOT_PAYLOADS_REL_DIR);
    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
    Ok(p)
}

/// Helper to stop `loam-trial-watchdog.timer` after durable trial promotion.
pub fn stop_trial_watchdog_timer() {
    let _ = Command::new("/usr/bin/systemctl")
        .args(["stop", "loam-trial-watchdog.timer"])
        .status();
}

/// Helper to trigger an immediate forced reboot on unrecoverable trial timeout
/// or failed trial settlement.
pub fn force_reboot_now() -> ! {
    let _ = Command::new("/usr/bin/systemctl")
        .args(["--no-block", "reboot", "--force"])
        .status();
    rustix::fs::sync();
    let _ = rustix::system::reboot(rustix::system::RebootCommand::Restart);
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// Helper to bail with a clear error when disk-layout cannot be loaded.
pub fn load_disk_layout(persist_root: &Path) -> Result<DiskLayout> {
    let raw = read_confined_root_owned_file_under(
        persist_root,
        Path::new(loam_core::boot_trial::DISK_LAYOUT_REL_PATH),
    )
    .context("reading /persist/var/lib/loam/disk-layout.json")?;
    let layout: DiskLayout = serde_json::from_slice(&raw).context("parsing disk-layout.json")?;
    layout.validate()?;
    Ok(layout)
}

/// Queries `zpool get -Hp -o property,value all <pool>` and checks pool health.
pub fn query_zpool_health_and_properties(pool_name: &str) -> Result<(String, String)> {
    let health_out = Command::new("/usr/bin/zpool")
        .args(["get", "-Hp", "-o", "value", "health", pool_name])
        .output()
        .with_context(|| format!("running zpool get health {pool_name}"))?;
    ensure!(
        health_out.status.success(),
        "zpool get health {pool_name} failed: {}",
        String::from_utf8_lossy(&health_out.stderr)
    );
    let health = String::from_utf8_lossy(&health_out.stdout)
        .trim()
        .to_string();
    ensure!(
        health == "ONLINE" || health == "DEGRADED",
        "pool '{pool_name}' unhealthy: health='{health}'"
    );

    let props_out = Command::new("/usr/bin/zpool")
        .args(["get", "-Hp", "-o", "property,value", "all", pool_name])
        .output()
        .with_context(|| format!("running zpool get all {pool_name}"))?;
    ensure!(
        props_out.status.success(),
        "zpool get all {pool_name} failed: {}",
        String::from_utf8_lossy(&props_out.stderr)
    );
    let props_text = String::from_utf8(props_out.stdout).context("non-UTF8 zpool properties")?;
    Ok((health, props_text))
}
