//! Dual-ESP divergence audit, canonical `grub.cfg`/`grubenv` synchronization,
//! and durable `/persist/var/lib/loam/boot-payloads/` convergence (`M3_SPEC.md`
//! §6.1, §6.2, §6.4).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use loam_core::boot_auth::{AuthorizedDeployments, SEEDS_REL_DIR, compute_boot_id};
use loam_core::boot_trial::{BOOT_PAYLOADS_REL_DIR, RescueManifest, verify_rescue_manifest};
use loam_core::disk::{BootIdentity, DiskLayout};
use loam_core::durable::{
    read_confined_file_checked_bounded, read_confined_root_owned_file_under,
    sha256_confined_root_owned_file_under_bounded, write_atomic_durable_no_chmod_under,
};
use loam_core::grub_cfg::{GrubBootEntry, GrubCfgInputs, render_grub_cfg};
use loam_core::grubenv::{GrubEnv, read_grubenv_confined, write_grubenv_atomic};
use loam_core::seed::{
    AuthPolicy, SeedManifest, TrustExpectation, sha256_hex, strip_digest_prefix, verify_seed,
};
use serde::Serialize;

/// Upper bound (256 MiB) for confined verified boot payload reads/hashes
/// (kernels, production initrds, and independent rescue initrds).
pub const MAX_BOOT_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextEntryExpectation {
    /// `next_entry` MUST be absent/empty on every mounted ESP.
    Empty,
    /// `next_entry` may be empty (already consumed) OR equal to this exact
    /// armed/active trial GRUB menu entry ID.
    EmptyOrMatching(String),
}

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
    build_canonical_esp_expectation_checked(
        persist_root,
        authorized,
        boot_identity,
        pubkey,
        expectation,
        true,
    )
}

fn collect_ordered_boot_ids(
    authorized: &AuthorizedDeployments,
) -> Result<Vec<(String, String, &'static str)>> {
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
    Ok(ordered_boot_ids)
}

fn build_canonical_esp_expectation_checked(
    persist_root: &Path,
    authorized: &AuthorizedDeployments,
    boot_identity: &BootIdentity,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    require_root_owned: bool,
) -> Result<CanonicalEspExpectation> {
    let ordered_boot_ids = collect_ordered_boot_ids(authorized)?;

    let mut boots = Vec::with_capacity(ordered_boot_ids.len());
    let mut grub_entries = Vec::with_capacity(ordered_boot_ids.len());
    for (boot_id, seed_sha256, role_label) in ordered_boot_ids {
        let seed_rel = Path::new(SEEDS_REL_DIR).join(format!("{seed_sha256}.json"));
        let seed_bytes = read_confined_file_checked_bounded(
            persist_root,
            &seed_rel,
            require_root_owned,
            false,
            16 * 1024 * 1024,
        )?
        .with_context(|| format!("missing persisted seed {}", seed_rel.display()))?;
        let policy = AuthPolicy {
            format: 1,
            min_policy_epoch: authorized.min_policy_epoch,
            authorized_seeds: Some(vec![seed_sha256.clone()]),
        };
        let seed: SeedManifest = verify_seed(
            &seed_bytes,
            &seed_sha256,
            pubkey,
            expectation,
            Some(&policy),
        )
        .map_err(|e| anyhow::anyhow!("verifying persisted seed {seed_sha256}: {e}"))?;
        let computed_boot_id = compute_boot_id(&seed)?;
        ensure!(
            computed_boot_id == boot_id,
            "persisted seed {seed_sha256} computes boot_id '{computed_boot_id}', expected '{boot_id}'"
        );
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
    let rescue_manifest_bytes = read_confined_file_checked_bounded(
        persist_root,
        &rescue_manifest_rel,
        require_root_owned,
        false,
        16 * 1024 * 1024,
    )?
    .context("missing persisted rescue-manifest.json")?;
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
    next_entry_expectation: &NextEntryExpectation,
) -> Result<EspAuditSummary> {
    let (mounted_esps, missing_esps) = detect_mounted_esps(layout)?;
    let esp_degraded = !missing_esps.is_empty();
    let mut reasons = Vec::new();

    if mounted_esps.is_empty() {
        reasons.push("no ESP mountpoints are currently mounted".to_string());
    }

    for esp_mp in &mounted_esps {
        let esp_root = Path::new(esp_mp);
        audit_single_esp(esp_root, expected, next_entry_expectation, &mut reasons);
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
    next_entry_expectation: &NextEntryExpectation,
    reasons: &mut Vec<String>,
) {
    let label = esp_root.display();
    check_file_sha_raw(
        esp_root,
        Path::new("grub/grub.cfg"),
        &expected.grub_cfg_sha256,
        reasons,
    );

    match read_grubenv_confined(esp_root, Path::new("grub/grubenv")) {
        Ok(env) => match (next_entry_expectation, env.next_entry()) {
            (NextEntryExpectation::Empty, Some(actual)) => {
                reasons.push(format!(
                    "{label}/grub/grubenv has unexpected non-empty next_entry={actual:?}"
                ));
            }
            (NextEntryExpectation::EmptyOrMatching(expected_entry), Some(actual))
                if actual != expected_entry =>
            {
                reasons.push(format!(
                    "{label}/grub/grubenv next_entry={actual:?} != expected trial entry {expected_entry:?}"
                ));
            }
            _ => {}
        },
        Err(e) => reasons.push(format!("{label}/grub/grubenv invalid: {e:#}")),
    }

    for boot in &expected.boots {
        let rel_dir = Path::new("loam/boots").join(&boot.boot_id_hex);
        check_file_sha_prefixed(
            esp_root,
            &rel_dir.join("vmlinuz"),
            &boot.kernel_sha256,
            reasons,
        );
        check_file_sha_prefixed(
            esp_root,
            &rel_dir.join("initrd"),
            &boot.initrd_sha256,
            reasons,
        );
        if let Some(ucode_sha) = &boot.microcode_sha256 {
            check_file_sha_prefixed(esp_root, &rel_dir.join("microcode.img"), ucode_sha, reasons);
        }
    }

    let rescue_rel = Path::new("loam/rescue");
    check_file_sha_prefixed(
        esp_root,
        &rescue_rel.join("vmlinuz"),
        &expected.rescue_manifest.kernel_sha256,
        reasons,
    );
    check_file_sha_prefixed(
        esp_root,
        &rescue_rel.join("initrd"),
        &expected.rescue_manifest.initrd_sha256,
        reasons,
    );
    if let Some(ucode_sha) = &expected.rescue_manifest.microcode_sha256 {
        check_file_sha_prefixed(
            esp_root,
            &rescue_rel.join("microcode.img"),
            ucode_sha,
            reasons,
        );
    }
    check_file_sha_raw(
        esp_root,
        &rescue_rel.join("rescue-manifest.json"),
        &sha256_hex(&expected.rescue_manifest_bytes),
        reasons,
    );
}

fn check_file_sha_prefixed(
    esp_root: &Path,
    rel_path: &Path,
    expected_prefixed: &str,
    reasons: &mut Vec<String>,
) {
    match strip_digest_prefix(expected_prefixed, "sha256:") {
        Ok(hex) => check_file_sha_raw(esp_root, rel_path, hex, reasons),
        Err(e) => reasons.push(format!(
            "{} has malformed expected digest '{expected_prefixed}': {e:#}",
            esp_root.join(rel_path).display()
        )),
    }
}

fn check_file_sha_raw(
    esp_root: &Path,
    rel_path: &Path,
    expected_hex: &str,
    reasons: &mut Vec<String>,
) {
    match sha256_confined_root_owned_file_under_bounded(esp_root, rel_path, MAX_BOOT_PAYLOAD_BYTES)
    {
        Ok(actual) => {
            if actual != expected_hex {
                reasons.push(format!(
                    "{} sha256 mismatch (got {actual}, expected {expected_hex})",
                    esp_root.join(rel_path).display()
                ));
            }
        }
        Err(e) => reasons.push(format!(
            "{} unreadable: {e:#}",
            esp_root.join(rel_path).display()
        )),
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

    let payloads_rel = Path::new(BOOT_PAYLOADS_REL_DIR);
    let mut verified_boots: BTreeMap<String, Vec<(&'static str, Vec<u8>)>> = BTreeMap::new();
    for boot in &expected.boots {
        let src_rel = payloads_rel.join("boots").join(&boot.boot_id_hex);
        let mut files = vec![
            (
                "vmlinuz",
                read_verified_payload(persist_root, &src_rel.join("vmlinuz"), &boot.kernel_sha256)?,
            ),
            (
                "initrd",
                read_verified_payload(persist_root, &src_rel.join("initrd"), &boot.initrd_sha256)?,
            ),
        ];
        if let Some(ucode_sha) = &boot.microcode_sha256 {
            files.push((
                "microcode.img",
                read_verified_payload(persist_root, &src_rel.join("microcode.img"), ucode_sha)?,
            ));
        }
        verified_boots.insert(boot.boot_id_hex.clone(), files);
    }

    let rescue_rel = payloads_rel.join("rescue");
    let mut rescue_files = vec![
        (
            "vmlinuz",
            read_verified_payload(
                persist_root,
                &rescue_rel.join("vmlinuz"),
                &expected.rescue_manifest.kernel_sha256,
            )?,
        ),
        (
            "initrd",
            read_verified_payload(
                persist_root,
                &rescue_rel.join("initrd"),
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
            read_verified_payload(persist_root, &rescue_rel.join("microcode.img"), ucode_sha)?,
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

fn read_verified_payload(
    persist_root: &Path,
    rel_path: &Path,
    expected_prefixed: &str,
) -> Result<Vec<u8>> {
    read_verified_payload_checked(persist_root, rel_path, expected_prefixed, true)
}

fn read_verified_payload_checked(
    persist_root: &Path,
    rel_path: &Path,
    expected_prefixed: &str,
    require_root_owned: bool,
) -> Result<Vec<u8>> {
    let expected_hex = strip_digest_prefix(expected_prefixed, "sha256:")
        .with_context(|| format!("invalid expected sha256 digest '{expected_prefixed}'"))?;
    let bytes = read_confined_file_checked_bounded(
        persist_root,
        rel_path,
        require_root_owned,
        false,
        MAX_BOOT_PAYLOAD_BYTES,
    )?
    .with_context(|| {
        format!(
            "missing durable payload {}",
            persist_root.join(rel_path).display()
        )
    })?;
    let actual = sha256_hex(&bytes);
    ensure!(
        actual == expected_hex,
        "durable payload {} sha256 mismatch (got {actual}, expected {expected_hex})",
        persist_root.join(rel_path).display()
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

pub fn run_repair_esp(json_mode: bool) -> Result<()> {
    let anchor = crate::settle::load_trust_anchor()?;
    let boot_identity = anchor
        .boot_identity
        .as_ref()
        .context("repair-esp requires trusted /run/loam/trust/boot-identity.json")?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("repair-esp requires persist_root")?,
    );
    let _esp_lock = loam_core::boot_trial::acquire_esp_lock(crate::settle::LOCK_TIMEOUT)?;
    let raw = read_confined_root_owned_file_under(
        persist_root,
        Path::new(loam_core::boot_auth::AUTHORIZED_REL_PATH),
    )?;
    let auth = AuthorizedDeployments::from_verified_bytes(&raw)?;
    let layout = load_disk_layout(persist_root)?;
    let exp = build_canonical_esp_expectation(
        persist_root,
        &auth,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let clear_next = auth.trial.is_none();
    let synced = repair_mounted_esps(persist_root, &layout, &exp, clear_next)?;
    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "synced_esps": synced,
                "grub_cfg_sha256": exp.grub_cfg_sha256,
                "cleared_next_entry": clear_next,
            })
        );
    } else {
        println!("repaired ESPs: {}", synced.join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::boot_trial::{
        RESCUE_MANIFEST_FORMAT, UnsignedRescueManifest, sign_rescue_manifest,
    };
    use loam_core::disk::{BOOT_IDENTITY_SCHEMA, StoreBackend, WatchdogSpec};
    use loam_core::durable::write_atomic_durable_under;
    use loam_core::seed::{
        AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedProducts,
        StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn test_root(tag: &str) -> PathBuf {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("esp-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    fn make_signed_seed(
        sk: &[u8; 32],
        epoch: u64,
        boot_crit_char: char,
    ) -> (SeedManifest, Vec<u8>, String) {
        let h = "a".repeat(64);
        let bc = boot_crit_char.to_string().repeat(64);
        let unsigned = UnsignedSeedManifest {
            format: 1,
            target: "x86_64-linux-gnu".into(),
            host: "m1-lab".into(),
            policy_epoch: epoch,
            products: SeedProducts {
                base: BaseProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    kernel_sha256: format!("sha256:{h}"),
                    initrd_sha256: format!("sha256:{h}"),
                    abi_id: format!("sha256:{h}"),
                    microcode_sha256: None,
                    cmdline_policy: None,
                },
                apps: AppsProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    requires_base: format!("sha256:{h}"),
                    entries: BTreeMap::new(),
                },
                config: ConfigProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    boot_critical_digest: format!("sha256:{bc}"),
                },
                state: StateProduct {
                    digest: format!("sha256:{h}"),
                },
            },
            evidence: SeedEvidence {
                host_git_rev: Some("rev1".into()),
                lock_sha256: format!("sha256:{h}"),
                built_at: "2026-12-31T00:00:00Z".into(),
            },
        };
        sign_seed(unsigned, sk, "k1").unwrap()
    }

    fn sample_boot_identity() -> BootIdentity {
        BootIdentity {
            schema: BOOT_IDENTITY_SCHEMA,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            host_id: "01020304".into(),
            pool_name: "rpool".into(),
            pool_guid: "1234567890123456789".into(),
            pool_compatibility: "openzfs-2.2-linux".into(),
            pinned_profile_feature_guids: BTreeSet::from(["org.freebsd:zstd_compress".into()]),
            root_dataset_guid: "11111".into(),
            blank_snapshot_guid: "22222".into(),
            store_backend: StoreBackend::Zvol,
            store_fs_uuid: "11111111-2222-4333-8444-555555555555".into(),
            mdraid_uuid: None,
            initial_member_serials: vec!["disk-a".into(), "disk-b".into()],
            esp_part_num: 2,
            zfs_part_num: 3,
            raid_part_num: None,
            watchdog: WatchdogSpec {
                driver: "i6300esb".into(),
                identity: "i6300ESB timer".into(),
                initrd_timeout_secs: 60,
                runtime_timeout_secs: 30,
                trial_settle_secs: 180,
            },
            arc_max_bytes: 256 * 1024 * 1024,
            extra_datasets: Vec::new(),
        }
    }

    #[test]
    fn read_verified_payload_handles_large_initrd_above_16_mib_and_rejects_mismatch() {
        let root = test_root("large-payload");
        let payload = vec![0xA5u8; 17 * 1024 * 1024];
        let expected_sha = format!("sha256:{}", sha256_hex(&payload));
        let rel = Path::new("var/lib/loam/boot-payloads/rescue/initrd");
        write_atomic_durable_under(&root, rel, &payload, 0o444).unwrap();

        let got = read_verified_payload_checked(&root, rel, &expected_sha, false).unwrap();
        assert_eq!(got.len(), payload.len());

        let wrong_sha = format!("sha256:{}", "0".repeat(64));
        assert!(read_verified_payload_checked(&root, rel, &wrong_sha, false).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn canonical_esp_expectation_enforces_boot_id_binding_and_epoch_floor() {
        let root = test_root("esp-binding");
        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let exp = TrustExpectation {
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
        };
        let boot_id_identity = sample_boot_identity();

        let (seed_a, seed_a_bytes, seed_a_sha) = make_signed_seed(&sk, 1, 'a');
        let boot_id_a = compute_boot_id(&seed_a).unwrap();
        let (seed_b, seed_b_bytes, seed_b_sha) = make_signed_seed(&sk, 2, 'b');
        let boot_id_b = compute_boot_id(&seed_b).unwrap();
        assert_ne!(boot_id_a, boot_id_b);

        write_atomic_durable_under(
            &root,
            &Path::new(SEEDS_REL_DIR).join(format!("{seed_a_sha}.json")),
            &seed_a_bytes,
            0o444,
        )
        .unwrap();
        write_atomic_durable_under(
            &root,
            &Path::new(SEEDS_REL_DIR).join(format!("{seed_b_sha}.json")),
            &seed_b_bytes,
            0o444,
        )
        .unwrap();

        let rescue_bytes = sign_rescue_manifest(
            &UnsignedRescueManifest {
                format: RESCUE_MANIFEST_FORMAT,
                host: "m1-lab".into(),
                target: "x86_64-linux-gnu".into(),
                rescue_epoch: 1,
                kernel_sha256: format!("sha256:{}", "1".repeat(64)),
                initrd_sha256: format!("sha256:{}", "2".repeat(64)),
                microcode_sha256: None,
                openzfs_version: "2.4.5".into(),
                supported_rw_features: BTreeMap::from([(
                    "zstd_compress".into(),
                    "org.freebsd:zstd_compress".into(),
                )]),
            },
            "k1",
            &sk,
        )
        .unwrap();
        write_atomic_durable_under(
            &root,
            &Path::new(BOOT_PAYLOADS_REL_DIR).join("rescue/rescue-manifest.json"),
            &rescue_bytes,
            0o444,
        )
        .unwrap();

        // 1. Valid deployment succeeds.
        let auth_ok = AuthorizedDeployments::new_initial(
            "m1-lab",
            "x86_64-linux-gnu",
            &boot_id_a,
            &seed_a_sha,
        );
        build_canonical_esp_expectation_checked(
            &root,
            &auth_ok,
            &boot_id_identity,
            &pk,
            &exp,
            false,
        )
        .unwrap();

        // 2. Same-host valid Seed B bound to wrong boot_id_a MUST be rejected.
        let auth_wrong_bid = AuthorizedDeployments::new_initial(
            "m1-lab",
            "x86_64-linux-gnu",
            &boot_id_a,
            &seed_b_sha,
        );
        let err_bid = build_canonical_esp_expectation_checked(
            &root,
            &auth_wrong_bid,
            &boot_id_identity,
            &pk,
            &exp,
            false,
        )
        .expect_err("seed associated with wrong boot_id must be rejected");
        assert!(format!("{err_bid:#}").contains("computes boot_id"));

        // 3. Seed below min_policy_epoch floor MUST be rejected.
        let mut auth_floor = auth_ok;
        auth_floor.min_policy_epoch = 2;
        let err_floor = build_canonical_esp_expectation_checked(
            &root,
            &auth_floor,
            &boot_id_identity,
            &pk,
            &exp,
            false,
        )
        .expect_err("seed below authorized min_policy_epoch must be rejected");
        assert!(format!("{err_floor:#}").contains("policy_epoch"));

        let _ = fs::remove_dir_all(&root);
    }
}
