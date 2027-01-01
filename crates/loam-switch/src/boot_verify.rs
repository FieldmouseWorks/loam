//! `loam-switch internal-verify-boot` (`M2_SPEC.md` §4.1, §4.2, §5.2, `R3-15`).
//!
//! Runs as `loam-boot-verify.service` (`Before=multi-user.target`, required by
//! `multi-user.target`). Verifies the read-only `/run/loam/trust` anchor, the
//! current generation's signed `seed.json`, Stage B generator disk trees
//! (`early`/`normal`/`late` + `.loam-generator-complete.json`), all §4.2
//! higher-priority/drop-in/generator override directories, and live PID 1 D-Bus
//! unit provenance over system bus or `/run/systemd/private` p2p.
//!
//! Atomically publishes `/run/loam/boot-verify-result.json` (`ok: true` on
//! success; `ok: false` + error + non-zero exit on any failure).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use loam_core::durable::{
    kernel_boot_id, read_confined_root_owned_file_under, write_atomic_durable_under,
};
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::{
    BOOT_CONTEXT_SCHEMA, BOOT_VERIFY_SCHEMA, BootContext, BootVerifyResult,
};
use loam_core::seed::{TrustExpectation, sha256_hex, verify_seed};
use loam_core::units_manifest::{UnitsManifest, render_resolved_units};
use loam_core::vendor_units::{VENDOR_UNITS_INDEX_USR_REL, VendorUnitsIndex};

use crate::dbus_systemd::SystemdClient;
use crate::dir_scan::{
    GeneratorVerifyExpected, ScanOptions, scan_systemd_override_dirs, verify_generator_dirs_stage_b,
};
use crate::verify_systemd::{StageBVerifyContext, verify_systemd_stage_b};

const RUN_LOAM_DIR: &str = "/run/loam";
const TRUST_DIR: &str = "/run/loam/trust";
const CURRENT_LINK: &str = "/run/loam/current";
const BOOT_VERIFY_RESULT_FILE: &str = "boot-verify-result.json";

pub fn run_internal_verify_boot() -> Result<()> {
    let live_kboot = kernel_boot_id().unwrap_or_else(|_| "unknown".to_string());
    let mut boot_id = String::new();
    let mut booted_seed_sha256 = String::new();

    let outcome = execute_verify_boot(&live_kboot, &mut boot_id, &mut booted_seed_sha256);
    let result = match &outcome {
        Ok(()) => BootVerifyResult {
            schema: BOOT_VERIFY_SCHEMA,
            ok: true,
            kernel_boot_id: live_kboot,
            boot_id,
            booted_seed_sha256,
            error: None,
        },
        Err(err) => BootVerifyResult {
            schema: BOOT_VERIFY_SCHEMA,
            ok: false,
            kernel_boot_id: live_kboot,
            boot_id,
            booted_seed_sha256,
            error: Some(format!("{err:#}")),
        },
    };

    let write_res = to_jcs_bytes(&result).and_then(|bytes| {
        write_atomic_durable_under(
            Path::new(RUN_LOAM_DIR),
            Path::new(BOOT_VERIFY_RESULT_FILE),
            &bytes,
            0o644,
        )
    });
    match (outcome, write_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(write_err)) => {
            Err(write_err.context("publishing /run/loam/boot-verify-result.json"))
        }
        (Err(orig), Ok(())) => Err(orig),
        (Err(orig), Err(write_err)) => Err(orig.context(format!(
            "also failed publishing /run/loam/boot-verify-result.json: {write_err:#}"
        ))),
    }
}

fn load_trusted_boot_anchor(live_kboot: &str) -> Result<([u8; 32], TrustExpectation, BootContext)> {
    let trust_dir = Path::new(TRUST_DIR);
    let pk_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("pubkey.ed25519"))?;
    let pubkey: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("trusted pubkey.ed25519 must be 32 bytes"))?;
    let expect_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("expect.json"))?;
    let expectation: TrustExpectation =
        serde_json::from_slice(&expect_bytes).context("parsing trusted expect.json")?;
    let ctx_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("boot-context.json"))?;
    let boot_ctx: BootContext =
        serde_json::from_slice(&ctx_bytes).context("parsing trusted boot-context.json")?;

    ensure!(
        boot_ctx.schema == BOOT_CONTEXT_SCHEMA,
        "unsupported boot-context.json schema {}",
        boot_ctx.schema
    );
    ensure!(
        boot_ctx.kernel_boot_id == live_kboot,
        "boot-context kernel_boot_id '{}' != live '{live_kboot}'",
        boot_ctx.kernel_boot_id
    );
    Ok((pubkey, expectation, boot_ctx))
}

fn verify_current_generation_seed(
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    booted_seed_sha256: &str,
) -> Result<loam_core::seed::SeedManifest> {
    let expected_gen = format!("/run/loam/generations/{booted_seed_sha256}");
    let current_target = fs::read_link(CURRENT_LINK)
        .context("readlink /run/loam/current")?
        .to_string_lossy()
        .into_owned();
    ensure!(
        current_target == expected_gen,
        "/run/loam/current points to '{current_target}', expected '{expected_gen}'"
    );
    let seed_bytes =
        read_confined_root_owned_file_under(Path::new(&expected_gen), Path::new("seed.json"))?;
    let actual_seed_sha = sha256_hex(&seed_bytes);
    ensure!(
        actual_seed_sha == booted_seed_sha256,
        "generation seed.json sha256 '{actual_seed_sha}' != boot-context '{booted_seed_sha256}'"
    );
    verify_seed(&seed_bytes, booted_seed_sha256, pubkey, expectation, None)
        .map_err(|e| anyhow::anyhow!("booted seed verification failed: {e}"))
}

fn execute_verify_boot(
    live_kboot: &str,
    out_boot_id: &mut String,
    out_seed_sha256: &mut String,
) -> Result<()> {
    let (pubkey, expectation, boot_ctx) = load_trusted_boot_anchor(live_kboot)?;
    *out_boot_id = boot_ctx.boot_id.clone();
    *out_seed_sha256 = boot_ctx.booted_seed_sha256.clone();
    let seed = verify_current_generation_seed(&pubkey, &expectation, &boot_ctx.booted_seed_sha256)?;

    let apps_hex = seed
        .products
        .apps
        .erofs_verity_digest
        .strip_prefix("fsverity-sha256:")
        .context("invalid apps erofs_verity_digest")?;
    let config_hex = seed
        .products
        .config
        .erofs_verity_digest
        .strip_prefix("fsverity-sha256:")
        .context("invalid config erofs_verity_digest")?;
    let apps_mount = format!("/opt/loam/apps/{apps_hex}");
    let config_mount = format!("/opt/loam/configs/{config_hex}");

    let units_bytes = read_confined_root_owned_file_under(
        Path::new(&config_mount),
        Path::new("units-manifest.json"),
    )?;
    let units_manifest: UnitsManifest =
        serde_json::from_slice(&units_bytes).context("parsing units-manifest.json")?;
    let vendor_bytes = read_confined_root_owned_file_under(
        Path::new("/usr"),
        Path::new(VENDOR_UNITS_INDEX_USR_REL),
    )?;
    let vendor_index: VendorUnitsIndex =
        serde_json::from_slice(&vendor_bytes).context("parsing vendor-units-names.json")?;
    vendor_index.validate()?;

    let expected_tree = render_resolved_units(
        &units_manifest,
        &seed.products.apps.entries,
        Path::new(&apps_mount),
        &apps_mount,
        &vendor_index,
    )?;

    verify_generator_dirs_stage_b(
        Path::new("/"),
        &GeneratorVerifyExpected {
            seed_sha256: &boot_ctx.booted_seed_sha256,
            config_verity_digest: &seed.products.config.erofs_verity_digest,
            apps_verity_digest: &seed.products.apps.erofs_verity_digest,
            tree: &expected_tree,
            require_root_owned: true,
        },
        &vendor_index,
    )?;

    let allowed_transient = BTreeSet::new();
    scan_systemd_override_dirs(&ScanOptions {
        fs_root: Path::new("/"),
        boot_selection: boot_ctx.boot_selection,
        boot_critical_masks: &boot_ctx.boot_critical_masks,
        trusted_initrd_probe: boot_ctx.trusted_initrd_probe.as_ref(),
        watchdog_system_conf_sha256: boot_ctx
            .watchdog
            .as_ref()
            .map(|w| w.system_conf_sha256.as_str()),
        trial_deadline_dropin_sha256: boot_ctx.trial_deadline_dropin_sha256.as_deref(),
        allowed_transient_units: &allowed_transient,
        require_root_owned: true,
    })?;

    let mut client = SystemdClient::connect_private(Duration::from_secs(10))?;
    eprintln!(
        "loam-switch: internal-verify-boot connected via {}",
        client.transport().as_str()
    );
    verify_systemd_stage_b(
        &mut client,
        &StageBVerifyContext {
            manifest: &units_manifest,
            vendor_index: &vendor_index,
            apps_entries: &seed.products.apps.entries,
            apps_mount_root: Path::new(&apps_mount),
            runtime_apps_prefix: &apps_mount,
            boot_selection: boot_ctx.boot_selection,
            expect_trial_deadline_dropin: boot_ctx.trial_deadline_dropin_sha256.is_some(),
            boot_critical_masks: &boot_ctx.boot_critical_masks,
            trusted_initrd_probe: boot_ctx.trusted_initrd_probe.as_ref(),
            recovery_instance_tag: "bootcheck",
        },
    )
}
