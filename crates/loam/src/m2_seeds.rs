//! Shared signed-Seed preparation for the Milestone 2 KVM fault-injection
//! suite (`loam test --tier m2`, `docs/M2_SPEC.md` §7.2).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use loam_core::boot_auth::compute_boot_id;
use loam_core::jcs::to_jcs_bytes;
use loam_core::seed::{TrustExpectation, sign_seed};
use loam_core::units_manifest::{ManagedRestartPolicy, ManagedUnitKind, UnitsManifest};
use loam_core::vendor_units::VendorUnitsIndex;

use crate::appliance::{HostCounters, WarmAppliance};
use crate::build::{assemble_unsigned_seed, extract_probe_app_contract};
use crate::builder::create_unique_subdir;
use crate::cache::{CACHE_INDEX_FILENAME, CachedAppsEntry, CachedBaseEntry, CachedConfigEntry};
use crate::initrd::{PackedSingleInitrd, pack_tier3_assets};
use crate::ir::LinkedHost;
use crate::linker::compile_manifest_file;
use crate::m2_boot::{SignedCandidate, ingest_rendered_config};
use crate::m2_disks::{
    build_apps_c_source_override, build_e7a_invalid_rendered_configs,
    build_wide_reader_rendered_config, compile_alt_base_without_pkgconf, compile_alt_machine_id,
    empty_unit, format_all_m2_disks, mk_dependent_unit, mk_long_blocker_unit, mk_oneshot_unit,
    mk_simple_sleep_unit, mk_worker_unit, mutate_rendered_config, put_live_etc_file,
    set_probe_message,
};
use crate::m2_switch_smoke::build_rollback_unsafe_rendered_config;
use crate::pinned_fd::PinnedTempScratchFile;
use crate::render::{RenderedConfig, hash_rendered_tree, render_config, render_config_erofs};
use crate::resolver::{ResolvedProducts, WarmProductSession};
use crate::scratch::{confine_scratch_path, ensure_confined_dir};
use crate::seed_lock::SeedLock;
use crate::tier3::{KEY_ID, ensure_host_signing_key, validate_lock_satisfies_base_packages};

pub(crate) const M2_GEN_B_MSG: &str = "hello from m2 gen B";
pub(crate) const M2_E5A_MSG: &str = "hello from m2 e5a";
pub(crate) const M2_E1_APPS_C_REV: &str = "m2-e1-gen-c";
pub(crate) const M2_WRONG_BOOT_ID: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
pub(crate) const M2_TRIAL_ID: &str = "d1d2d3d4d5d6d7d8d9d0d1d2d3d4d5d6";

type E5dMutSpec = (&'static str, bool, fn(&mut UnitsManifest));

pub(crate) struct M2PersistDisks {
    pub e1: PinnedTempScratchFile,
    pub e2_core: PinnedTempScratchFile,
    pub e2_prepub: PinnedTempScratchFile,
    pub e2_hard_reset: PinnedTempScratchFile,
    pub e2_trial: PinnedTempScratchFile,
    pub e3: PinnedTempScratchFile,
    pub e4_fence: PinnedTempScratchFile,
    pub e4_timer: PinnedTempScratchFile,
    pub e4_helper: PinnedTempScratchFile,
    pub e5: PinnedTempScratchFile,
    pub e6: PinnedTempScratchFile,
    pub e7_live: PinnedTempScratchFile,
    pub e7c_boot: PinnedTempScratchFile,
    pub e8_live: PinnedTempScratchFile,
    pub e8_wrong_boot_id: PinnedTempScratchFile,
    pub e8_boot_i7_confirmed: PinnedTempScratchFile,
    pub e8_boot_i7_trial: PinnedTempScratchFile,
    pub e8_prod_probe_reject: PinnedTempScratchFile,
}

pub(crate) struct PreparedM2Suite {
    pub run_dir: PathBuf,
    pub store_disk: PathBuf,
    pub tier3_assets: PackedSingleInitrd,
    pub prod_tier3_assets: PackedSingleInitrd,
    pub expected_msg_a: String,
    pub apps_c_hex: String,
    pub sk: [u8; 32],
    pub pk: [u8; 32],
    pub seed_a: SignedCandidate,
    pub seed_b: SignedCandidate,
    pub seed_c: SignedCandidate,
    pub seed_e3b_base: SignedCandidate,
    pub seed_trial_b: SignedCandidate,
    pub seed_i7_rollback: SignedCandidate,
    pub seed_e8_wide_a: SignedCandidate,
    pub seed_prod_a: SignedCandidate,
    pub disks: M2PersistDisks,
}

pub(crate) struct AllM2Seeds {
    pub seed_a: SignedCandidate,
    pub seed_b: SignedCandidate,
    pub seed_c: SignedCandidate,
    pub seed_c_ev: SignedCandidate,
    pub seed_trial_b: SignedCandidate,
    pub seed_e3b_base: SignedCandidate,
    pub seed_e3_b: SignedCandidate,
    pub seed_e3b_hung: SignedCandidate,
    pub seed_e3d_fail: SignedCandidate,
    pub seed_e5a: SignedCandidate,
    pub seed_e5b: SignedCandidate,
    pub seed_e5c: SignedCandidate,
    pub seeds_e5d: BTreeMap<&'static str, SignedCandidate>,
    pub seed_e6_u1: SignedCandidate,
    pub seed_e6_u2: SignedCandidate,
    pub seed_e6_add: SignedCandidate,
    pub seed_e6_edit: SignedCandidate,
    pub seeds_e7a: BTreeMap<&'static str, SignedCandidate>,
    pub seed_e7d_bundle: SignedCandidate,
    pub seed_e7e_collide: SignedCandidate,
    pub seed_e8_wide_a: SignedCandidate,
    pub seed_e8_wide_b: SignedCandidate,
    pub seed_e8_wide_c: SignedCandidate,
    pub seed_e8_narrow_ep2: SignedCandidate,
    pub seed_e8_abi_internal: SignedCandidate,
    pub seed_e8_abi_running: SignedCandidate,
    pub seed_e8_boot_crit: SignedCandidate,
    pub seed_e8_paired_base: SignedCandidate,
    pub seed_i7_rollback: SignedCandidate,
    pub seed_e8_bad_sig: Vec<u8>,
    pub seed_e8_ep2_a: SignedCandidate,
    pub seed_e8_ep2_b: SignedCandidate,
    pub seed_e8_fresh_ep1: SignedCandidate,
    pub seed_e8f: SignedCandidate,
    pub seed_prod_a: SignedCandidate,
}

struct SeedSignCtx<'a> {
    linked: &'a LinkedHost,
    base: &'a CachedBaseEntry,
    apps_a: &'a CachedAppsEntry,
    apps_c: &'a CachedAppsEntry,
    base2: &'a CachedBaseEntry,
    apps2: &'a CachedAppsEntry,
    vmlinuz_sha256: &'a str,
    initrd_sha256: &'a str,
    prod_initrd_sha256: &'a str,
    lock_sha256: &'a str,
    probe_app: &'a str,
    app_entry: loam_core::app_ref::AppEntry,
    sk: &'a [u8; 32],
    vendor_index: &'a VendorUnitsIndex,
}

impl<'a> SeedSignCtx<'a> {
    fn ingest_and_sign(
        &self,
        appliance: &mut WarmAppliance,
        rendered: &RenderedConfig,
        apps: &CachedAppsEntry,
        policy_epoch: u64,
    ) -> Result<SignedCandidate> {
        let cfg = ingest_rendered_config(appliance, rendered)?;
        self.sign_with_cfg(self.linked, rendered, apps, &cfg, policy_epoch, |_| {})
    }

    fn sign_with_cfg<F>(
        &self,
        linked: &LinkedHost,
        rendered: &RenderedConfig,
        apps: &CachedAppsEntry,
        cfg: &CachedConfigEntry,
        policy_epoch: u64,
        mutate_unsigned: F,
    ) -> Result<SignedCandidate>
    where
        F: FnOnce(&mut loam_core::seed::UnsignedSeedManifest),
    {
        let mut unsigned = assemble_unsigned_seed(
            linked,
            rendered,
            self.base,
            apps,
            cfg,
            self.vmlinuz_sha256,
            self.initrd_sha256,
            self.lock_sha256,
            self.probe_app,
            self.app_entry.clone(),
        );
        unsigned.policy_epoch = policy_epoch;
        mutate_unsigned(&mut unsigned);
        let (manifest, bytes, sha256) = sign_seed(unsigned, self.sk, KEY_ID)?;
        let boot_id = compute_boot_id(&manifest)?;
        Ok(SignedCandidate {
            manifest,
            bytes,
            sha256,
            boot_id,
        })
    }
}

pub(crate) fn prepare_m2_suite(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
) -> Result<PreparedM2Suite> {
    let linked_a = compile_manifest_file(manifest_path)
        .map_err(|diags| anyhow::anyhow!("manifest compilation failed: {diags:?}"))?;
    let base_rendered = render_config(&linked_a)?;
    let (probe_app, app_entry, expected_msg_a) =
        extract_probe_app_contract(&linked_a, &base_rendered)?;

    let (lock, lock_sha256, lock_dir) = SeedLock::from_file(lock_path)?;
    validate_lock_satisfies_base_packages(&linked_a, &lock)?;
    let cache_dir = confine_scratch_path(&scratch_dir.join("cache"))?;
    let verified = lock.verify_cache(&cache_dir, &lock_dir)?;
    let (sk, pk) = ensure_host_signing_key(scratch_dir)?;

    let warm_dir = ensure_confined_dir(&scratch_dir.join("warm-store"))?;
    let store_disk = warm_dir.join("seed-store.ext4");
    let run_dir = create_unique_subdir(scratch_dir, "m2-suite")?;
    let mut host_counters = HostCounters::default();
    let mut sess = WarmProductSession::start(
        scratch_dir,
        tmpdir,
        &run_dir,
        store_disk.clone(),
        Some(warm_dir.join(CACHE_INDEX_FILENAME)),
        &lock,
        &verified,
        &linked_a.vendor_units_baseline,
        &pk,
        &mut host_counters,
    )?;

    let (prod_a, prod_c, prod_base2) = resolve_base_and_apps_products(
        &mut sess,
        &mut host_counters,
        manifest_path,
        &linked_a,
        &base_rendered,
        &lock,
        &probe_app,
        &app_entry,
    )?;
    let (tier3_assets, prod_tier3_assets) = pack_m2_tier3_initrds(
        &verified.arch,
        &sess.loam_init,
        &pk,
        &linked_a,
        &prod_a.base.finalize.tier3_modules,
        &lock.rustup_offline_fixture.toolchain,
        &run_dir,
    )?;

    let sctx = SeedSignCtx {
        linked: &linked_a,
        base: &prod_a.base,
        apps_a: &prod_a.apps,
        apps_c: &prod_c.apps,
        base2: &prod_base2.base,
        apps2: &prod_base2.apps,
        vmlinuz_sha256: &tier3_assets.vmlinuz_sha256,
        initrd_sha256: &tier3_assets.initrd_sha256,
        prod_initrd_sha256: &prod_tier3_assets.initrd_sha256,
        lock_sha256: &lock_sha256,
        probe_app: &probe_app,
        app_entry,
        sk: &sk,
        vendor_index: &linked_a.vendor_units_index,
    };
    let all = build_all_m2_seeds(sess.appliance_mut()?, &sctx, manifest_path, &base_rendered)?;
    let disks = format_all_m2_disks(sess.appliance_mut()?, &run_dir, &all)?;
    sess.quiesce_and_commit(&sk)?;

    let apps_c_hex = prod_c
        .apps
        .apps_erofs_verity_digest
        .strip_prefix("fsverity-sha256:")
        .context("invalid apps_c digest")?
        .to_string();
    Ok(PreparedM2Suite {
        run_dir,
        store_disk,
        tier3_assets,
        prod_tier3_assets,
        expected_msg_a,
        apps_c_hex,
        sk,
        pk,
        seed_a: all.seed_a,
        seed_b: all.seed_b,
        seed_c: all.seed_c,
        seed_e3b_base: all.seed_e3b_base,
        seed_trial_b: all.seed_trial_b,
        seed_i7_rollback: all.seed_i7_rollback,
        seed_e8_wide_a: all.seed_e8_wide_a,
        seed_prod_a: all.seed_prod_a,
        disks,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_base_and_apps_products(
    sess: &mut WarmProductSession,
    host_counters: &mut HostCounters,
    manifest_path: &Path,
    linked_a: &LinkedHost,
    base_rendered: &RenderedConfig,
    lock: &SeedLock,
    probe_app: &str,
    app_entry: &loam_core::app_ref::AppEntry,
) -> Result<(ResolvedProducts, ResolvedProducts, ResolvedProducts)> {
    let prod_a = sess.resolve_products(
        host_counters,
        linked_a,
        base_rendered,
        lock,
        &linked_a.vendor_units_baseline,
        probe_app,
        app_entry,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?;
    let ov = build_apps_c_source_override(&sess.staged_workspace)?;
    let prod_c = sess.resolve_products(
        host_counters,
        linked_a,
        base_rendered,
        lock,
        &linked_a.vendor_units_baseline,
        probe_app,
        app_entry,
        &ov.raw,
        &ov.b64,
    )?;
    ensure!(
        prod_a.base.base_erofs_verity_digest == prod_c.base.base_erofs_verity_digest
            && prod_a.apps.apps_erofs_verity_digest != prod_c.apps.apps_erofs_verity_digest,
        "compatible apps_c must keep identical base and distinct apps digest"
    );

    // S17: Build & cache a genuinely distinct verified base2 (omitting leaf
    // package `pkgconf`) and matching ABI-verified apps2 inside seed-store.ext4.
    let (linked_base2, rendered_base2, lock2) =
        compile_alt_base_without_pkgconf(manifest_path, lock)?;
    let prod_base2 = sess.resolve_products(
        host_counters,
        &linked_base2,
        &rendered_base2,
        &lock2,
        &linked_base2.vendor_units_baseline,
        probe_app,
        app_entry,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?;
    ensure!(
        prod_base2.base.base_erofs_verity_digest != prod_a.base.base_erofs_verity_digest
            && prod_base2.base.base_abi_id != prod_a.base.base_abi_id,
        "paired base2 upgrade must produce a distinct verified base EROFS and abi_id"
    );
    Ok((prod_a, prod_c, prod_base2))
}

fn pack_m2_tier3_initrds(
    arch: &crate::lock::VerifiedCache,
    loam_init: &Path,
    pk: &[u8; 32],
    linked_a: &LinkedHost,
    modules: &[String],
    toolchain: &str,
    run_dir: &Path,
) -> Result<(PackedSingleInitrd, PackedSingleInitrd)> {
    let trust_expect = TrustExpectation {
        host: linked_a.host_name.clone(),
        target: linked_a.target.clone(),
    };
    let e1_harness = Some((crate::tier3_probe::TIER3_PROBE_SCRIPT.as_bytes(), toolchain));
    let suite_assets = pack_tier3_assets(
        arch,
        loam_init,
        pk,
        &trust_expect,
        modules,
        e1_harness,
        true,
        &run_dir.join("boot-tier3"),
    )?;
    let prod_assets = pack_tier3_assets(
        arch,
        loam_init,
        pk,
        &trust_expect,
        modules,
        e1_harness,
        false,
        &run_dir.join("boot-tier3-prod"),
    )?;
    Ok((suite_assets, prod_assets))
}

fn build_all_m2_seeds(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    manifest_path: &Path,
    base_rendered: &RenderedConfig,
) -> Result<AllM2Seeds> {
    let (rendered_a, cfg_a, seed_a, seed_b, seed_c, seed_c_ev) =
        build_gen_a_b_c(appliance, sctx, base_rendered)?;
    let (linked_trial, rendered_trial) = compile_alt_machine_id(manifest_path, sctx.linked)?;
    let cfg_trial = ingest_rendered_config(appliance, &rendered_trial)?;
    let seed_trial_b = sctx.sign_with_cfg(
        &linked_trial,
        &rendered_trial,
        sctx.apps_a,
        &cfg_trial,
        1,
        |_| {},
    )?;

    let (seed_e3b_base, seed_e3_b, seed_e3b_hung, seed_e3d_fail) =
        build_e3_seeds(appliance, sctx, &rendered_a)?;
    let (seed_e5a, seed_e5b, seed_e5c, seeds_e5d) = build_e5_seeds(appliance, sctx, &rendered_a)?;
    let (seed_e6_u1, seed_e6_u2, seed_e6_add, seed_e6_edit) =
        build_e6_seeds(appliance, sctx, &rendered_a)?;
    let (seeds_e7a, seed_e7d_bundle, seed_e7e_collide) =
        build_e7_seeds(appliance, sctx, &rendered_a)?;
    let e8 = build_e8_seeds(appliance, sctx, &rendered_a, &cfg_a, &rendered_trial)?;

    Ok(AllM2Seeds {
        seed_a,
        seed_b,
        seed_c,
        seed_c_ev,
        seed_trial_b,
        seed_e3b_base,
        seed_e3_b,
        seed_e3b_hung,
        seed_e3d_fail,
        seed_e5a,
        seed_e5b,
        seed_e5c,
        seeds_e5d,
        seed_e6_u1,
        seed_e6_u2,
        seed_e6_add,
        seed_e6_edit,
        seeds_e7a,
        seed_e7d_bundle,
        seed_e7e_collide,
        seed_e8_wide_a: e8.wide_a,
        seed_e8_wide_b: e8.wide_b,
        seed_e8_wide_c: e8.wide_c,
        seed_e8_narrow_ep2: e8.narrow_ep2,
        seed_e8_abi_internal: e8.abi_internal,
        seed_e8_abi_running: e8.abi_running,
        seed_e8_boot_crit: e8.boot_crit,
        seed_e8_paired_base: e8.paired_base,
        seed_i7_rollback: e8.i7_rollback,
        seed_e8_bad_sig: e8.bad_sig,
        seed_e8_ep2_a: e8.ep2_a,
        seed_e8_ep2_b: e8.ep2_b,
        seed_e8_fresh_ep1: e8.fresh_ep1,
        seed_e8f: e8.e8f,
        seed_prod_a: e8.prod_a,
    })
}

fn build_gen_a_b_c(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    base_rendered: &RenderedConfig,
) -> Result<(
    RenderedConfig,
    CachedConfigEntry,
    SignedCandidate,
    SignedCandidate,
    SignedCandidate,
    SignedCandidate,
)> {
    let rendered_a = mutate_rendered_config(
        base_rendered,
        sctx.vendor_index,
        true,
        |units, etc, files| {
            units
                .units
                .push(mk_worker_unit("M2 live-continuity worker gen A"));
            units.units.push(mk_long_blocker_unit());
            units.units.push(mk_dependent_unit("gen-a"));
            put_live_etc_file(
                etc,
                files,
                "loam/custom.conf",
                "etc/loam/custom.conf",
                b"custom-conf-gen-a\n",
            );
        },
    )?;
    let cfg_a = ingest_rendered_config(appliance, &rendered_a)?;
    let seed_a = sctx.sign_with_cfg(sctx.linked, &rendered_a, sctx.apps_a, &cfg_a, 1, |_| {})?;

    let rendered_b =
        mutate_rendered_config(&rendered_a, sctx.vendor_index, true, |units, etc, files| {
            set_probe_message(units, M2_GEN_B_MSG);
            if let Some(w) = units
                .units
                .iter_mut()
                .find(|u| u.name == "m2-worker.service")
            {
                w.description = "M2 live-continuity worker gen B".into();
            }
            put_live_etc_file(
                etc,
                files,
                "loam/custom.conf",
                "etc/loam/custom.conf",
                b"custom-conf-gen-b\n",
            );
        })?;
    let cfg_b = ingest_rendered_config(appliance, &rendered_b)?;
    let seed_b = sctx.sign_with_cfg(sctx.linked, &rendered_b, sctx.apps_a, &cfg_b, 1, |_| {})?;
    let seed_c = sctx.sign_with_cfg(sctx.linked, &rendered_b, sctx.apps_c, &cfg_b, 1, |_| {})?;
    let seed_c_ev = sctx.sign_with_cfg(sctx.linked, &rendered_b, sctx.apps_c, &cfg_b, 1, |u| {
        u.evidence.host_git_rev = Some("m2-evidence-only-rev-2".into());
        u.evidence.built_at = "2099-01-01T00:00:00Z".into();
    })?;
    ensure!(
        seed_a.boot_id == seed_b.boot_id
            && seed_b.boot_id == seed_c.boot_id
            && seed_b.manifest.products.config.erofs_verity_digest
                == seed_c.manifest.products.config.erofs_verity_digest
            && seed_c.manifest.deployment_relevant_eq(&seed_c_ev.manifest)
            && seed_c.sha256 != seed_c_ev.sha256,
        "Gen A/B/C/C_ev invariants failed"
    );
    Ok((rendered_a, cfg_a, seed_a, seed_b, seed_c, seed_c_ev))
}

fn build_e3_seeds(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    rendered_a: &RenderedConfig,
) -> Result<(
    SignedCandidate,
    SignedCandidate,
    SignedCandidate,
    SignedCandidate,
)> {
    let r_base = mutate_rendered_config(rendered_a, sctx.vendor_index, true, |units, _, _| {
        units.units.push(mk_simple_sleep_unit(
            "m2-e3b-old.service",
            "M2 E3b old service",
        ));
    })?;
    let seed_base = sctx.ingest_and_sign(appliance, &r_base, sctx.apps_a, 1)?;
    let r_b = mutate_rendered_config(&r_base, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, "hello from m2 e3-b");
    })?;
    let seed_b = sctx.ingest_and_sign(appliance, &r_b, sctx.apps_a, 1)?;
    let r_hung = mutate_rendered_config(&r_base, sctx.vendor_index, true, |units, _, _| {
        units.units.retain(|u| u.name != "m2-e3b-old.service");
        units.units.push(mk_oneshot_unit(
            "m2-e3b-hung.service",
            "M2 E3b hung participant ignoring SIGTERM",
            "mkdir -p /run/loam-m2-test && touch /run/loam-m2-test/e3b-hung-started && trap '' TERM; sleep 600",
            60,
            2,
            vec!["multi-user.target".into()],
            Vec::new(),
            Vec::new(),
        ));
    })?;
    let seed_hung = sctx.ingest_and_sign(appliance, &r_hung, sctx.apps_a, 1)?;
    let r_fail = mutate_rendered_config(&r_base, sctx.vendor_index, true, |units, _, _| {
        units.units.push(mk_oneshot_unit(
            "m2-e3d-fail.service",
            "M2 E3d failing convergence job during broker kill",
            "sleep 2; exit 1",
            10,
            2,
            vec!["multi-user.target".into()],
            Vec::new(),
            Vec::new(),
        ));
    })?;
    let seed_fail = sctx.ingest_and_sign(appliance, &r_fail, sctx.apps_a, 1)?;
    Ok((seed_base, seed_b, seed_hung, seed_fail))
}

fn build_e5_seeds(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    rendered_a: &RenderedConfig,
) -> Result<(
    SignedCandidate,
    SignedCandidate,
    SignedCandidate,
    BTreeMap<&'static str, SignedCandidate>,
)> {
    let r_e5a = mutate_rendered_config(rendered_a, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, M2_E5A_MSG);
        units.units.retain(|u| u.name != "m2-dependent.service");
        units.units.push(mk_dependent_unit("gen-e5a"));
    })?;
    let seed_e5a = sctx.ingest_and_sign(appliance, &r_e5a, sctx.apps_a, 1)?;
    let r_e5b = mutate_rendered_config(&r_e5a, sctx.vendor_index, true, |units, _, _| {
        units.units.push(mk_oneshot_unit(
            "m2-cand-exec.service",
            "M2 E5b already-executing candidate oneshot",
            "mkdir -p /run/loam-m2-test && touch /run/loam-m2-test/cand-exec-started && sleep 30",
            45,
            2,
            vec!["multi-user.target".into()],
            Vec::new(),
            Vec::new(),
        ));
        units.units.push(mk_oneshot_unit(
            "m2-cand-only.service",
            "M2 E5b candidate-only unit ordered after long blocker",
            "mkdir -p /run/loam-m2-test && touch /run/loam-m2-test/cand-only-ran",
            15,
            2,
            vec!["multi-user.target".into()],
            vec!["m2-long-blocker.service".into()],
            Vec::new(),
        ));
    })?;
    let seed_e5b = sctx.ingest_and_sign(appliance, &r_e5b, sctx.apps_a, 1)?;
    let r_e5c = mutate_rendered_config(&r_e5a, sctx.vendor_index, true, |units, _, _| {
        units.units.push(mk_oneshot_unit(
            "m2-new-blocker.service",
            "M2 E5c newly-started hanging service (not pre-existing)",
            "mkdir -p /run/loam-m2-test && touch /run/loam-m2-test/e5c-new-blocker-started && sleep 30",
            45,
            2,
            vec!["multi-user.target".into()],
            Vec::new(),
            vec!["m2-new-dep.service".into()],
        ));
        units.units.push(mk_oneshot_unit(
            "m2-new-dep.service",
            "M2 E5c dependent on newly-started blocker",
            "true",
            15,
            2,
            vec!["multi-user.target".into()],
            vec!["m2-new-blocker.service".into()],
            Vec::new(),
        ));
    })?;
    let seed_e5c = sctx.ingest_and_sign(appliance, &r_e5c, sctx.apps_a, 1)?;
    let seeds_e5d = build_e5d_continuity_seeds(appliance, sctx, &r_e5a)?;
    Ok((seed_e5a, seed_e5b, seed_e5c, seeds_e5d))
}

fn build_e5d_continuity_seeds(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    base_cfg: &RenderedConfig,
) -> Result<BTreeMap<&'static str, SignedCandidate>> {
    let specs: [E5dMutSpec; 8] = [
        ("partof", false, |u| {
            u.units
                .push(mk_simple_sleep_unit("m2-trig.service", "trigger"));
            if let Some(w) = u.units.iter_mut().find(|x| x.name == "m2-worker.service") {
                w.part_of.push("m2-trig.service".into());
            }
        }),
        ("bindsto", false, |u| {
            u.units
                .push(mk_simple_sleep_unit("m2-trig.service", "trigger"));
            if let Some(w) = u.units.iter_mut().find(|x| x.name == "m2-worker.service") {
                w.binds_to.push("m2-trig.service".into());
            }
        }),
        ("requires", false, |u| {
            u.units
                .push(mk_simple_sleep_unit("m2-trig.service", "trigger"));
            if let Some(w) = u.units.iter_mut().find(|x| x.name == "m2-worker.service") {
                w.requires.push("m2-trig.service".into());
            }
        }),
        ("conflicts", false, |u| {
            let mut trig = mk_simple_sleep_unit("m2-trig.service", "trigger");
            trig.conflicts.push("m2-worker.service".into());
            u.units.push(trig);
        }),
        ("reverse", false, |u| {
            let mut trig = mk_simple_sleep_unit("m2-trig.service", "trigger");
            trig.required_by.push("m2-worker.service".into());
            u.units.push(trig);
        }),
        ("alias", false, |u| {
            if let Some(w) = u.units.iter_mut().find(|x| x.name == "m2-worker.service") {
                w.aliases.push("m2-worker-alias.service".into());
            }
            let mut trig = mk_simple_sleep_unit("m2-trig.service", "trigger");
            trig.conflicts.push("m2-worker-alias.service".into());
            u.units.push(trig);
        }),
        ("remove", true, |u| {
            u.units.retain(|x| x.name != "m2-worker.service");
        }),
        ("flip", true, |u| {
            if let Some(w) = u.units.iter_mut().find(|x| x.name == "m2-worker.service") {
                w.restart_policy = ManagedRestartPolicy::RestartOnChange;
            }
        }),
    ];
    let mut map = BTreeMap::new();
    for (name, validate, mutator) in specs {
        let r =
            mutate_rendered_config(base_cfg, sctx.vendor_index, validate, |u, _, _| mutator(u))?;
        map.insert(name, sctx.ingest_and_sign(appliance, &r, sctx.apps_a, 1)?);
    }
    Ok(map)
}

fn build_e6_seeds(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    rendered_a: &RenderedConfig,
) -> Result<(
    SignedCandidate,
    SignedCandidate,
    SignedCandidate,
    SignedCandidate,
)> {
    let r_u1 = mutate_rendered_config(rendered_a, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, "hello from m2 e6-u1");
    })?;
    let r_u2 = mutate_rendered_config(rendered_a, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, "hello from m2 e6-u2");
    })?;
    let r_add = mutate_rendered_config(rendered_a, sctx.vendor_index, true, |_, etc, files| {
        put_live_etc_file(
            etc,
            files,
            "systemd/user.conf.d/50-loam.conf",
            "etc/systemd/user.conf.d/50-loam.conf",
            b"[Manager]\nDefaultTimeoutStopSec=15s\n",
        );
    })?;
    let r_edit = mutate_rendered_config(rendered_a, sctx.vendor_index, true, |_, etc, files| {
        put_live_etc_file(
            etc,
            files,
            "systemd/user.conf.d/50-loam.conf",
            "etc/systemd/user.conf.d/50-loam.conf",
            b"[Manager]\nDefaultTimeoutStopSec=25s\n",
        );
    })?;
    Ok((
        sctx.ingest_and_sign(appliance, &r_u1, sctx.apps_a, 1)?,
        sctx.ingest_and_sign(appliance, &r_u2, sctx.apps_a, 1)?,
        sctx.ingest_and_sign(appliance, &r_add, sctx.apps_a, 1)?,
        sctx.ingest_and_sign(appliance, &r_edit, sctx.apps_a, 1)?,
    ))
}

fn build_e7_seeds(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    rendered_a: &RenderedConfig,
) -> Result<(
    BTreeMap<&'static str, SignedCandidate>,
    SignedCandidate,
    SignedCandidate,
)> {
    let mut seeds_e7a = BTreeMap::new();
    for (name, r_bad) in build_e7a_invalid_rendered_configs(rendered_a, sctx.vendor_index)? {
        seeds_e7a.insert(
            name,
            sctx.ingest_and_sign(appliance, &r_bad, sctx.apps_a, 1)?,
        );
    }

    let r_bundle = mutate_rendered_config(rendered_a, sctx.vendor_index, true, |units, _, _| {
        let mut sock = empty_unit("m2-bundle.socket", ManagedUnitKind::Socket, "M2 E7d socket");
        sock.socket_listen_stream = Some("/run/loam-m2-bundle/sock".into());
        sock.wanted_by = vec!["sockets.target".into()];

        let mut timer = empty_unit("m2-bundle.timer", ManagedUnitKind::Timer, "M2 E7d timer");
        timer.timer_on_calendar = Some("*-*-* *:*:00/1".into());
        timer.timer_persistent = true;
        timer.timer_accuracy_sec = Some("100ms".into());
        timer.wanted_by = vec!["timers.target".into()];

        let mut path_u = empty_unit("m2-bundle.path", ManagedUnitKind::Path, "M2 E7d path");
        path_u.path_exists = Some("/run/loam-m2-bundle/trigger".into());
        path_u.wanted_by = vec!["paths.target".into()];

        let mut svc = empty_unit(
            "m2-bundle.service",
            ManagedUnitKind::Service,
            "M2 E7d bundle companion service",
        );
        svc.service_type = Some(loam_core::units_manifest::ManagedServiceType::Simple);
        svc.exec = Some(loam_core::units_manifest::ManagedUnitExec::Static {
            binary: "/usr/bin/bash".into(),
            args: vec![
                "-c".into(),
                "mkdir -p /run/loam-m2-bundle && touch /run/loam-m2-bundle/ran && exec sleep infinity"
                    .into(),
            ],
        });
        svc.exec_stop = Some(vec![
            "/usr/bin/bash".into(),
            "-c".into(),
            "printf '%s %s %s\\n' \"$(systemctl is-active m2-bundle.socket || true)\" \"$(systemctl is-active m2-bundle.timer || true)\" \"$(systemctl is-active m2-bundle.path || true)\" > /run/loam-m2-bundle/sources-at-stop.txt".into(),
        ]);
        svc.timeout_stop_secs = Some(2);
        svc.timeout_abort_secs = Some(2);
        svc.activation_sources = vec![
            "m2-bundle.socket".into(),
            "m2-bundle.timer".into(),
            "m2-bundle.path".into(),
        ];
        units.units.extend([sock, timer, path_u, svc]);
    })?;
    let r_collide =
        mutate_rendered_config(rendered_a, sctx.vendor_index, true, |_, etc, files| {
            put_live_etc_file(
                etc,
                files,
                "loam/unmanaged-collide.conf",
                "etc/loam/unmanaged-collide.conf",
                b"loam-owned\n",
            );
        })?;
    Ok((
        seeds_e7a,
        sctx.ingest_and_sign(appliance, &r_bundle, sctx.apps_a, 1)?,
        sctx.ingest_and_sign(appliance, &r_collide, sctx.apps_a, 1)?,
    ))
}

struct E8Seeds {
    wide_a: SignedCandidate,
    wide_b: SignedCandidate,
    wide_c: SignedCandidate,
    narrow_ep2: SignedCandidate,
    abi_internal: SignedCandidate,
    abi_running: SignedCandidate,
    boot_crit: SignedCandidate,
    paired_base: SignedCandidate,
    i7_rollback: SignedCandidate,
    bad_sig: Vec<u8>,
    ep2_a: SignedCandidate,
    ep2_b: SignedCandidate,
    fresh_ep1: SignedCandidate,
    e8f: SignedCandidate,
    prod_a: SignedCandidate,
}

fn build_e8_seeds(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    rendered_a: &RenderedConfig,
    cfg_a: &CachedConfigEntry,
    rendered_trial: &RenderedConfig,
) -> Result<E8Seeds> {
    let r_wide_a = build_wide_reader_rendered_config(rendered_a)?;
    let cfg_wide_a = ingest_rendered_config(appliance, &r_wide_a)?;
    let wide_a = sctx.sign_with_cfg(sctx.linked, &r_wide_a, sctx.apps_a, &cfg_wide_a, 1, |_| {})?;
    let narrow_ep2 = sctx.sign_with_cfg(sctx.linked, rendered_a, sctx.apps_a, cfg_a, 2, |_| {})?;
    let r_wide_b = mutate_rendered_config(&r_wide_a, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, "hello from m2 e8 wide-b");
    })?;
    let wide_b = sctx.ingest_and_sign(appliance, &r_wide_b, sctx.apps_a, 1)?;
    let wide_c = sctx.ingest_and_sign(appliance, &r_wide_b, sctx.apps_c, 1)?;
    let bad_abi = format!("sha256:{}", "1".repeat(64));
    let abi_internal =
        sctx.sign_with_cfg(sctx.linked, &r_wide_a, sctx.apps_a, &cfg_wide_a, 1, |u| {
            u.products.apps.requires_base = bad_abi.clone();
        })?;
    let abi_running =
        sctx.sign_with_cfg(sctx.linked, &r_wide_a, sctx.apps_a, &cfg_wide_a, 1, |u| {
            u.products.base.abi_id = bad_abi.clone();
            u.products.apps.requires_base = bad_abi.clone();
        })?;
    let boot_crit =
        build_e8_boot_crit_candidate(appliance, sctx, &r_wide_a, &wide_a, rendered_trial)?;
    // S17: Sign a genuinely built & verified paired base2 + matching apps2 upgrade!
    let mut u_paired = assemble_unsigned_seed(
        sctx.linked,
        &r_wide_a,
        sctx.base2,
        sctx.apps2,
        &cfg_wide_a,
        sctx.vmlinuz_sha256,
        sctx.initrd_sha256,
        sctx.lock_sha256,
        sctx.probe_app,
        sctx.app_entry.clone(),
    );
    u_paired.policy_epoch = 1;
    let (p_man, p_bytes, p_sha) = sign_seed(u_paired, sctx.sk, KEY_ID)?;
    let p_bid = compute_boot_id(&p_man)?;
    let paired_base = SignedCandidate {
        manifest: p_man,
        bytes: p_bytes,
        sha256: p_sha,
        boot_id: p_bid,
    };

    // S1: Production initrd Seed for the negative probe-capability boot check.
    let prod_a = sctx.sign_with_cfg(sctx.linked, rendered_a, sctx.apps_a, cfg_a, 1, |u| {
        u.products.base.initrd_sha256 = format!("sha256:{}", sctx.prod_initrd_sha256);
    })?;

    let r_i7 = build_rollback_unsafe_rendered_config(rendered_a)?;
    let i7_rollback = sctx.ingest_and_sign(appliance, &r_i7, sctx.apps_a, 1)?;

    let mut bad_sig_val: serde_json::Value = serde_json::from_slice(&wide_b.bytes)?;
    let orig_sig = bad_sig_val["signature"]["sig"]
        .as_str()
        .context("wide_b missing signature.sig")?
        .to_string();
    let flipped = if let Some(rest) = orig_sig.strip_prefix('A') {
        format!("B{rest}")
    } else {
        format!("A{}", &orig_sig[1..])
    };
    bad_sig_val["signature"]["sig"] = serde_json::Value::String(flipped);
    let bad_sig = to_jcs_bytes(&bad_sig_val)?;

    let r_ep2_a = mutate_rendered_config(&r_wide_a, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, "hello from m2 ep2-a");
    })?;
    let r_ep2_b = mutate_rendered_config(&r_wide_a, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, "hello from m2 ep2-b");
    })?;
    let r_fresh_ep1 = mutate_rendered_config(&r_wide_a, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, "hello from m2 fresh-ep1");
    })?;
    let r_e8f = mutate_rendered_config(&r_wide_a, sctx.vendor_index, true, |units, _, _| {
        set_probe_message(units, "hello from m2 e8f-mount-sub");
    })?;

    Ok(E8Seeds {
        wide_a,
        wide_b,
        wide_c,
        narrow_ep2,
        abi_internal,
        abi_running,
        boot_crit,
        paired_base,
        i7_rollback,
        bad_sig,
        ep2_a: sctx.ingest_and_sign(appliance, &r_ep2_a, sctx.apps_a, 2)?,
        ep2_b: sctx.ingest_and_sign(appliance, &r_ep2_b, sctx.apps_a, 2)?,
        fresh_ep1: sctx.ingest_and_sign(appliance, &r_fresh_ep1, sctx.apps_a, 1)?,
        e8f: sctx.ingest_and_sign(appliance, &r_e8f, sctx.apps_a, 2)?,
        prod_a,
    })
}

/// Derives E8b's boot-critical candidate directly from `r_wide_a` (preserving
/// `units.json` including `m2-worker.service` and `state_digest`) so ONLY
/// `boot_critical_digest` changes among all `boot_id` inputs (`R2-5`).
fn build_e8_boot_crit_candidate(
    appliance: &mut WarmAppliance,
    sctx: &SeedSignCtx<'_>,
    r_wide_a: &RenderedConfig,
    wide_a: &SignedCandidate,
    rendered_trial: &RenderedConfig,
) -> Result<SignedCandidate> {
    let mut r_boot_crit = r_wide_a.clone();
    let host_file = rendered_trial
        .files
        .get("host.json")
        .context("rendered_trial missing 'host.json'")?
        .clone();
    ensure!(
        r_wide_a.files.get("host.json") != Some(&host_file),
        "rendered_trial host.json must differ from wide_a"
    );
    r_boot_crit.files.insert("host.json".to_string(), host_file);
    r_boot_crit.boot_critical_digest = rendered_trial.boot_critical_digest.clone();
    r_boot_crit.config_tree_sha256 = hash_rendered_tree(&r_boot_crit.files)?;
    let (_erofs, bc_verity) = render_config_erofs(&r_boot_crit.files)?;
    r_boot_crit.config_erofs_verity_digest = bc_verity;
    let boot_crit = sctx.ingest_and_sign(appliance, &r_boot_crit, sctx.apps_a, 1)?;
    let bc_units = r_boot_crit
        .files
        .get("units-manifest.json")
        .context("r_boot_crit missing 'units-manifest.json'")?;
    let wa_units = r_wide_a
        .files
        .get("units-manifest.json")
        .context("r_wide_a missing 'units-manifest.json'")?;
    ensure!(
        bc_units == wa_units
            && boot_crit.manifest.products.base == wide_a.manifest.products.base
            && boot_crit.manifest.products.apps == wide_a.manifest.products.apps
            && boot_crit.manifest.products.state == wide_a.manifest.products.state
            && boot_crit.manifest.products.config.boot_critical_digest
                != wide_a.manifest.products.config.boot_critical_digest
            && boot_crit.boot_id != wide_a.boot_id,
        "E8b boot_crit candidate must differ from wide_a ONLY in boot_critical_digest/config"
    );
    Ok(boot_crit)
}
