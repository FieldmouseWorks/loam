//! Host-side `M2-E7e` exhaustive per-step `/etc` reconciler crash-injection
//! matrix, exact inode preservation, and dual-direction commit verifier
//! (`S4`, `S5`, `R2-4`, `R3-2`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;

use anyhow::{Result, ensure};
use loam_core::etc_reconcile::{
    ETC_MANIFEST_SCHEMA, ETC_TRASH_DIR_NAME, EtcManifest, EtcManifestEntry, ManagedEtcInventory,
    apply_etc_forward, apply_etc_reverse, init_boot_etc_symlinks, load_managed_etc_inventory,
    plan_etc_tx,
};
use loam_core::etc_reconcile_crash::{EtcInjectedCrashError, with_etc_crash_after};
use loam_core::seed::sha256_hex;

use crate::builder::create_unique_subdir;
use crate::m2_suite::M2CaseOutcome;
use crate::scratch::{ensure_confined_dir, write_new_scratch_file};

/// Exhaustively verifies `M2-E7e` `/etc` reconciler guarantees inside an
/// exclusively allocated confined scratch directory (`S4`, `S5`):
/// 1. Unmanaged regular-file refusal (pre-plan and intervening race, using
///    `write_new_scratch_file` without following symlinks),
/// 2. Identical-target unmanaged symlink refusal (`R3-6`) verifying exact
///    `(st_dev, st_ino)` preservation + empty trash (`R3-5`),
/// 3. Exhaustive per-mutation & journal-boundary crash injection (`k = 1..=N`)
///    across BOTH forward and reverse directions (Add, nested Add, Remove,
///    nested Remove, Remap), verifying exact inode ownership, `managed-etc.json`
///    dual-direction commit (`R3-7`), owned-dir pruning, and empty trash.
pub(crate) fn verify_m2_e7e_etc_reconciler_exhaustive(run_dir: &Path) -> Result<M2CaseOutcome> {
    struct CleanupDir(std::path::PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let work = create_unique_subdir(run_dir, "e7e-etc-reconcile")?;
    let _cleanup = CleanupDir(work.clone());
    let etc = ensure_confined_dir(&work.join("etc"))?;
    let state = ensure_confined_dir(&work.join("state"))?;
    let prefix = "/run/loam/current/config";

    let (m_prev, m_cand) = build_e7e_manifests();
    let inv0 = init_boot_etc_symlinks(&etc, &state, &m_prev, prefix, "seed-a")?;

    // 1. Refuse pre-existing unmanaged regular file at Add path (S4: O_EXCL|O_NOFOLLOW).
    let add_path = etc.join("loam/add.conf");
    write_new_scratch_file(&add_path, b"admin")?;
    let refused_unmanaged = plan_etc_tx(
        &etc, &state, "tx-u1", prefix, "seed-a", "seed-b", &m_prev, &m_cand, &inv0,
    )
    .is_err();
    fs::remove_file(&add_path)?;

    // 1b. Refuse intervening unmanaged creation AFTER plan_etc_tx pre-check!
    plan_etc_tx(
        &etc, &state, "tx-race", prefix, "seed-a", "seed-b", &m_prev, &m_cand, &inv0,
    )?;
    write_new_scratch_file(&add_path, b"admin-intervening")?;
    let refused_intervening = apply_etc_forward(&etc, &state, "tx-race").is_err()
        && fs::read(&add_path)? == b"admin-intervening";
    fs::remove_file(&add_path)?;

    // 2. Identical-target unmanaged symlink refusal (R3-6) verifying EXACT
    //    (st_dev, st_ino) preservation and empty trash (`S5`).
    plan_etc_tx(
        &etc, &state, "tx-r36", prefix, "seed-a", "seed-b", &m_prev, &m_cand, &inv0,
    )?;
    let drop_path = etc.join("loam/drop.conf");
    fs::rename(&drop_path, work.join("orig-drop.link"))?;
    symlink("/run/loam/current/config/etc/drop.conf", &drop_path)?;
    let unmanaged_meta = fs::symlink_metadata(&drop_path)?;
    let unmanaged_ino = (unmanaged_meta.dev(), unmanaged_meta.ino());
    let refused_ident_target = apply_etc_forward(&etc, &state, "tx-r36").is_err();
    let after_meta = fs::symlink_metadata(&drop_path)?;
    let ident_link_restored = fs::read_link(&drop_path)
        .is_ok_and(|p| p == Path::new("/run/loam/current/config/etc/drop.conf"))
        && (after_meta.dev(), after_meta.ino()) == unmanaged_ino
        && fs::read_dir(etc.join(ETC_TRASH_DIR_NAME))?.next().is_none();
    fs::remove_file(&drop_path)?;
    fs::rename(work.join("orig-drop.link"), &drop_path)?;
    let _inv_restored = apply_etc_reverse(&etc, &state, "tx-r36")?;

    // 2b. R2-4 negative control: a dangling symlink must FAIL
    // `ensure_path_absent_nofollow` even though `Path::exists()` returns false.
    let dangling_ctrl_path = work.join("dangling-negative-ctrl.link");
    symlink("/nonexistent/loam-dangling-target", &dangling_ctrl_path)?;
    let dangling_ctrl_ok =
        !dangling_ctrl_path.exists() && ensure_path_absent_nofollow(&dangling_ctrl_path).is_err();
    fs::remove_file(&dangling_ctrl_path)?;

    // 3. Exhaustive per-op, inventory-commit, and recovery-mutation crash
    //    injection across forward replay, immediate reverse recovery from EVERY
    //    forward cut (including dirty-trash `disp-*` reverse cuts), reverse
    //    replay, and interrupted-reverse recovery cuts (`S5`, `R2-4`, `R3-2`).
    let (fwd_steps, rev_steps, dirty_rev_cuts, fired_site_count) =
        verify_e7e_exhaustive_crash_matrix(&work, prefix, &m_prev, &m_cand)?;

    let passed = refused_unmanaged
        && refused_intervening
        && refused_ident_target
        && ident_link_restored
        && dangling_ctrl_ok
        && fwd_steps >= 15
        && rev_steps >= 15
        && dirty_rev_cuts >= 10
        && fired_site_count >= 10;
    Ok(M2CaseOutcome {
        criterion: "M2-E7".into(),
        id: "m2-e7e-etc-reconciler-crash-matrix-inode-and-dual-commit".into(),
        passed,
        detail: format!(
            "unmanaged={refused_unmanaged} intervening={refused_intervening} ident_target={refused_ident_target} exact_inode_restored={ident_link_restored} dangling_ctrl={dangling_ctrl_ok} fwd_crash_points={fwd_steps} rev_crash_points={rev_steps} dirty_fwd_to_rev_cuts={dirty_rev_cuts} fired_sites={fired_site_count}"
        ),
    })
}

fn build_e7e_manifests() -> (EtcManifest, EtcManifest) {
    let mk = |cfg: &str, data: &[u8]| EtcManifestEntry {
        config_rel_path: cfg.into(),
        mode: 0o644,
        sha256: sha256_hex(data),
    };
    let m_prev = EtcManifest {
        schema: ETC_MANIFEST_SCHEMA,
        entries: BTreeMap::from([
            ("loam/keep.conf".into(), mk("etc/keep.conf", b"keep")),
            ("loam/drop.conf".into(), mk("etc/drop.conf", b"drop")),
            (
                "loam/oldsub/gone.conf".into(),
                mk("etc/oldsub/gone.conf", b"gone"),
            ),
            ("loam/remap.conf".into(), mk("etc/remap-a.conf", b"ra")),
        ]),
    };
    let m_cand = EtcManifest {
        schema: ETC_MANIFEST_SCHEMA,
        entries: BTreeMap::from([
            ("loam/keep.conf".into(), mk("etc/keep.conf", b"keep")),
            ("loam/add.conf".into(), mk("etc/add.conf", b"add")),
            (
                "loam/sub/nested.conf".into(),
                mk("etc/sub/nested.conf", b"nested"),
            ),
            ("loam/remap.conf".into(), mk("etc/remap-b.conf", b"rb")),
        ]),
    };
    (m_prev, m_cand)
}

fn verify_etc_matches_inventory(
    etc: &Path,
    state: &Path,
    inv: &ManagedEtcInventory,
    manifest: &EtcManifest,
    prefix: &str,
    expected_seed: &str,
) -> Result<()> {
    let disk = load_managed_etc_inventory(state, false)?;
    ensure!(
        inv == &disk,
        "returned inventory != persisted managed-etc.json"
    );
    ensure!(
        inv.entries.len() == manifest.entries.len(),
        "inventory entry count {} != manifest {}",
        inv.entries.len(),
        manifest.entries.len()
    );
    for (rel, entry) in &manifest.entries {
        let rec = inv
            .entries
            .get(rel)
            .ok_or_else(|| anyhow::anyhow!("missing /etc/{rel} in managed-etc.json"))?;
        let want_target = EtcManifest::expected_target(prefix, &entry.config_rel_path);
        ensure!(rec.target_symlink == want_target);
        ensure!(rec.config_sha256 == entry.sha256);
        ensure!(rec.generation_seed == expected_seed);
        let p = etc.join(rel);
        let meta = fs::symlink_metadata(&p)?;
        ensure!(
            meta.dev() == rec.st_dev && meta.ino() == rec.st_ino,
            "/etc/{rel} inode mismatch against managed-etc.json"
        );
        ensure!(fs::read_link(&p)? == Path::new(&want_target));
    }
    ensure!(
        fs::read_dir(etc.join(ETC_TRASH_DIR_NAME))?.next().is_none(),
        "etc trash directory must be empty after recovery"
    );
    Ok(())
}

fn ensure_path_absent_nofollow(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => {
            Err(anyhow::Error::new(e).context(format!("checking absence of '{}'", path.display())))
        }
        Ok(meta) => anyhow::bail!(
            "expected '{}' absent (NotFound), found file_type={:?}",
            path.display(),
            meta.file_type()
        ),
    }
}

struct EtcExpectation<'a> {
    manifest: &'a EtcManifest,
    prefix: &'a str,
    seed: &'a str,
    absent: &'a [&'a str],
}

fn verify_recovered_etc_and_idempotence(
    etc: &Path,
    state: &Path,
    inv1: &ManagedEtcInventory,
    exp: &EtcExpectation<'_>,
    replay_again: impl FnOnce() -> Result<ManagedEtcInventory>,
) -> Result<()> {
    // R3-2: Verify persisted inventory, symlink absence, and empty trash
    // IMMEDIATELY after the FIRST recovery pass before testing idempotence!
    verify_etc_matches_inventory(etc, state, inv1, exp.manifest, exp.prefix, exp.seed)?;
    for rel in exp.absent {
        ensure_path_absent_nofollow(&etc.join(rel))?;
    }
    let inv2 = replay_again()?;
    ensure!(inv1 == &inv2, "second idempotent replay changed inventory");
    verify_etc_matches_inventory(etc, state, &inv2, exp.manifest, exp.prefix, exp.seed)?;
    for rel in exp.absent {
        ensure_path_absent_nofollow(&etc.join(rel))?;
    }
    Ok(())
}

fn setup_e7e_tx_dir(
    work: &Path,
    tag: &str,
    tx_id: &str,
    prefix: &str,
    m_prev: &EtcManifest,
    m_cand: &EtcManifest,
) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    let dir = create_unique_subdir(work, tag)?;
    let etc = ensure_confined_dir(&dir.join("etc"))?;
    let state = ensure_confined_dir(&dir.join("state"))?;
    let inv0 = init_boot_etc_symlinks(&etc, &state, m_prev, prefix, "seed-a")?;
    plan_etc_tx(
        &etc, &state, tx_id, prefix, "seed-a", "seed-b", m_prev, m_cand, &inv0,
    )?;
    Ok((dir, etc, state))
}

fn verify_e7e_exhaustive_crash_matrix(
    work: &Path,
    prefix: &str,
    m_prev: &EtcManifest,
    m_cand: &EtcManifest,
) -> Result<(usize, usize, usize, usize)> {
    let (probe, p_etc, p_state) =
        setup_e7e_tx_dir(work, "probe", "tx-cnt", prefix, m_prev, m_cand)?;
    let (fwd_res, fwd_stats) =
        with_etc_crash_after(None, || apply_etc_forward(&p_etc, &p_state, "tx-cnt"));
    verify_etc_matches_inventory(&p_etc, &p_state, &fwd_res?, m_cand, prefix, "seed-b")?;
    let (rev_res, rev_stats) =
        with_etc_crash_after(None, || apply_etc_reverse(&p_etc, &p_state, "tx-cnt"));
    verify_etc_matches_inventory(&p_etc, &p_state, &rev_res?, m_prev, prefix, "seed-a")?;
    let _ = fs::remove_dir_all(&probe);

    let mut fired_sites: BTreeSet<&'static str> = BTreeSet::new();
    let dirty_fwd_to_rev_cuts = verify_e7e_forward_cuts(
        work,
        prefix,
        m_prev,
        m_cand,
        fwd_stats.steps_reached,
        &mut fired_sites,
    )?;
    verify_e7e_reverse_cuts_from_completed_forward(
        work,
        prefix,
        m_prev,
        m_cand,
        rev_stats.steps_reached,
        &mut fired_sites,
    )?;

    // S5: Assert mechanical site-level coverage of all critical mutation,
    // inventory-commit, and recovery-mutation crash boundaries.
    for required_site in [
        "before_save_managed_etc_inventory",
        "after_save_managed_etc_inventory",
        "displace_after_rename",
        "reconcile_trash_after_unlink_owned",
        "prune_dir_after_displace",
        "prune_dir_after_rmdir",
        "restore_displaced_dir_after_rename",
    ] {
        ensure!(
            fired_sites.contains(required_site),
            "crash matrix did not fire required site '{required_site}'; fired={fired_sites:?}"
        );
    }

    Ok((
        fwd_stats.steps_reached,
        rev_stats.steps_reached,
        dirty_fwd_to_rev_cuts,
        fired_sites.len(),
    ))
}

fn verify_e7e_forward_cuts(
    work: &Path,
    prefix: &str,
    m_prev: &EtcManifest,
    m_cand: &EtcManifest,
    fwd_steps: usize,
    fired_sites: &mut BTreeSet<&'static str>,
) -> Result<usize> {
    let cand_exp = EtcExpectation {
        manifest: m_cand,
        prefix,
        seed: "seed-b",
        absent: &["loam/oldsub", "loam/drop.conf"],
    };
    let prev_exp = EtcExpectation {
        manifest: m_prev,
        prefix,
        seed: "seed-a",
        absent: &["loam/sub", "loam/add.conf"],
    };
    let mut dirty_fwd_to_rev_cuts = 0usize;

    for step in 1..=fwd_steps {
        let (dir_fwd, etc, state) = setup_e7e_tx_dir(
            work,
            &format!("fwd-k{step}"),
            "tx-f",
            prefix,
            m_prev,
            m_cand,
        )?;
        let (crashed, st) =
            with_etc_crash_after(Some(step), || apply_etc_forward(&etc, &state, "tx-f"));
        let err = crashed.expect_err("forward crash point must fire");
        let (_, site) = st.crashed_at.expect("forward crash site recorded");
        ensure!(
            err.downcast_ref::<EtcInjectedCrashError>().is_some(),
            "forward step {step} failed with unexpected error: {err:#}"
        );
        fired_sites.insert(site);
        let inv1 = apply_etc_forward(&etc, &state, "tx-f")?;
        verify_recovered_etc_and_idempotence(&etc, &state, &inv1, &cand_exp, || {
            apply_etc_forward(&etc, &state, "tx-f")
        })?;
        let _ = fs::remove_dir_all(&dir_fwd);

        // Path B: Immediate reverse recovery from this exact forward cut!
        let (dir_rev, etc, state) = setup_e7e_tx_dir(
            work,
            &format!("fwd2rev-k{step}"),
            "tx-fr",
            prefix,
            m_prev,
            m_cand,
        )?;
        let (crashed, _) =
            with_etc_crash_after(Some(step), || apply_etc_forward(&etc, &state, "tx-fr"));
        ensure!(
            crashed
                .expect_err("forward crash for reverse recovery must fire")
                .downcast_ref::<EtcInjectedCrashError>()
                .is_some()
        );
        let has_trash = fs::read_dir(etc.join(ETC_TRASH_DIR_NAME))?.next().is_some();
        let (rev_from_cut, rev_cut_stats) =
            with_etc_crash_after(None, || apply_etc_reverse(&etc, &state, "tx-fr"));
        let inv1 = rev_from_cut?;
        verify_recovered_etc_and_idempotence(&etc, &state, &inv1, &prev_exp, || {
            apply_etc_reverse(&etc, &state, "tx-fr")
        })?;
        let _ = fs::remove_dir_all(&dir_rev);

        // Path C: If this forward cut left live trash slots, crash EVERY step
        // of reverse recovery from that dirty state!
        if has_trash && rev_cut_stats.steps_reached > 0 {
            dirty_fwd_to_rev_cuts += 1;
            verify_e7e_dirty_forward_to_reverse_cuts(
                work,
                prefix,
                m_prev,
                m_cand,
                step,
                rev_cut_stats.steps_reached,
                fired_sites,
            )?;
        }
    }
    Ok(dirty_fwd_to_rev_cuts)
}

fn verify_e7e_reverse_cuts_from_completed_forward(
    work: &Path,
    prefix: &str,
    m_prev: &EtcManifest,
    m_cand: &EtcManifest,
    rev_steps: usize,
    fired_sites: &mut BTreeSet<&'static str>,
) -> Result<()> {
    let prev_exp = EtcExpectation {
        manifest: m_prev,
        prefix,
        seed: "seed-a",
        absent: &["loam/sub", "loam/add.conf"],
    };
    for step in 1..=rev_steps {
        let (dir, etc, state) = setup_e7e_tx_dir(
            work,
            &format!("rev-k{step}"),
            "tx-r",
            prefix,
            m_prev,
            m_cand,
        )?;
        let _ = apply_etc_forward(&etc, &state, "tx-r")?;
        let (crashed, st) =
            with_etc_crash_after(Some(step), || apply_etc_reverse(&etc, &state, "tx-r"));
        let err = crashed.expect_err("reverse crash point must fire");
        let (_, site) = st.crashed_at.expect("reverse crash site recorded");
        ensure!(
            err.downcast_ref::<EtcInjectedCrashError>().is_some(),
            "reverse step {step} failed with unexpected error: {err:#}"
        );
        fired_sites.insert(site);
        let has_trash = fs::read_dir(etc.join(ETC_TRASH_DIR_NAME))?.next().is_some();
        let (rec_res, rec_stats) =
            with_etc_crash_after(None, || apply_etc_reverse(&etc, &state, "tx-r"));
        let inv1 = rec_res?;
        verify_recovered_etc_and_idempotence(&etc, &state, &inv1, &prev_exp, || {
            apply_etc_reverse(&etc, &state, "tx-r")
        })?;
        let _ = fs::remove_dir_all(&dir);

        if has_trash && rec_stats.steps_reached > 0 {
            verify_e7e_double_reverse_cuts(
                work,
                prefix,
                m_prev,
                m_cand,
                step,
                rec_stats.steps_reached,
                fired_sites,
            )?;
        }
    }
    Ok(())
}

fn verify_e7e_double_reverse_cuts(
    work: &Path,
    prefix: &str,
    m_prev: &EtcManifest,
    m_cand: &EtcManifest,
    rev_step: usize,
    rec_steps: usize,
    fired_sites: &mut BTreeSet<&'static str>,
) -> Result<()> {
    let prev_exp = EtcExpectation {
        manifest: m_prev,
        prefix,
        seed: "seed-a",
        absent: &["loam/sub", "loam/add.conf"],
    };
    for r2 in 1..=rec_steps {
        let (d, etc, state) = setup_e7e_tx_dir(
            work,
            &format!("rev2-r{rev_step}-k{r2}"),
            "tx-r2",
            prefix,
            m_prev,
            m_cand,
        )?;
        let _ = apply_etc_forward(&etc, &state, "tx-r2")?;
        let (rc1, _) =
            with_etc_crash_after(Some(rev_step), || apply_etc_reverse(&etc, &state, "tx-r2"));
        ensure!(
            rc1.expect_err("first reverse cut must fire")
                .downcast_ref::<EtcInjectedCrashError>()
                .is_some()
        );
        let (rc2, st2) =
            with_etc_crash_after(Some(r2), || apply_etc_reverse(&etc, &state, "tx-r2"));
        let err = rc2.expect_err("second reverse recovery cut must fire");
        let (_, site2) = st2.crashed_at.expect("double reverse crash site recorded");
        ensure!(
            err.downcast_ref::<EtcInjectedCrashError>().is_some(),
            "rev {rev_step} -> rec {r2} failed unexpectedly: {err:#}"
        );
        fired_sites.insert(site2);
        let inv1 = apply_etc_reverse(&etc, &state, "tx-r2")?;
        verify_recovered_etc_and_idempotence(&etc, &state, &inv1, &prev_exp, || {
            apply_etc_reverse(&etc, &state, "tx-r2")
        })?;
        let _ = fs::remove_dir_all(&d);
    }
    Ok(())
}

fn verify_e7e_dirty_forward_to_reverse_cuts(
    work: &Path,
    prefix: &str,
    m_prev: &EtcManifest,
    m_cand: &EtcManifest,
    fwd_step: usize,
    rev_steps: usize,
    fired_sites: &mut BTreeSet<&'static str>,
) -> Result<()> {
    let prev_exp = EtcExpectation {
        manifest: m_prev,
        prefix,
        seed: "seed-a",
        absent: &["loam/sub", "loam/add.conf"],
    };
    for rstep in 1..=rev_steps {
        let (d, etc, state) = setup_e7e_tx_dir(
            work,
            &format!("dirty-f{fwd_step}-r{rstep}"),
            "tx-dfr",
            prefix,
            m_prev,
            m_cand,
        )?;
        let (fc, _) =
            with_etc_crash_after(Some(fwd_step), || apply_etc_forward(&etc, &state, "tx-dfr"));
        ensure!(
            fc.expect_err("dirty forward cut must fire")
                .downcast_ref::<EtcInjectedCrashError>()
                .is_some()
        );
        let (rc, rst) =
            with_etc_crash_after(Some(rstep), || apply_etc_reverse(&etc, &state, "tx-dfr"));
        let err = rc.expect_err("dirty reverse cut must fire");
        let (_, rsite) = rst.crashed_at.expect("dirty reverse crash site recorded");
        ensure!(
            err.downcast_ref::<EtcInjectedCrashError>().is_some(),
            "dirty fwd {fwd_step} -> rev {rstep} failed unexpectedly: {err:#}"
        );
        fired_sites.insert(rsite);
        let inv1 = apply_etc_reverse(&etc, &state, "tx-dfr")?;
        verify_recovered_etc_and_idempotence(&etc, &state, &inv1, &prev_exp, || {
            apply_etc_reverse(&etc, &state, "tx-dfr")
        })?;
        let _ = fs::remove_dir_all(&d);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn e7e_etc_reconciler_crash_matrix_passes_under_scratch() {
        if Path::new("/data/scratch/loam-m1").is_dir() {
            struct CleanupDir(PathBuf);
            impl Drop for CleanupDir {
                fn drop(&mut self) {
                    let _ = fs::remove_dir_all(&self.0);
                }
            }
            let parent =
                ensure_confined_dir(Path::new("/data/scratch/loam-m1/unit-tests")).unwrap();
            let dir = create_unique_subdir(&parent, "m2-e7e-unit").unwrap();
            let _cleanup = CleanupDir(dir.clone());
            let e7e = verify_m2_e7e_etc_reconciler_exhaustive(&dir).unwrap();
            assert!(e7e.passed, "E7e failed: {}", e7e.detail);
        }
    }
}
