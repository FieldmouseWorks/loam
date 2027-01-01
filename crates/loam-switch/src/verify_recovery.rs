//! Trusted base recovery/boot/trial unit verification, Stage A private
//! generator preflight, and transient `loam-switch-activate@<tx>` launcher.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use loam_core::durable::{monotonic_now_ms, open_confined_dir_under};
use loam_core::etc_reconcile::EtcManifest;
use loam_core::manifests::{
    BootSelection, FORBIDDEN_BARE_RESERVED_UNITS, TRIAL_DEADLINE_DROPIN_DIR,
    TRIAL_DEADLINE_DROPIN_FILENAME,
};
use loam_core::seed::SeedManifest;
use loam_core::units_manifest::{
    UnitsManifest, check_never_restart_live_propagation, render_resolved_units,
};
use loam_core::vendor_units::VendorUnitsIndex;
use zbus::zvariant::{OwnedValue, Str, Value};

use crate::dbus_systemd::SystemdClient;
use crate::dir_scan::{GeneratorVerifyExpected, verify_private_generator_dirs_stage_a};
use crate::error::{SwitchError, SwitchResult};
use crate::held::{WaitedJob, wait_for_jobs};
use crate::state::{RUN_LOAM_DIR, TX_DIR, TxDeadlines};

const LOAM_GENERATOR_BIN: &str = "/usr/lib/systemd/system-generators/loam-generator";

pub(crate) fn verify_trusted_recovery_units(
    client: &mut SystemdClient,
    tag: &str,
    boot_selection: BootSelection,
    expect_trial_deadline_dropin: bool,
) -> Result<()> {
    verify_trusted_template_instance(
        client,
        &format!("loam-revert@{tag}.service"),
        "/usr/lib/systemd/system/loam-revert@.service",
        "/usr/bin/loam-switch",
        &["/usr/bin/loam-switch", "internal-revert", "--tx", tag],
        (105_000_000, 90_000_000, 10_000_000, Some(5_000_000)),
    )?;
    verify_trusted_template_instance(
        client,
        &format!("loam-revert-escalate@{tag}.service"),
        "/usr/lib/systemd/system/loam-revert-escalate@.service",
        "/usr/bin/loam-switch",
        &[
            "/usr/bin/loam-switch",
            "internal-escalate-reboot",
            "--tx",
            tag,
        ],
        (20_000_000, 15_000_000, 5_000_000, None),
    )?;
    verify_boot_verify_service(client)?;
    verify_boot_settle_service(client)?;
    verify_trial_watchdog_timer(client, boot_selection, expect_trial_deadline_dropin)?;
    verify_boot_settle_timeout_service(client)
}

fn verify_trusted_template_instance(
    client: &mut SystemdClient,
    unit_name: &str,
    expected_fragment: &str,
    expected_bin: &str,
    expected_argv: &[&str],
    timeouts: (u64, u64, u64, Option<u64>),
) -> Result<()> {
    let (job_usec, start_usec, stop_usec, abort_usec) = timeouts;
    let path = client.load_unit_resilient(unit_name)?;
    let u = client.get_unit_properties_resilient(&path.as_ref())?;
    let s = client.get_service_properties_resilient(&path.as_ref())?;
    ensure!(
        u.load_state == "loaded"
            && u.fragment_path == expected_fragment
            && u.drop_in_paths.is_empty(),
        "trusted unit '{unit_name}' provenance invalid (load={}, frag={}, dropins={:?})",
        u.load_state,
        u.fragment_path,
        u.drop_in_paths
    );
    ensure!(
        u.failure_action == "reboot-force"
            && u.job_timeout_action == "reboot-force"
            && u.job_timeout_usec == job_usec,
        "trusted unit '{unit_name}' reboot/timeout actions invalid (fail={}, job_act={}, job_usec={})",
        u.failure_action,
        u.job_timeout_action,
        u.job_timeout_usec
    );
    ensure!(
        s.managed_oom_preference == "omit"
            && s.timeout_start_usec == start_usec
            && s.timeout_stop_usec == stop_usec
            && abort_usec.is_none_or(|a| s.timeout_abort_usec == a),
        "trusted unit '{unit_name}' service timeouts/oom invalid"
    );
    let exp_vec: Vec<String> = expected_argv.iter().map(|a| (*a).to_string()).collect();
    ensure!(
        s.exec_start.len() == 1
            && s.exec_start[0].path == expected_bin
            && s.exec_start[0].argv == exp_vec,
        "trusted unit '{unit_name}' ExecStart mismatch: {:?}",
        s.exec_start
    );
    Ok(())
}

fn verify_boot_settle_service(client: &mut SystemdClient) -> Result<()> {
    let bs_path = client.load_unit_resilient("loam-boot-settle.service")?;
    let bs_u = client.get_unit_properties_resilient(&bs_path.as_ref())?;
    let bs_s = client.get_service_properties_resilient(&bs_path.as_ref())?;
    ensure!(
        bs_u.load_state == "loaded"
            && bs_u.fragment_path == "/usr/lib/systemd/system/loam-boot-settle.service"
            && bs_u.drop_in_paths.is_empty(),
        "trusted unit 'loam-boot-settle.service' provenance invalid (load={}, frag={}, dropins={:?})",
        bs_u.load_state,
        bs_u.fragment_path,
        bs_u.drop_in_paths
    );
    ensure!(
        bs_s.managed_oom_preference == "omit" && bs_s.timeout_start_usec == 60_000_000,
        "trusted unit 'loam-boot-settle.service' timeouts/oom invalid"
    );
    let exp_bs_argv = vec!["/usr/bin/loam-boot".to_string(), "settle".to_string()];
    ensure!(
        bs_s.exec_start.len() == 1
            && bs_s.exec_start[0].path == "/usr/bin/loam-boot"
            && bs_s.exec_start[0].argv == exp_bs_argv,
        "trusted unit 'loam-boot-settle.service' ExecStart mismatch: {:?}",
        bs_s.exec_start
    );
    ensure!(
        bs_u.requires
            .iter()
            .any(|r| r == "loam-boot-verify.service"),
        "loam-boot-settle.service must require loam-boot-verify.service"
    );
    let mu_path = client.load_unit_resilient("multi-user.target")?;
    let mu_u = client.get_unit_properties_resilient(&mu_path.as_ref())?;
    ensure!(
        mu_u.wants.iter().any(|w| w == "loam-boot-settle.service"),
        "multi-user.target does not want loam-boot-settle.service"
    );
    Ok(())
}

fn verify_trial_watchdog_timer(
    client: &mut SystemdClient,
    boot_selection: BootSelection,
    expect_trial_deadline_dropin: bool,
) -> Result<()> {
    let tw_path = client.load_unit_resilient("loam-trial-watchdog.timer")?;
    let tw_u = client.get_unit_properties_resilient(&tw_path.as_ref())?;
    let tw_t = client.get_timer_properties_resilient(&tw_path.as_ref())?;
    let expected_dropins =
        if boot_selection == BootSelection::PendingTrial && expect_trial_deadline_dropin {
            vec![format!(
                "/run/systemd/system/{TRIAL_DEADLINE_DROPIN_DIR}/{TRIAL_DEADLINE_DROPIN_FILENAME}"
            )]
        } else {
            Vec::new()
        };
    ensure!(
        tw_u.load_state == "loaded"
            && tw_u.fragment_path == "/usr/lib/systemd/system/loam-trial-watchdog.timer"
            && tw_u.drop_in_paths == expected_dropins,
        "trusted unit 'loam-trial-watchdog.timer' provenance invalid (load={}, frag={}, dropins={:?}, expected={:?})",
        tw_u.load_state,
        tw_u.fragment_path,
        tw_u.drop_in_paths,
        expected_dropins
    );
    ensure!(
        tw_t.unit == "loam-boot-settle-timeout.service",
        "loam-trial-watchdog.timer Unit='{}' != 'loam-boot-settle-timeout.service'",
        tw_t.unit
    );
    let sysinit_path = client.load_unit_resilient("sysinit.target")?;
    let sysinit_u = client.get_unit_properties_resilient(&sysinit_path.as_ref())?;
    ensure!(
        sysinit_u
            .wants
            .iter()
            .any(|w| w == "loam-trial-watchdog.timer"),
        "sysinit.target does not want loam-trial-watchdog.timer"
    );
    Ok(())
}

fn verify_boot_settle_timeout_service(client: &mut SystemdClient) -> Result<()> {
    let to_path = client.load_unit_resilient("loam-boot-settle-timeout.service")?;
    let to_u = client.get_unit_properties_resilient(&to_path.as_ref())?;
    let to_s = client.get_service_properties_resilient(&to_path.as_ref())?;
    ensure!(
        to_u.load_state == "loaded"
            && to_u.fragment_path == "/usr/lib/systemd/system/loam-boot-settle-timeout.service"
            && to_u.drop_in_paths.is_empty(),
        "trusted unit 'loam-boot-settle-timeout.service' provenance invalid"
    );
    ensure!(
        to_u.failure_action == "reboot-force"
            && to_u.job_timeout_action == "reboot-force"
            && to_u.job_timeout_usec == 10_000_000,
        "trusted unit 'loam-boot-settle-timeout.service' reboot/timeout actions invalid"
    );
    ensure!(
        to_s.managed_oom_preference == "omit" && to_s.timeout_start_usec == 15_000_000,
        "trusted unit 'loam-boot-settle-timeout.service' service timeouts/oom invalid"
    );
    let exp_to_argv = vec![
        "/usr/bin/loam-boot".to_string(),
        "internal-trial-timeout".to_string(),
    ];
    ensure!(
        to_s.exec_start.len() == 1
            && to_s.exec_start[0].path == "/usr/bin/loam-boot"
            && to_s.exec_start[0].argv == exp_to_argv,
        "trusted unit 'loam-boot-settle-timeout.service' ExecStart mismatch: {:?}",
        to_s.exec_start
    );
    Ok(())
}

fn verify_boot_verify_service(client: &mut SystemdClient) -> Result<()> {
    let bv_path = client.load_unit_resilient("loam-boot-verify.service")?;
    let bv_u = client.get_unit_properties_resilient(&bv_path.as_ref())?;
    let bv_s = client.get_service_properties_resilient(&bv_path.as_ref())?;
    ensure!(
        bv_u.load_state == "loaded"
            && bv_u.fragment_path == "/usr/lib/systemd/system/loam-boot-verify.service"
            && bv_u.drop_in_paths.is_empty(),
        "trusted unit 'loam-boot-verify.service' provenance invalid"
    );
    ensure!(
        bv_s.managed_oom_preference == "omit" && bv_s.timeout_start_usec == 30_000_000,
        "trusted unit 'loam-boot-verify.service' timeouts/oom invalid"
    );
    let exp_bv_argv = vec![
        "/usr/bin/loam-switch".to_string(),
        "internal-verify-boot".to_string(),
    ];
    ensure!(
        bv_s.exec_start.len() == 1
            && bv_s.exec_start[0].path == "/usr/bin/loam-switch"
            && bv_s.exec_start[0].argv == exp_bv_argv,
        "trusted unit 'loam-boot-verify.service' ExecStart mismatch: {:?}",
        bv_s.exec_start
    );

    let mu_path = client.load_unit_resilient("multi-user.target")?;
    let mu_u = client.get_unit_properties_resilient(&mu_path.as_ref())?;
    ensure!(
        mu_u.requires
            .iter()
            .any(|r| r == "loam-boot-verify.service"),
        "multi-user.target does not require loam-boot-verify.service"
    );
    Ok(())
}

pub(crate) fn verify_forbidden_bare_reserved_units(client: &mut SystemdClient) -> Result<()> {
    for name in FORBIDDEN_BARE_RESERVED_UNITS {
        let path = client.load_unit_resilient(name)?;
        let props = client.get_unit_properties_resilient(&path.as_ref())?;
        ensure!(
            props.load_state == "not-found",
            "forbidden bare reserved unit '{name}' must have LoadState='not-found', got '{}'",
            props.load_state
        );
    }
    Ok(())
}

/// Stage A private candidate preflight (`M2_SPEC.md` §5.2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_stage_a_preflight(
    tx_id: &str,
    cand_gen_dir: &Path,
    cand_seed_sha256: &str,
    cand_units: &UnitsManifest,
    cand_etc: &EtcManifest,
    cand_seed: &SeedManifest,
    cand_apps_mount: &Path,
    vendor_index: &VendorUnitsIndex,
) -> SwitchResult<()> {
    cand_etc
        .validate()
        .map_err(|e| SwitchError::rejected(format!("Stage A etc-manifest invalid: {e:#}")))?;
    preflight_check_continuity_propagation(cand_units, vendor_index)?;
    let apps_prefix = cand_apps_mount.to_string_lossy();
    let expected_tree = render_resolved_units(
        cand_units,
        &cand_seed.products.apps.entries,
        cand_apps_mount,
        &apps_prefix,
        vendor_index,
    )
    .map_err(|e| SwitchError::rejected(format!("Stage A units preflight failed: {e:#}")))?;

    let _ = open_confined_dir_under(Path::new(RUN_LOAM_DIR), Path::new("tx"), true, 0o700)
        .map_err(|e| SwitchError::operational(format!("creating {TX_DIR}: {e:#}")))?;
    let stage_dir = Path::new(TX_DIR).join(format!(".stage-a-{tx_id}"));
    let _ = fs::remove_dir_all(&stage_dir);
    let preflight_res: Result<()> = (|| {
        fs::create_dir(&stage_dir)?;
        fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700))?;
        let normal = stage_dir.join("normal");
        let early = stage_dir.join("early");
        let late = stage_dir.join("late");
        for d in [&normal, &early, &late] {
            fs::create_dir(d)?;
            fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
        }
        let out = Command::new(LOAM_GENERATOR_BIN)
            .arg(&normal)
            .arg(&early)
            .arg(&late)
            .env_clear()
            .env("LOAM_GEN_TARGET", cand_gen_dir)
            .output()
            .with_context(|| format!("spawning Stage A '{LOAM_GENERATOR_BIN}'"))?;
        ensure!(
            out.status.success(),
            "Stage A loam-generator exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
        verify_private_generator_dirs_stage_a(
            &normal,
            &early,
            &late,
            &GeneratorVerifyExpected {
                seed_sha256: cand_seed_sha256,
                config_verity_digest: &cand_seed.products.config.erofs_verity_digest,
                apps_verity_digest: &cand_seed.products.apps.erofs_verity_digest,
                tree: &expected_tree,
                require_root_owned: true,
            },
        )?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&stage_dir);
    preflight_res.map_err(|e| SwitchError::rejected(format!("Stage A preflight failed: {e:#}")))
}

pub(crate) fn preflight_check_continuity_propagation(
    cand_units: &UnitsManifest,
    vendor_index: &VendorUnitsIndex,
) -> SwitchResult<()> {
    let violations = check_never_restart_live_propagation(&cand_units.units, vendor_index);
    if !violations.is_empty() {
        return Err(SwitchError::trial_boot_required(format!(
            "Stage A never-restart-live propagation violation: {}",
            violations.join("; ")
        )));
    }
    Ok(())
}

pub(crate) fn start_and_wait_activate_unit(
    client: &mut SystemdClient,
    tx_id: &str,
    rem_act_usec: u64,
    deadlines: &TxDeadlines,
) -> SwitchResult<()> {
    let act_unit = format!("loam-switch-activate@{tx_id}.service");
    let exec_start: Vec<(String, Vec<String>, bool)> = vec![(
        "/usr/bin/loam-switch".to_string(),
        vec![
            "/usr/bin/loam-switch".to_string(),
            "internal-activate".to_string(),
            "--tx".to_string(),
            tx_id.to_string(),
        ],
        false,
    )];
    let exec_stop_post: Vec<(String, Vec<String>, bool)> = vec![(
        "/usr/bin/loam-switch".to_string(),
        vec![
            "/usr/bin/loam-switch".to_string(),
            "internal-activation-stopped".to_string(),
            "--tx".to_string(),
            tx_id.to_string(),
        ],
        false,
    )];

    let exec_start_val = OwnedValue::try_from(Value::from(exec_start))
        .map_err(|e| SwitchError::operational(format!("encoding ExecStart: {e}")))?;
    let exec_stop_post_val = OwnedValue::try_from(Value::from(exec_stop_post))
        .map_err(|e| SwitchError::operational(format!("encoding ExecStopPost: {e}")))?;

    let props: Vec<(&str, OwnedValue)> = vec![
        (
            "Description",
            OwnedValue::from(Str::from(format!("Loam live switch activation {tx_id}"))),
        ),
        ("Type", OwnedValue::from(Str::from("oneshot"))),
        ("Slice", OwnedValue::from(Str::from("system.slice"))),
        ("ManagedOOMPreference", OwnedValue::from(Str::from("omit"))),
        ("KillMode", OwnedValue::from(Str::from("control-group"))),
        ("TimeoutStartUSec", OwnedValue::from(rem_act_usec)),
        (
            "TimeoutStartFailureMode",
            OwnedValue::from(Str::from("kill")),
        ),
        ("TimeoutStopUSec", OwnedValue::from(3_000_000u64)),
        ("TimeoutAbortUSec", OwnedValue::from(3_000_000u64)),
        ("ExecStart", exec_start_val),
        ("ExecStopPost", exec_stop_post_val),
    ];

    let wait_deadline = deadlines.activation_deadline_mono_ms.saturating_add(5_000);
    if let Some(jid) = client
        .start_transient_unit(&act_unit, "replace", &props)
        .map_err(|e| SwitchError::activation(format!("StartTransientUnit({act_unit}): {e:#}")))?
    {
        if let Ok(Some(path)) = client.get_unit_if_loaded(&act_unit)
            && let Ok(up) = client.get_unit_properties_resilient(&path.as_ref())
            && up.load_state == "loaded"
        {
            let expected_frag = format!("/run/systemd/transient/{act_unit}");
            if up.fragment_path != expected_frag || !up.drop_in_paths.is_empty() {
                return Err(SwitchError::rejected(format!(
                    "activation service {act_unit} provenance invalid (frag='{}', dropins={:?})",
                    up.fragment_path, up.drop_in_paths
                )));
            }
        }
        let waited = BTreeMap::from([(jid, WaitedJob::new(&act_unit, "start"))]);
        let _ = wait_for_jobs(client, &waited, true, &[], wait_deadline, false);
    }

    loop {
        let still_running = client
            .get_unit_if_loaded(&act_unit)
            .ok()
            .flatten()
            .and_then(|p| client.get_unit_properties_resilient(&p.as_ref()).ok())
            .is_some_and(|up| {
                matches!(
                    up.active_state.as_str(),
                    "activating" | "active" | "reloading"
                )
            });
        let now = monotonic_now_ms().unwrap_or(wait_deadline);
        if !still_running || now >= wait_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
