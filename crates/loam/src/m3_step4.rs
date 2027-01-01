//! Milestone 3 Step 4 live KVM lifecycle verification suite (`--tier m3-step4`,
//! `M3_SPEC.md` §9 Step 4):
//!
//! 1. Builds two-disk ZFS install (Deployment A, epoch 1) and two offline
//!    candidate bundles:
//!    - Candidate B (epoch 2, distinct `boot_id`): valid promotion target.
//!    - Candidate C (epoch 2, unreachable offline `network_probe`): exercises
//!      pre-deadline settlement failure, fallback reboot, reconciliation, and
//!      `E_BOOT_PREVIOUSLY_FAILED` anti-loop rejection.
//! 2. SeaBIOS live trial promotion + ESP divergence/repair + GC:
//!    - Rejects same-`boot_id` staging (`E_USE_LIVE_SWITCH`).
//!    - Stages Candidate B (`loam-boot stage --bundle`).
//!    - Corrupts Disk B `grub.cfg` -> asserts `loam-boot trial` fails closed with
//!      `E_ESP_DIVERGENCE` and zero `authorized.json` mutation.
//!    - Runs `loam-boot repair-esp` -> converges both ESPs.
//!    - Arms `loam-boot trial <B>` -> real SeaBIOS QEMU reboot (`QMP RESET`) ->
//!      `loam-boot-settle.service` promotes B with conservative epoch floor `1`,
//!      publishes `/run/loam/boot-settled.json`, updates both ESPs -> injects an
//!      orphan fs-verity object and runs `loam-boot gc --json` proving cleanup!
//! 3. OVMF UEFI boot of the promoted disks verifying Candidate B boots cleanly
//!    as the confirmed default under UEFI.
//! 4. Pre-deadline trial settlement failure & fallback reconciliation:
//!    - Stages Candidate C (unreachable `network_probe`) and arms `trial` ->
//!      real QEMU reboot into C -> `loam-boot settle` fails BEFORE deadline,
//!      marks `Failed`, records `boot-failed.json`, clears `next_entry`, and
//!      reboots (`QMP RESET`) back into confirmed B -> verifies fallback
//!      reconciliation (`trial == None`) and `E_BOOT_PREVIOUSLY_FAILED` on replay.

use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use loam_core::boot_auth::compute_boot_id;
use loam_core::disk::BootIdentity;
use loam_core::jcs::to_jcs_bytes;
use loam_core::seed::{TrustExpectation, sign_seed, verify_seed};
use serde::Serialize;

use crate::build::assemble_unsigned_seed;
use crate::builder::create_unique_subdir;
use crate::install::{
    DEFAULT_M3_DISK_SIZE_MIB, InstallOptions, load_disk_config_file, pack_final_initrd,
    run_loam_install, run_warm_build_and_pack_closures,
};
use crate::m3_qemu::{FirmwareMode, M3DiskAttachment, M3VmOptions, run_m3_installed_vm};
use crate::scratch::{
    ensure_confined_dir, write_atomic_scratch_file_group, write_new_scratch_file,
};
use crate::tier3::KEY_ID;

#[derive(Debug, Clone, Serialize)]
pub struct M3Step4Case {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct M3Step4Report {
    pub ok: bool,
    pub host: String,
    pub pool_name: String,
    pub boot_id_a: String,
    pub boot_id_b: String,
    pub boot_id_c: String,
    pub cases: Vec<M3Step4Case>,
    pub elapsed_ms: f64,
}

struct BuiltCandidateBundle {
    boot_id: String,
    seed_sha256: String,
    bundle_dir: PathBuf,
}

pub fn run_m3_step4_suite(
    manifest_path: &Path,
    disk_config_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<M3Step4Report> {
    let total_start = Instant::now();
    let scratch_dir = ensure_confined_dir(scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let suite_dir = create_unique_subdir(&scratch_dir, "m3-step4")?;
    let disk_cfg = load_disk_config_file(disk_config_path)?;

    let disk_a = suite_dir.join("disk-a.raw");
    let disk_b = suite_dir.join("disk-b.raw");
    let install_out = suite_dir.join("install-out");
    let install_rep = run_loam_install(&InstallOptions {
        manifest_path: manifest_path.to_path_buf(),
        disk_config_path: disk_config_path.to_path_buf(),
        lock_path: lock_path.to_path_buf(),
        disk_a_path: disk_a.clone(),
        disk_b_path: disk_b.clone(),
        out_dir: install_out.clone(),
        scratch_dir: scratch_dir.clone(),
        wipe: true,
        disk_size_mib: DEFAULT_M3_DISK_SIZE_MIB,
        enable_test_smoke_auto: true,
        run_closure_negatives: false,
    })?;

    let boot_identity: BootIdentity =
        serde_json::from_slice(&fs::read(install_out.join("boot-identity.json"))?)?;
    boot_identity.validate()?;

    let (bundle_same_a, bundle_b, bundle_c) = build_step4_candidate_bundles(
        manifest_path,
        lock_path,
        &scratch_dir,
        &tmpdir,
        &suite_dir,
        &boot_identity,
    )?;

    let disks = vec![
        M3DiskAttachment {
            path: disk_a.clone(),
            serial: disk_cfg.disks[0].serial.clone(),
            readonly: false,
            bootindex: Some(1),
        },
        M3DiskAttachment {
            path: disk_b.clone(),
            serial: disk_cfg.disks[1].serial.clone(),
            readonly: false,
            bootindex: Some(2),
        },
    ];

    let cases = vec![
        run_case_trial_promote_and_gc(
            &disks,
            &suite_dir,
            &tmpdir,
            &install_rep.active_boot_id,
            &bundle_same_a,
            &bundle_b,
        )?,
        run_case_promoted_ovmf_uefi(&disks, &suite_dir, &tmpdir, &bundle_b.boot_id)?,
        run_case_trial_fallback_and_anti_loop(
            &disks,
            &suite_dir,
            &tmpdir,
            &bundle_b.boot_id,
            &bundle_c,
        )?,
    ];

    let _ = fs::remove_file(&disk_a);
    let _ = fs::remove_file(&disk_b);

    let ok = cases.iter().all(|c| c.passed);
    Ok(M3Step4Report {
        ok,
        host: install_rep.host,
        pool_name: install_rep.pool_name,
        boot_id_a: install_rep.active_boot_id,
        boot_id_b: bundle_b.boot_id,
        boot_id_c: bundle_c.boot_id,
        cases,
        elapsed_ms: total_start.elapsed().as_secs_f64() * 1000.0,
    })
}

fn build_step4_candidate_bundles(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
    suite_dir: &Path,
    boot_identity: &BootIdentity,
) -> Result<(
    BuiltCandidateBundle,
    BuiltCandidateBundle,
    BuiltCandidateBundle,
)> {
    let base_manifest_src = fs::read_to_string(manifest_path)?;
    let fixtures_dir = manifest_path
        .parent()
        .context("manifest has no parent dir")?;
    let manifest_b_path = write_variant_manifest(
        &suite_dir.join("manifests"),
        "host-b.toml",
        fixtures_dir,
        &base_manifest_src,
        "hello-from-m3-trial-b",
        Some("10.0.2.100:18080"),
    )?;
    let manifest_c_path = write_variant_manifest(
        &suite_dir.join("manifests"),
        "host-c.toml",
        fixtures_dir,
        &base_manifest_src,
        "hello-from-m3-trial-c",
        Some("10.0.2.100:18081"),
    )?;

    let bundle_same_a = build_test_candidate_bundle(
        manifest_path,
        lock_path,
        scratch_dir,
        tmpdir,
        &suite_dir.join("build-same-a"),
        boot_identity,
        1,
        None,
        &suite_dir.join("bundle-same-a"),
    )?;
    let bundle_b = build_test_candidate_bundle(
        &manifest_b_path,
        lock_path,
        scratch_dir,
        tmpdir,
        &suite_dir.join("build-b"),
        boot_identity,
        2,
        Some("loam-m3-trial-b-v1"),
        &suite_dir.join("bundle-b"),
    )?;
    let bundle_c = build_test_candidate_bundle(
        &manifest_c_path,
        lock_path,
        scratch_dir,
        tmpdir,
        &suite_dir.join("build-c"),
        boot_identity,
        2,
        Some("loam-m3-trial-c-v1"),
        &suite_dir.join("bundle-c"),
    )?;
    Ok((bundle_same_a, bundle_b, bundle_c))
}

fn write_variant_manifest(
    dir: &Path,
    filename: &str,
    fixtures_dir: &Path,
    base_src: &str,
    new_message: &str,
    network_probe_addr: Option<&str>,
) -> Result<PathBuf> {
    let dir = ensure_confined_dir(dir)?;
    // Copy vendor-units.lock.toml alongside the variant manifest so confined
    // fixture loading resolves identically to fixtures/m1-host.toml.
    let vendor_dst = dir.join("vendor-units.lock.toml");
    if !vendor_dst.exists() {
        fs::copy(fixtures_dir.join("vendor-units.lock.toml"), &vendor_dst)?;
    }
    let mut updated = base_src.replace(
        "message = \"hello-from-m1-v1\"",
        &format!("message = \"{new_message}\""),
    );
    if let Some(addr) = network_probe_addr {
        updated.push_str(&format!(
            "\n[deploy.network_probe]\ntcp_addr = \"{addr}\"\ntimeout_ms = 3000\nrequire_non_loopback = true\n"
        ));
    }
    write_new_scratch_file(&dir.join(filename), updated.as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn build_test_candidate_bundle(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
    run_dir: &Path,
    boot_identity: &BootIdentity,
    policy_epoch: u64,
    cmdline_policy: Option<&str>,
    bundle_dir: &Path,
) -> Result<BuiltCandidateBundle> {
    let run_dir = ensure_confined_dir(run_dir)?;
    let bundle_dir = ensure_confined_dir(bundle_dir)?;
    let warm = run_warm_build_and_pack_closures(
        manifest_path,
        lock_path,
        scratch_dir,
        tmpdir,
        &run_dir,
        false,
        Some(&bundle_dir),
        true, // same base already on target; export apps + config cleanly
    )?;
    let boot_identity_jcs = to_jcs_bytes(boot_identity)?;
    let expectation = TrustExpectation {
        host: warm.linked.host_name.clone(),
        target: warm.linked.target.clone(),
    };
    let (prod_initrd, prod_initrd_sha256) = pack_final_initrd(
        &warm.closures.prod_closure_cpio,
        &warm.loam_init_bytes,
        &warm.pk,
        &expectation,
        &boot_identity_jcs,
        true, // suite-gated test candidate initrd
        false,
    )?;

    let mut unsigned = assemble_unsigned_seed(
        &warm.linked,
        &warm.rendered,
        &warm.products.base,
        &warm.products.apps,
        &warm.products.config,
        &warm.closures.vmlinuz_sha256,
        &prod_initrd_sha256,
        &warm.lock_sha256,
        &warm.probe_app,
        warm.app_entry.clone(),
    );
    unsigned.policy_epoch = policy_epoch;
    unsigned.products.base.cmdline_policy = cmdline_policy.map(str::to_string);

    let (signed_seed, seed_bytes, seed_sha256) = sign_seed(unsigned, &warm.sk, KEY_ID)?;
    verify_seed(&seed_bytes, &seed_sha256, &warm.pk, &expectation, None)?;
    let boot_id = compute_boot_id(&signed_seed)?;

    let seeds_dir = ensure_confined_dir(&bundle_dir.join("seeds"))?;
    write_atomic_scratch_file_group(&[
        (&bundle_dir.join("vmlinuz"), &warm.closures.vmlinuz),
        (&bundle_dir.join("initrd"), &prod_initrd),
        (&bundle_dir.join("seed.json"), &seed_bytes),
        (&seeds_dir.join(format!("{seed_sha256}.json")), &seed_bytes),
    ])?;

    Ok(BuiltCandidateBundle {
        boot_id,
        seed_sha256,
        bundle_dir,
    })
}

fn run_case_trial_promote_and_gc(
    disks: &[M3DiskAttachment],
    suite_dir: &Path,
    tmpdir: &Path,
    boot_id_a: &str,
    bundle_same_a: &BuiltCandidateBundle,
    bundle_b: &BuiltCandidateBundle,
) -> Result<M3Step4Case> {
    let share_dir = ensure_confined_dir(&suite_dir.join("share-promote"))?;
    copy_dir_recursive(&bundle_same_a.bundle_dir, &share_dir.join("bundle-same-a"))?;
    copy_dir_recursive(&bundle_b.bundle_dir, &share_dir.join("bundle-b"))?;
    let script = render_promote_and_gc_script(boot_id_a, bundle_b);
    write_new_scratch_file(&share_dir.join("run.sh"), script.as_bytes())?;

    // Start an offline loopback peer forwarded into the guest via QEMU SLIRP
    // `guestfwd=tcp:10.0.2.100:18080-tcp:127.0.0.1:<port>` so Candidate B
    // proves a real reachable non-loopback network probe succeeds during settle (S13).
    let listener =
        TcpListener::bind("127.0.0.1:0").context("binding offline host network probe peer")?;
    listener
        .set_nonblocking(true)
        .context("setting nonblocking mode on host network probe peer")?;
    let host_port = listener.local_addr()?.port();
    let stop_peer = Arc::new(AtomicBool::new(false));
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let stop_flag = Arc::clone(&stop_peer);
    let accepted_counter = Arc::clone(&accepted_conns);
    let peer_thread = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((_stream, _addr)) => {
                    accepted_counter.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let run_res = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::SeaBios,
        disks: disks.to_vec(),
        run_dir: suite_dir.join("vm-promote"),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: 2048,
        smp: 2,
        enable_i6300esb: true,
        allow_reboot: true,
        select_rescue_menu: false,
        share_test_dir: Some(share_dir),
        enable_user_net: true,
        user_net_guestfwd: Some(("10.0.2.100:18080".to_string(), host_port)),
        timeout: Duration::from_secs(240),
    });
    stop_peer.store(true, Ordering::Relaxed);
    let _ = peer_thread.join();
    let run = run_res?;
    let peer_hits = accepted_conns.load(Ordering::Relaxed);

    Ok(evaluate_promote_and_gc_run(
        &run,
        boot_id_a,
        &bundle_b.boot_id,
        peer_hits,
    ))
}

fn render_promote_and_gc_script(boot_id_a: &str, bundle_b: &BuiltCandidateBundle) -> String {
    format!(
        r##"#!/usr/bin/bash
set -euo pipefail
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "STEP4_SCRIPT_ERROR rc=$rc" >&2; sync; systemctl --no-block poweroff || poweroff -f; fi' EXIT
BOOT_ID="$(sed -n 's/.*"boot_id":"\([^"]*\)".*/\1/p' /run/loam/trust/boot-context.json)"
if [ "$BOOT_ID" = "{boot_id_a}" ]; then
  if /usr/bin/loam-boot stage --bundle /mnt/loam-test/bundle-same-a --json >/tmp/same.out 2>&1; then
    echo "ERROR: same-boot-id stage unexpectedly succeeded" >&2
    exit 1
  fi
  grep -q "E_USE_LIVE_SWITCH" /tmp/same.out

  STAGE_JSON="$(/usr/bin/loam-boot stage --bundle /mnt/loam-test/bundle-b --json)"

  REV_BEFORE="$(sed -n 's/.*"revision":\([0-9]*\).*/\1/p' /persist/var/lib/loam/deployments/authorized.json)"
  echo "# corrupted" >> /boot-fallback/grub/grub.cfg
  sync
  if /usr/bin/loam-boot trial "{boot_id_b}" --seed "{seed_b}" --no-reboot --json >/tmp/div.out 2>&1; then
    echo "ERROR: trial unexpectedly succeeded with divergent ESP" >&2
    exit 1
  fi
  grep -q "E_ESP_DIVERGENCE" /tmp/div.out
  REV_AFTER="$(sed -n 's/.*"revision":\([0-9]*\).*/\1/p' /persist/var/lib/loam/deployments/authorized.json)"
  [ "$REV_BEFORE" = "$REV_AFTER" ]

  REPAIR_JSON="$(/usr/bin/loam-boot repair-esp --json)"
  STATUS_PRE="$(/usr/bin/loam-boot status --json)"
  printf '\nLOAM_REPORT_BEGIN\n{{"ok":true,"mode":"step4-boot1-armed","stage":%s,"repair":%s,"status_pre":%s}}\nLOAM_REPORT_END\n' \
    "$STAGE_JSON" "$REPAIR_JSON" "$STATUS_PRE"
  sync
  /usr/bin/loam-boot trial "{boot_id_b}" --seed "{seed_b}" --json
  exit 0
fi

STATUS_POST="$(/usr/bin/loam-boot status --json)"
AUTH_JSON="$(cat /persist/var/lib/loam/deployments/authorized.json)"
SETTLED_JSON="$(cat /run/loam/boot-settled.json)"
ORPHAN_HEX="$(/run/loam/m3-test-helper --m3-inject-orphan 131072)"
GC_JSON="$(/usr/bin/loam-boot gc --json)"
printf '\nLOAM_REPORT_BEGIN\n{{"ok":true,"mode":"step4-boot2-promoted","boot_id":"%s","status":%s,"authorized":%s,"settled":%s,"orphan":"%s","gc":%s}}\nLOAM_REPORT_END\n' \
  "$BOOT_ID" "$STATUS_POST" "$AUTH_JSON" "$SETTLED_JSON" "$ORPHAN_HEX" "$GC_JSON"
sync
systemctl --no-block poweroff || poweroff -f
"##,
        boot_id_a = boot_id_a,
        boot_id_b = bundle_b.boot_id,
        seed_b = bundle_b.seed_sha256,
    )
}

fn evaluate_promote_and_gc_run(
    run: &crate::m3_qemu::M3VmRunResult,
    boot_id_a: &str,
    boot_id_b: &str,
    peer_hits: usize,
) -> M3Step4Case {
    let boot1 = run
        .reports
        .iter()
        .find(|r| r.get("mode").and_then(|v| v.as_str()) == Some("step4-boot1-armed"));
    let boot2 = run
        .reports
        .iter()
        .find(|r| r.get("mode").and_then(|v| v.as_str()) == Some("step4-boot2-promoted"));
    let clean_cycle = !run.timed_out
        && run.exit_code == Some(0)
        && run.qmp_connected
        && run.qmp_guest_reset
        && run.qmp_guest_poweroff
        && !run.qmp_watchdog_fired;
    let boot2_ok = boot2.is_some_and(|r| {
        r.get("boot_id").and_then(|v| v.as_str()) == Some(boot_id_b)
            && r.pointer("/status/ok").and_then(|v| v.as_bool()) == Some(true)
            && r.pointer("/status/boot_settled").and_then(|v| v.as_bool()) == Some(true)
            && r.pointer("/status/active_boot_id").and_then(|v| v.as_str()) == Some(boot_id_b)
            && r.pointer("/authorized/min_policy_epoch")
                .and_then(|v| v.as_u64())
                == Some(1)
            && r.pointer("/authorized/previous_boot_id")
                .and_then(|v| v.as_str())
                == Some(boot_id_a)
            && r.pointer("/authorized/trial").is_some_and(|v| v.is_null())
            && r.pointer("/gc/ok").and_then(|v| v.as_bool()) == Some(true)
            && r.pointer("/gc/objects_removed")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                >= 1
    });
    let peer_ok = peer_hits >= 1;
    M3Step4Case {
        name: "trial_stage_esp_divergence_repair_promote_gc_seabios".into(),
        passed: clean_cycle && boot1.is_some() && boot2_ok && peer_ok,
        detail: format!(
            "clean_cycle={clean_cycle}(to={} rc={:?} rst={} pwr={} wdt={}) peer_hits={peer_hits} boot1={} boot2_ok={boot2_ok} boot2={boot2:?}",
            run.timed_out,
            run.exit_code,
            run.qmp_guest_reset,
            run.qmp_guest_poweroff,
            run.qmp_watchdog_fired,
            boot1.is_some()
        ),
        elapsed_ms: run.elapsed_ms,
    }
}

fn run_case_promoted_ovmf_uefi(
    disks: &[M3DiskAttachment],
    suite_dir: &Path,
    tmpdir: &Path,
    expected_boot_id: &str,
) -> Result<M3Step4Case> {
    let share_dir = ensure_confined_dir(&suite_dir.join("share-uefi"))?;
    let script = r#"#!/usr/bin/bash
set -euo pipefail
FW="bios"
[ -d /sys/firmware/efi ] && FW="uefi"
STATUS_JSON="$(/usr/bin/loam-boot status --json)"
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"step4-uefi-promoted","firmware":"%s","status":%s}\nLOAM_REPORT_END\n' \
  "$FW" "$STATUS_JSON"
sync
systemctl --no-block poweroff || poweroff -f
"#;
    write_new_scratch_file(&share_dir.join("run.sh"), script.as_bytes())?;

    let run = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::OvmfUefi,
        disks: disks.to_vec(),
        run_dir: suite_dir.join("vm-uefi"),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: 2048,
        smp: 2,
        enable_i6300esb: true,
        allow_reboot: false,
        select_rescue_menu: false,
        share_test_dir: Some(share_dir),
        enable_user_net: false,
        user_net_guestfwd: None,
        timeout: Duration::from_secs(120),
    })?;

    let rep = run
        .reports
        .iter()
        .find(|r| r.get("mode").and_then(|v| v.as_str()) == Some("step4-uefi-promoted"));
    let clean = !run.timed_out
        && run.exit_code == Some(0)
        && run.qmp_connected
        && run.qmp_guest_poweroff
        && !run.qmp_guest_reset;
    let ok = rep.is_some_and(|r| {
        r.get("firmware").and_then(|v| v.as_str()) == Some("uefi")
            && r.pointer("/status/ok").and_then(|v| v.as_bool()) == Some(true)
            && r.pointer("/status/boot_id").and_then(|v| v.as_str()) == Some(expected_boot_id)
            && r.pointer("/status/active_boot_id").and_then(|v| v.as_str())
                == Some(expected_boot_id)
    });

    Ok(M3Step4Case {
        name: "promoted_boot_ovmf_uefi".into(),
        passed: clean && ok,
        detail: format!("clean={clean} ok={ok} rep={rep:?}"),
        elapsed_ms: run.elapsed_ms,
    })
}

fn run_case_trial_fallback_and_anti_loop(
    disks: &[M3DiskAttachment],
    suite_dir: &Path,
    tmpdir: &Path,
    confirmed_boot_id: &str,
    bundle_c: &BuiltCandidateBundle,
) -> Result<M3Step4Case> {
    let share_dir = ensure_confined_dir(&suite_dir.join("share-fallback"))?;
    copy_dir_recursive(&bundle_c.bundle_dir, &share_dir.join("bundle-c"))?;

    let script = format!(
        r#"#!/usr/bin/bash
set -euo pipefail
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "STEP4_FALLBACK_ERROR rc=$rc" >&2; sync; systemctl --no-block poweroff || poweroff -f; fi' EXIT
BOOT_ID="$(sed -n 's/.*"boot_id":"\([^"]*\)".*/\1/p' /run/loam/trust/boot-context.json)"
if [ ! -f /persist/var/lib/loam/boot-failed.json ]; then
  # Boot 1: Stage Candidate C (unreachable network_probe) and arm trial -> reboot!
  STAGE_JSON="$(/usr/bin/loam-boot stage --bundle /mnt/loam-test/bundle-c --json)"
  printf '\nLOAM_REPORT_BEGIN\n{{"ok":true,"mode":"step4-fallback-armed","stage":%s}}\nLOAM_REPORT_END\n' "$STAGE_JSON"
  sync
  /usr/bin/loam-boot trial "{boot_id_c}" --seed "{seed_c}" --json
  exit 0
fi

# Boot 3 (after Candidate C failed settlement and rebooted back to confirmed B!):
STATUS_JSON="$(/usr/bin/loam-boot status --json)"
AUTH_JSON="$(cat /persist/var/lib/loam/deployments/authorized.json)"
FAILED_JSON="$(cat /persist/var/lib/loam/boot-failed.json)"
REPLAY_REJECTED=false
if ! /usr/bin/loam-boot trial "{boot_id_c}" --seed "{seed_c}" --no-reboot --json >/tmp/replay.out 2>&1; then
  if grep -q "E_BOOT_PREVIOUSLY_FAILED" /tmp/replay.out; then
    REPLAY_REJECTED=true
  fi
fi
printf '\nLOAM_REPORT_BEGIN\n{{"ok":true,"mode":"step4-fallback-reconciled","boot_id":"%s","replay_rejected":%s,"status":%s,"authorized":%s,"boot_failed":%s}}\nLOAM_REPORT_END\n' \
  "$BOOT_ID" "$REPLAY_REJECTED" "$STATUS_JSON" "$AUTH_JSON" "$FAILED_JSON"
sync
systemctl --no-block poweroff || poweroff -f
"#,
        boot_id_c = bundle_c.boot_id,
        seed_c = bundle_c.seed_sha256,
    );
    write_new_scratch_file(&share_dir.join("run.sh"), script.as_bytes())?;

    let run = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::SeaBios,
        disks: disks.to_vec(),
        run_dir: suite_dir.join("vm-fallback"),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: 2048,
        smp: 2,
        enable_i6300esb: true,
        allow_reboot: true,
        select_rescue_menu: false,
        share_test_dir: Some(share_dir),
        enable_user_net: true, // restricted offline NIC with unreachable peer
        user_net_guestfwd: None,
        timeout: Duration::from_secs(240),
    })?;

    let rec = run
        .reports
        .iter()
        .find(|r| r.get("mode").and_then(|v| v.as_str()) == Some("step4-fallback-reconciled"));
    let clean = !run.timed_out
        && run.exit_code == Some(0)
        && run.qmp_connected
        && run.qmp_guest_reset
        && run.qmp_guest_poweroff
        && !run.qmp_watchdog_fired;
    let ok = rec.is_some_and(|r| {
        r.get("boot_id").and_then(|v| v.as_str()) == Some(confirmed_boot_id)
            && r.get("replay_rejected").and_then(|v| v.as_bool()) == Some(true)
            && r.pointer("/status/ok").and_then(|v| v.as_bool()) == Some(true)
            && r.pointer("/status/active_boot_id").and_then(|v| v.as_str())
                == Some(confirmed_boot_id)
            && r.pointer("/authorized/trial").is_some_and(|v| v.is_null())
            && r.pointer("/boot_failed/entries/0/boot_id")
                .and_then(|v| v.as_str())
                == Some(bundle_c.boot_id.as_str())
            && r.pointer("/boot_failed/entries/0/reason")
                .and_then(|v| v.as_str())
                .is_some_and(|s| {
                    s.contains("network reachability probe failed connecting to 10.0.2.100:18081")
                })
    });

    Ok(M3Step4Case {
        name: "trial_pre_deadline_failure_fallback_and_anti_loop".into(),
        passed: clean && ok,
        detail: format!(
            "clean={clean}(to={} rc={:?} rst={} pwr={} wdt={}) ok={ok} rec={rec:?}",
            run.timed_out,
            run.exit_code,
            run.qmp_guest_reset,
            run.qmp_guest_poweroff,
            run.qmp_watchdog_fired
        ),
        elapsed_ms: run.elapsed_ms,
    })
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let s = entry.path();
        let d = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&s, &d)?;
        } else {
            fs::copy(&s, &d)?;
        }
    }
    Ok(())
}
