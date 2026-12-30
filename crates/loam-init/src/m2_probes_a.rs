//! Authenticated initrd KVM probe scripts for Milestone 2 exit criteria
//! `M2-E1` through `M2-E4` (`docs/M2_SPEC.md` §7.2).
//!
//! All probe scripts are compiled into `loam-init` and authenticated via
//! `TrustedInitrdProbe` SHA-256 inside read-only `/run/loam/trust/boot-context.json`.
//! Scripts are NEVER loaded from writable `/persist`.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use anyhow::{Result, bail};
use loam_core::manifests::TrustedInitrdProbe;
use loam_core::seed::sha256_hex;

use crate::boot_mode::ResolvedBootAuth;
use crate::m2_probes_b;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum M2ProbeScenario {
    E1,
    E2Core,
    E2PrePub,
    E2HardReset,
    E2Trial,
    E3,
    E4Trigger,
    E4Verify,
    E5,
    E6,
    E7Live,
    E7cBoot,
    E8Live,
}

impl M2ProbeScenario {
    pub(crate) fn from_cmdline(val: &str) -> Result<Self> {
        match val {
            "e1" => Ok(Self::E1),
            "e2_core" => Ok(Self::E2Core),
            "e2_prepub" => Ok(Self::E2PrePub),
            "e2_hard_reset" => Ok(Self::E2HardReset),
            "e2_trial" => Ok(Self::E2Trial),
            "e3" => Ok(Self::E3),
            "e4_trigger" => Ok(Self::E4Trigger),
            "e4_verify" => Ok(Self::E4Verify),
            "e5" => Ok(Self::E5),
            "e6" => Ok(Self::E6),
            "e7_live" => Ok(Self::E7Live),
            "e7c_boot" => Ok(Self::E7cBoot),
            "e8_live" => Ok(Self::E8Live),
            other => bail!("unknown loam.m2_probe scenario '{other}'"),
        }
    }

    pub(crate) fn slug(self) -> &'static str {
        match self {
            Self::E1 => "e1",
            Self::E2Core => "e2-core",
            Self::E2PrePub => "e2-prepub",
            Self::E2HardReset => "e2-hard-reset",
            Self::E2Trial => "e2-trial",
            Self::E3 => "e3",
            Self::E4Trigger => "e4-trigger",
            Self::E4Verify => "e4-verify",
            Self::E5 => "e5",
            Self::E6 => "e6",
            Self::E7Live => "e7-live",
            Self::E7cBoot => "e7c-boot",
            Self::E8Live => "e8-live",
        }
    }

    fn script(self) -> &'static str {
        match self {
            Self::E1 => SCRIPT_E1,
            Self::E2Core => SCRIPT_E2_CORE,
            Self::E2PrePub => SCRIPT_E2_PREPUB,
            Self::E2HardReset => SCRIPT_E2_HARD_RESET,
            Self::E2Trial => SCRIPT_E2_TRIAL,
            Self::E3 => SCRIPT_E3,
            Self::E4Trigger => SCRIPT_E4_TRIGGER,
            Self::E4Verify => SCRIPT_E4_VERIFY,
            Self::E5 => m2_probes_b::SCRIPT_E5,
            Self::E6 => m2_probes_b::SCRIPT_E6,
            Self::E7Live => m2_probes_b::SCRIPT_E7_LIVE,
            Self::E7cBoot => m2_probes_b::SCRIPT_E7C_BOOT,
            Self::E8Live => m2_probes_b::SCRIPT_E8_LIVE,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_m2_fault_probe(
    scenario: M2ProbeScenario,
    fault_partial_gen: bool,
    sysroot: &Path,
    auth: &ResolvedBootAuth,
    unit_name_probe: &str,
    socket: &str,
    message: &str,
    runtime_exec: &str,
    run_unit_dir: &Path,
) -> Result<TrustedInitrdProbe> {
    if scenario == M2ProbeScenario::E7cBoot && fault_partial_gen {
        let passwd_sha = sha256_hex(&fs::read(sysroot.join("etc/passwd"))?);
        let group_sha = sha256_hex(&fs::read(sysroot.join("etc/group"))?);
        fs::create_dir_all("/run/loam")?;
        fs::write(
            "/run/loam/pre-pid1-etc-hashes.txt",
            format!("{passwd_sha}\t{group_sha}\n"),
        )?;
        let fault_path = Path::new("/run/loam/fault-inject.json");
        fs::write(fault_path, b"{\"partial_generator_omit_marker\":true}")?;
        fs::set_permissions(fault_path, fs::Permissions::from_mode(0o600))?;
    }
    let probe_dst = Path::new("/run/loam/m2-probe.sh");
    fs::write(probe_dst, scenario.script())?;
    fs::set_permissions(probe_dst, fs::Permissions::from_mode(0o755))?;
    fs::write("/run/loam/expected-message.txt", message)?;
    fs::write("/run/loam/probe-exec.txt", runtime_exec)?;

    let wanted_by_basic = scenario == M2ProbeScenario::E7cBoot;
    let unit_name = format!("loam-m2-{}-probe.service", scenario.slug());
    let (after_line, wants_dir_name, ordered_after_service) = if wanted_by_basic {
        (
            "After=basic.target".to_string(),
            "basic.target.wants",
            String::new(),
        )
    } else {
        (
            format!("After=multi-user.target loam-boot-verify.service {unit_name_probe}"),
            "multi-user.target.wants",
            unit_name_probe.to_string(),
        )
    };
    let install_target = if wanted_by_basic {
        "basic.target"
    } else {
        "multi-user.target"
    };

    let probe_unit = format!(
        "[Unit]\n\
         Description=Loam M2 Fault Suite Probe ({})\n\
         {after_line}\n\
         SuccessAction=poweroff-immediate\n\
         FailureAction=poweroff-immediate\n\
         \n\
         [Service]\n\
         Type=simple\n\
         Environment=LOAM_PROBE_UNIT={unit_name_probe}\n\
         Environment=LOAM_PROBE_SOCKET={socket}\n\
         Environment=LOAM_BOOTED_SEED={}\n\
         ExecStart=/run/loam/m2-probe.sh\n\
         StandardOutput=tty\n\
         StandardError=tty\n\
         TTYPath=/dev/ttyS0\n\
         \n\
         [Install]\n\
         WantedBy={install_target}\n",
        scenario.slug(),
        auth.seed_sha256,
    );
    let unit_sha256 = sha256_hex(probe_unit.as_bytes());
    let wants_dir = run_unit_dir.join(wants_dir_name);
    fs::create_dir_all(&wants_dir)?;
    let unit_path = run_unit_dir.join(&unit_name);
    fs::write(&unit_path, &probe_unit)?;
    fs::set_permissions(&unit_path, fs::Permissions::from_mode(0o644))?;
    symlink(format!("../{unit_name}"), wants_dir.join(&unit_name))?;
    Ok(TrustedInitrdProbe {
        unit_name,
        unit_sha256,
        ordered_after_service,
        wanted_by_basic,
    })
}

const SCRIPT_E1: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
PID1_COMM="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e1","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

query_raw() {
  local out=""
  for _ in $(seq 1 50); do
    if [ -S "$LOAM_PROBE_SOCKET" ] && out="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" 2>/dev/null)"; then
      printf '%s' "$out"
      return 0
    fi
    sleep 0.1
  done
  LAST_OUT="probe raw query failed"
  return 1
}

wait_probe_msg() {
  local exp="$1"
  local raw=""
  for _ in $(seq 1 50); do
    if raw="$(query_raw 2>/dev/null)" && printf '%s' "$raw" | grep -Fq "\"message\":\"${exp}\""; then
      printf '%s' "$raw"
      return 0
    fi
    sleep 0.1
  done
  LAST_OUT="probe never served message '${exp}', last='${raw}'"
  return 1
}

LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
STAGING="/persist/var/lib/loam/staging"

STEP="wait_initial_units"
systemctl is-active --quiet loam-boot-verify.service
INIT_READY=false
for _ in $(seq 1 50); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && systemctl is-active --quiet m2-worker.service && [ -S "$LOAM_PROBE_SOCKET" ]; then
    INIT_READY=true
    break
  fi
  sleep 0.1
done
[ "$INIT_READY" = true ]
systemctl is-active --quiet m2-worker.service
WORKER_PID_0="$(systemctl show -p MainPID --value m2-worker.service)"
WORKER_INV_0="$(systemctl show -p InvocationID --value m2-worker.service)"
[ "$WORKER_PID_0" -gt 0 ]
[ -n "$WORKER_INV_0" ]
PROBE_PID_0="$(systemctl show -p MainPID --value "$LOAM_PROBE_UNIT")"
CUSTOM_A="$(cat /etc/loam/custom.conf | tr -d '\n')"
RAW_A="$(query_raw)"

STEP="e1a_config_switch_gen_b"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "pending-confirmation"'
TX_B="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
ACT_B_MS="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"activation_ms": \([0-9]\+\).*/\1/p' | head -n1)"
MSG_B="$(cat "$STAGING/msg-b.txt")"
RAW_B="$(wait_probe_msg "$MSG_B")"
CUSTOM_B="$(cat /etc/loam/custom.conf | tr -d '\n')"
CUSTOM_B_LINK="$(readlink /etc/loam/custom.conf)"
CUSTOM_B_STAT="$(stat -c '%d:%i' /etc/loam/custom.conf)"
MANAGED_ETC_B_JSON="$(cat /run/loam/etc-state/managed-etc.json)"
WORKER_PID_1="$(systemctl show -p MainPID --value m2-worker.service)"
WORKER_INV_1="$(systemctl show -p InvocationID --value m2-worker.service)"
LAST_OUT="$(/usr/bin/loam-switch confirm --tx "$TX_B" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "confirmed"'

STEP="e1b_apps_only_switch_gen_c"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-c.json" --window 60 --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "pending-confirmation"'
TX_C="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
ACT_C_MS="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"activation_ms": \([0-9]\+\).*/\1/p' | head -n1)"
RAW_C=""
RAW_C_OK=false
for _ in $(seq 1 50); do
  if RAW_C="$(query_raw 2>/dev/null)" && printf '%s' "$RAW_C" | grep -Fq '"revision":"m2-e1-gen-c"'; then
    RAW_C_OK=true
    break
  fi
  sleep 0.1
done
[ "$RAW_C_OK" = true ]
PROBE_PID_C="$(systemctl show -p MainPID --value "$LOAM_PROBE_UNIT")"
PROBE_EXE_C="$(readlink "/proc/${PROBE_PID_C}/exe")"
WORKER_PID_2="$(systemctl show -p MainPID --value m2-worker.service)"
WORKER_INV_2="$(systemctl show -p InvocationID --value m2-worker.service)"
LAST_OUT="$(/usr/bin/loam-switch confirm --tx "$TX_C" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "confirmed"'

STEP="e1c_evidence_only_no_deploy"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-c-ev.json" --window 60 --json 2>&1)"
EV_STATUS="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"status": "\([^"]*\)".*/\1/p' | head -n1)"
WORKER_PID_3="$(systemctl show -p MainPID --value m2-worker.service)"
WORKER_INV_3="$(systemctl show -p InvocationID --value m2-worker.service)"
KBOOT="$(cat /proc/sys/kernel/random/boot_id)"
CUR_TARGET="$(readlink /run/loam/current)"
AUTH_JSON="$(cat /persist/var/lib/loam/deployments/authorized.json)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e1","kernel_release":"%s","pid1_comm":"%s","kernel_boot_id":"%s","act_b_ms":%s,"act_c_ms":%s,"custom_a":"%s","custom_b":"%s","custom_b_link":"%s","custom_b_stat":"%s","managed_etc_b":%s,"worker_pid_0":%s,"worker_pid_1":%s,"worker_pid_2":%s,"worker_pid_3":%s,"worker_inv_0":"%s","worker_inv_1":"%s","worker_inv_2":"%s","worker_inv_3":"%s","probe_pid_0":%s,"probe_pid_c":%s,"probe_exe_c":"%s","raw_a":%s,"raw_b":%s,"raw_c":%s,"ev_status":"%s","current_target":"%s","authorized":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$KBOOT" "$ACT_B_MS" "$ACT_C_MS" "$CUSTOM_A" "$CUSTOM_B" "$CUSTOM_B_LINK" "$CUSTOM_B_STAT" "$MANAGED_ETC_B_JSON" \
  "$WORKER_PID_0" "$WORKER_PID_1" "$WORKER_PID_2" "$WORKER_PID_3" \
  "$WORKER_INV_0" "$WORKER_INV_1" "$WORKER_INV_2" "$WORKER_INV_3" \
  "$PROBE_PID_0" "$PROBE_PID_C" "$PROBE_EXE_C" "$RAW_A" "$RAW_B" "$RAW_C" "$EV_STATUS" "$CUR_TARGET" "$AUTH_JSON"
"#;

const SCRIPT_E2_CORE: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e2-core","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

write_fault() {
  printf '%s' "$1" > /run/loam/fault-inject.json.tmp
  chmod 0600 /run/loam/fault-inject.json.tmp
  mv /run/loam/fault-inject.json.tmp /run/loam/fault-inject.json
}
clear_fault() { rm -f /run/loam/fault-inject.json /run/loam/fault-inject.json.tmp; }

wait_done() {
  local tx="$1"
  local want="$2"
  for _ in $(seq 1 350); do
    if [ -f "/run/loam/tx/done/${tx}.json" ] && grep -Fq "\"terminal_state\":\"${want}\"" "/run/loam/tx/done/${tx}.json"; then
      return 0
    fi
    sleep 0.1
  done
  LAST_OUT="timeout waiting for done/${tx}.json == ${want}; cur=$(cat /run/loam/tx/state.json 2>/dev/null || echo none)"
  return 1
}

wait_probe_msg() {
  local exp="$1"
  local raw=""
  for _ in $(seq 1 50); do
    if [ -S "$LOAM_PROBE_SOCKET" ] && raw="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" 2>/dev/null)" && printf '%s' "$raw" | grep -Fq "\"message\":\"${exp}\""; then
      return 0
    fi
    sleep 0.1
  done
  LAST_OUT="probe never served '${exp}'"
  return 1
}

LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
STAGING="/persist/var/lib/loam/staging"
MSG_A="$(cat /run/loam/expected-message.txt)"
MSG_B="$(cat "$STAGING/msg-b.txt")"

STEP="wait_initial"
systemctl is-active --quiet loam-boot-verify.service
INIT_READY=false
for _ in $(seq 1 50); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && systemctl is-active --quiet m2-worker.service; then
    INIT_READY=true
    break
  fi
  sleep 0.1
done
[ "$INIT_READY" = true ]
WORKER_PID_0="$(systemctl show -p MainPID --value m2-worker.service)"
WORKER_INV_0="$(systemctl show -p InvocationID --value m2-worker.service)"

STEP="e2a_timeout_revert"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 20 --json 2>&1)"
TX_A="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
wait_probe_msg "$MSG_B"
wait_done "$TX_A" "previous_confirmed"
wait_probe_msg "$MSG_A"
[ "$(readlink /run/loam/current)" = "/run/loam/generations/${LOAM_BOOTED_SEED}" ]
[ "$(systemctl show -p MainPID --value m2-worker.service)" = "$WORKER_PID_0" ]
[ "$(systemctl show -p InvocationID --value m2-worker.service)" = "$WORKER_INV_0" ]

STEP="e2b_abort_idempotent_and_wrong_tx"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json 2>&1)"
TX_B="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
set +e
/usr/bin/loam-switch abort --tx 00000000000000000000000000000000 --json >/dev/null 2>&1
WRONG_ABORT_RC=$?
set -e
[ "$WRONG_ABORT_RC" -eq 4 ]
LAST_OUT="$(/usr/bin/loam-switch abort --tx "$TX_B" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"terminal_state": "previous_confirmed"'
LAST_OUT="$(/usr/bin/loam-switch abort --tx "$TX_B" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "terminal-noop"'
grep -Fq '"state":"previous_confirmed"' /run/loam/tx/state.json

STEP="e2c1_crash_before_auth_rename"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 20 --json 2>&1)"
TX_C1="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
write_fault '{"crash_confirm_before_auth_rename":true}'
set +e
/usr/bin/loam-switch confirm --tx "$TX_C1" --json >/dev/null 2>&1
C1_RC=$?
set -e
clear_fault
[ "$C1_RC" -ne 0 ]
grep -Fq '"revision":1' /persist/var/lib/loam/deployments/authorized.json
wait_done "$TX_C1" "previous_confirmed"
[ "$(readlink /run/loam/current)" = "/run/loam/generations/${LOAM_BOOTED_SEED}" ]
wait_probe_msg "$MSG_A"

STEP="e2c2_crash_after_auth_rename"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 20 --json 2>&1)"
TX_C2="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
write_fault '{"crash_confirm_after_auth_rename":true}'
set +e
/usr/bin/loam-switch confirm --tx "$TX_C2" --json >/dev/null 2>&1
C2_RC=$?
set -e
clear_fault
[ "$C2_RC" -ne 0 ]
grep -Fq '"revision":2' /persist/var/lib/loam/deployments/authorized.json
[ ! -f "/run/loam/tx/done/${TX_C2}.json" ]
grep -Fq '"state":"pending_confirmation"' /run/loam/tx/state.json
wait_done "$TX_C2" "confirmed"
grep -Fq '"state":"confirmed"' /run/loam/tx/state.json
wait_probe_msg "$MSG_B"

STEP="e2d_stale_callbacks_under_held_lock"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-c.json" --window 60 --json 2>&1)"
TX_D="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
STATE_SHA_0="$(sha256sum /run/loam/tx/state.json | awk '{print $1}')"
AUTH_SHA_0="$(sha256sum /persist/var/lib/loam/deployments/authorized.json | awk '{print $1}')"
# S8: Synchronize switch.lock acquisition via marker file and hold it across
# ALL THREE stale callback commands (escalate, revert, activation-stopped),
# plus missing-done escalation checks, verifying exact state & auth immutability!
rm -f /run/loam/e2d-lock-held /run/loam/e2d-lock-release
(
  exec 9<>/run/loam/tx/switch.lock
  flock -x 9
  touch /run/loam/e2d-lock-held
  for _ in $(seq 1 400); do
    [ -f /run/loam/e2d-lock-release ] && break
    sleep 0.05
  done
) &
LOCK_HOLDER=$!
LOCK_READY=false
for _ in $(seq 1 100); do
  if [ -f /run/loam/e2d-lock-held ]; then LOCK_READY=true; break; fi
  sleep 0.05
done
[ "$LOCK_READY" = true ]
/usr/bin/loam-switch internal-escalate-reboot --tx "$TX_C2"
/usr/bin/loam-switch internal-revert --tx "$TX_C2"
/usr/bin/loam-switch internal-activation-stopped --tx "$TX_C2"
mv "/run/loam/tx/done/${TX_C2}.json" "/run/loam/tx/done/.hide-${TX_C2}"
mv "/run/loam/tx/done/${TX_B}.json" "/run/loam/tx/done/.hide-${TX_B}"
/usr/bin/loam-switch internal-escalate-reboot --tx "$TX_C2"
/usr/bin/loam-switch internal-escalate-reboot --tx "$TX_B"
touch /run/loam/e2d-lock-release
wait "$LOCK_HOLDER" || true
# Also verify locked-path stale callbacks with hidden done marker after release.
/usr/bin/loam-switch internal-revert --tx "$TX_C2"
/usr/bin/loam-switch internal-activation-stopped --tx "$TX_C2"
[ -f "/run/loam/tx/done/${TX_C2}.json" ] || mv "/run/loam/tx/done/.hide-${TX_C2}" "/run/loam/tx/done/${TX_C2}.json"
rm -f "/run/loam/tx/done/.hide-${TX_C2}"
mv "/run/loam/tx/done/.hide-${TX_B}" "/run/loam/tx/done/${TX_B}.json"
STATE_SHA_1="$(sha256sum /run/loam/tx/state.json | awk '{print $1}')"
AUTH_SHA_1="$(sha256sum /persist/var/lib/loam/deployments/authorized.json | awk '{print $1}')"
E2D_STATE_UNCHANGED=false
[ "$STATE_SHA_0" = "$STATE_SHA_1" ] && E2D_STATE_UNCHANGED=true
E2D_AUTH_UNCHANGED=false
[ "$AUTH_SHA_0" = "$AUTH_SHA_1" ] && E2D_AUTH_UNCHANGED=true
grep -Fq "\"tx_id\":\"${TX_D}\"" /run/loam/tx/state.json
grep -Fq '"state":"pending_confirmation"' /run/loam/tx/state.json
LAST_OUT="$(/usr/bin/loam-switch confirm --tx "$TX_D" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "confirmed"'
WORKER_PID_END="$(systemctl show -p MainPID --value m2-worker.service)"
WORKER_INV_END="$(systemctl show -p InvocationID --value m2-worker.service)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e2-core","kernel_release":"%s","wrong_abort_rc":%s,"c1_rc":%s,"c2_rc":%s,"e2d_state_unchanged":%s,"e2d_auth_unchanged":%s,"worker_preserved":%s,"tx_d":"%s"}\nLOAM_REPORT_END\n' \
  "$KREL" "$WRONG_ABORT_RC" "$C1_RC" "$C2_RC" "$E2D_STATE_UNCHANGED" "$E2D_AUTH_UNCHANGED" \
  "$([ "$WORKER_PID_0" = "$WORKER_PID_END" ] && [ "$WORKER_INV_0" = "$WORKER_INV_END" ] && echo true || echo false)" "$TX_D"
"#;

const SCRIPT_E2_PREPUB: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e2-prepub","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

write_fault() {
  printf '%s' "$1" > /run/loam/fault-inject.json.tmp
  chmod 0600 /run/loam/fault-inject.json.tmp
  mv /run/loam/fault-inject.json.tmp /run/loam/fault-inject.json
}
clear_fault() { rm -f /run/loam/fault-inject.json /run/loam/fault-inject.json.tmp; }

STAGING="/persist/var/lib/loam/staging"
CUR_A="/run/loam/generations/${LOAM_BOOTED_SEED}"
systemctl is-active --quiet loam-boot-verify.service

STEP="e2e1_crash_after_esc_timer"
write_fault '{"crash_arming_after_esc_timer":true}'
set +e
/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 20 --json >/dev/null 2>&1
RC1=$?
set -e
clear_fault
[ "$RC1" -ne 0 ]
grep -Fq '"state":"arming"' /run/loam/tx/state.json
TX1="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
LAST_OUT="$(/usr/bin/loam-switch abort --tx "$TX1" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"terminal_state": "aborted_pre_publish"'
grep -Fq '"terminal_state":"aborted_pre_publish"' "/run/loam/tx/done/${TX1}.json"
[ "$(readlink /run/loam/current)" = "$CUR_A" ]

STEP="e2e2_crash_after_rev_timer_takeover"
write_fault '{"crash_arming_after_rev_timer":true}'
set +e
/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 20 --json >/dev/null 2>&1
RC2=$?
set -e
clear_fault
[ "$RC2" -ne 0 ]
TX2="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
grep -Fq '"state":"arming"' /run/loam/tx/state.json
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json 2>&1)"
TX3="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
grep -Fq '"terminal_state":"aborted_pre_publish"' "/run/loam/tx/done/${TX2}.json"
/usr/bin/loam-switch abort --tx "$TX3" --json >/dev/null

STEP="e2e3_crash_during_retiring_after_drain"
write_fault '{"crash_arming_after_rev_timer":true}'
set +e
/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 20 --json >/dev/null 2>&1
RC3=$?
set -e
[ "$RC3" -eq 137 ]
TX4="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
write_fault '{"crash_retiring_after_drain":true}'
set +e
/usr/bin/loam-switch abort --tx "$TX4" --json >/dev/null 2>&1
RC4=$?
set -e
clear_fault
[ "$RC4" -ne 0 ]
grep -Fq '"state":"retiring"' /run/loam/tx/state.json
[ ! -f "/run/loam/tx/done/${TX4}.json" ]
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json 2>&1)"
TX5="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
grep -Fq '"terminal_state":"aborted_pre_publish"' "/run/loam/tx/done/${TX4}.json"
/usr/bin/loam-switch abort --tx "$TX5" --json >/dev/null

STEP="e2e4_delayed_owner_resumption"
write_fault '{"delay_arming_before_armed_secs":4}'
/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json >/run/loam/e2e4-owner.out 2>&1 &
OWNER_PID=$!
TX6=""
TIMER_ARMED=false
for _ in $(seq 1 50); do
  if [ -f /run/loam/tx/state.json ] && grep -Fq '"state":"arming"' /run/loam/tx/state.json; then
    TX6="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
    if [ -n "$TX6" ] && systemctl is-active --quiet "loam-revert@${TX6}.timer"; then
      TIMER_ARMED=true
      break
    fi
  fi
  sleep 0.1
done
[ "$TIMER_ARMED" = true ]
clear_fault
LAST_OUT="$(/usr/bin/loam-switch abort --tx "$TX6" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"terminal_state": "aborted_pre_publish"'
set +e
wait "$OWNER_PID"
OWNER_RC=$?
set -e
[ "$OWNER_RC" -ne 0 ]
[ "$(readlink /run/loam/current)" = "$CUR_A" ]
grep -Fq '"state":"aborted_pre_publish"' /run/loam/tx/state.json
if systemctl is-active --quiet "loam-revert@${TX6}.timer"; then
  LAST_OUT="loam-revert@${TX6}.timer remained active after pre-pub retirement"
  exit 1
fi
if systemctl is-active --quiet "loam-revert-escalate@${TX6}.timer"; then
  LAST_OUT="loam-revert-escalate@${TX6}.timer remained active after pre-pub retirement"
  exit 1
fi

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e2-prepub","kernel_release":"%s","rc1":%s,"rc2":%s,"rc3":%s,"rc4":%s,"owner_rc":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$RC1" "$RC2" "$RC3" "$RC4" "$OWNER_RC"
"#;

const SCRIPT_E2_HARD_RESET: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e2-hard-reset","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
STAGING="/persist/var/lib/loam/staging"
MSG_B="$(cat "$STAGING/msg-b.txt")"

STEP="switch_and_hard_reset"
systemctl is-active --quiet loam-boot-verify.service
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "pending-confirmation"'
TX="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
GEN_B_SEEN=false
for _ in $(seq 1 50); do
  if [ -S "$LOAM_PROBE_SOCKET" ] && "$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" 2>/dev/null | grep -Fq "\"message\":\"${MSG_B}\""; then
    GEN_B_SEEN=true
    break
  fi
  sleep 0.1
done
if [ "$GEN_B_SEEN" != true ]; then
  LAST_OUT="probe never served Gen B message before hard reset"
  exit 1
fi
KBOOT="$(cat /proc/sys/kernel/random/boot_id)"
trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e2-hard-reset","kernel_release":"%s","kernel_boot_id":"%s","tx_id":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$KBOOT" "$TX"
sync
systemctl --force --force poweroff
"#;

const SCRIPT_E2_TRIAL: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e2-trial","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

STEP="verify_trial_and_refuse_live_switch"
systemctl is-active --quiet loam-boot-verify.service
CTX_JSON="$(cat /run/loam/trust/boot-context.json)"
AUTH_JSON="$(cat /persist/var/lib/loam/deployments/authorized.json)"
set +e
LAST_OUT="$(/usr/bin/loam-switch switch /persist/var/lib/loam/staging/cand-b.json --window 60 --json 2>&1)"
SWITCH_RC=$?
set -e
KBOOT="$(cat /proc/sys/kernel/random/boot_id)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e2-trial","kernel_release":"%s","kernel_boot_id":"%s","live_switch_rc":%s,"boot_context":%s,"authorized":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$KBOOT" "$SWITCH_RC" "$CTX_JSON" "$AUTH_JSON"
"#;

const SCRIPT_E3: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e3","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

write_fault() {
  printf '%s' "$1" > /run/loam/fault-inject.json.tmp
  chmod 0600 /run/loam/fault-inject.json.tmp
  mv /run/loam/fault-inject.json.tmp /run/loam/fault-inject.json
}
clear_fault() { rm -f /run/loam/fault-inject.json /run/loam/fault-inject.json.tmp; }
now_ms() { date +%s%3N; }

wait_done() {
  local tx="$1"
  local want="$2"
  for _ in $(seq 1 200); do
    if [ -f "/run/loam/tx/done/${tx}.json" ] && grep -Fq "\"terminal_state\":\"${want}\"" "/run/loam/tx/done/${tx}.json"; then
      return 0
    fi
    sleep 0.1
  done
  LAST_OUT="timeout waiting for done/${tx}.json == ${want}"
  return 1
}

STAGING="/persist/var/lib/loam/staging"
CUR_A="/run/loam/generations/${LOAM_BOOTED_SEED}"
systemctl is-active --quiet loam-boot-verify.service
systemctl is-active --quiet m2-e3b-old.service

STEP="e3c_overlapping_switch_exit4"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e3-b.json" --window 60 --json 2>&1)"
TX_C="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
set +e
/usr/bin/loam-switch switch "$STAGING/cand-e3-b.json" --window 60 --json >/dev/null 2>&1
OV_RC=$?
set -e
[ "$OV_RC" -eq 4 ]
/usr/bin/loam-switch abort --tx "$TX_C" --json >/dev/null

STEP="e3a_hung_writer_window40"
write_fault '{"hang_activate_ignore_sigterm":true}'
T0="$(now_ms)"
set +e
/usr/bin/loam-switch switch "$STAGING/cand-e3-b.json" --window 40 --json >/dev/null 2>&1
E3A_RC=$?
set -e
clear_fault
TX_A="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
wait_done "$TX_A" "previous_confirmed"
T1="$(now_ms)"
E3A_MS=$((T1 - T0))
[ "$(readlink /run/loam/current)" = "$CUR_A" ]
CG_A="/sys/fs/cgroup/system.slice/loam-switch-activate@${TX_A}.service"
E3A_CGROUP_CLEAN=false
if [ ! -d "$CG_A" ] || grep -Fq "populated 0" "${CG_A}/cgroup.events"; then
  E3A_CGROUP_CLEAN=true
fi

STEP="e3b_hung_participant_window40"
rm -f /run/loam-m2-test/e3b-hung-started
OLD_PID_0="$(systemctl show -p MainPID --value m2-e3b-old.service)"
OLD_INV_0="$(systemctl show -p InvocationID --value m2-e3b-old.service)"
[ "$OLD_PID_0" -gt 0 ]
[ -n "$OLD_INV_0" ]
T0="$(now_ms)"
set +e
/usr/bin/loam-switch switch "$STAGING/cand-e3b-hung.json" --window 40 --json >/dev/null 2>&1
E3B_RC=$?
set -e
TX_B="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
wait_done "$TX_B" "previous_confirmed"
T1="$(now_ms)"
E3B_MS=$((T1 - T0))
[ "$(readlink /run/loam/current)" = "$CUR_A" ]
OLD_ACTIVE_B="$(systemctl is-active m2-e3b-old.service || true)"
OLD_PID_1="$(systemctl show -p MainPID --value m2-e3b-old.service)"
OLD_INV_1="$(systemctl show -p InvocationID --value m2-e3b-old.service)"
E3B_OLD_RESTARTED=false
if [ "$OLD_PID_1" -gt 0 ] && [ "$OLD_PID_1" != "$OLD_PID_0" ] && [ -n "$OLD_INV_1" ] && [ "$OLD_INV_1" != "$OLD_INV_0" ]; then
  E3B_OLD_RESTARTED=true
fi
E3B_HUNG_STARTED=false
[ -f /run/loam-m2-test/e3b-hung-started ] && E3B_HUNG_STARTED=true
E3B_TIMEOUT_LOG=false
E3B_JLOG="$(journalctl -u "loam-switch-activate@${TX_B}.service" --no-pager -o cat)"
if (printf '%s' "$E3B_JLOG" | grep -Fq "timed out waiting for systemd jobs" && printf '%s' "$E3B_JLOG" | grep -Fq "m2-e3b-hung.service") || \
   printf '%s' "$E3B_JLOG" | grep -Eq "start operation timed out|Failed with result 'timeout'"; then
  E3B_TIMEOUT_LOG=true
fi
HUNG_STATE_B="$(systemctl show -p ActiveState --value m2-e3b-hung.service)"

STEP="e3d_broker_loss_p2p_recovery"
systemctl is-active --quiet dbus-broker.service
systemctl is-active --quiet dbus.socket
BROKER_INV_0="$(systemctl show -p InvocationID --value dbus-broker.service)"
[ -n "$BROKER_INV_0" ]
write_fault '{"kill_dbus_broker_during_converge_unit":"m2-e3d-fail.service"}'
set +e
/usr/bin/loam-switch switch "$STAGING/cand-e3d-fail.json" --window 60 --json >/dev/null 2>&1
E3D_RC=$?
set -e
clear_fault
TX_D="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
wait_done "$TX_D" "previous_confirmed"
[ "$(readlink /run/loam/current)" = "$CUR_A" ]
DBUS_BROKER_STATE="$(systemctl show -p ActiveState --value dbus-broker.service)"
DBUS_SOCK_STATE="$(systemctl show -p ActiveState --value dbus.socket)"
BROKER_INV_1="$(systemctl show -p InvocationID --value dbus-broker.service)"
BROKER_CODE="$(systemctl show -p ExecMainCode --value dbus-broker.service)"
BROKER_STATUS="$(systemctl show -p ExecMainStatus --value dbus-broker.service)"
BROKER_RESULT="$(systemctl show -p Result --value dbus-broker.service)"
BROKER_NO_REACTIVATE=false
[ "$BROKER_INV_0" = "$BROKER_INV_1" ] && BROKER_NO_REACTIVATE=true
BROKER_KILLED_SIG9=false
if [ "$BROKER_CODE" = "2" ] && [ "$BROKER_STATUS" = "9" ] && [ "$BROKER_RESULT" = "signal" ]; then
  BROKER_KILLED_SIG9=true
fi
REV_P2P=false
if journalctl -u "loam-revert@${TX_D}.service" --no-pager -o cat | grep -Fq "transport=systemd_private_p2p"; then
  REV_P2P=true
fi
ACT_P2P=false
if journalctl -u "loam-switch-activate@${TX_D}.service" --no-pager -o cat | grep -Fq "dbus reconnected transport=systemd_private_p2p"; then
  ACT_P2P=true
fi
ACT_BROKER_KILLED=false
if journalctl -u "loam-switch-activate@${TX_D}.service" --no-pager -o cat | grep -Fq "test-fault killed dbus-broker pid=" && \
   journalctl -u "loam-switch-activate@${TX_D}.service" --no-pager -o cat | grep -Fq "code=2 status=9 result=signal while job m2-e3d-fail.service#"; then
  ACT_BROKER_KILLED=true
fi
NO_DBUS_MASKS=true
for p in /etc/systemd/system/dbus* /run/systemd/system/dbus*; do
  if [ -e "$p" ] || [ -L "$p" ]; then NO_DBUS_MASKS=false; fi
done

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e3","kernel_release":"%s","overlap_rc":%s,"e3a_rc":%s,"e3a_ms":%s,"e3a_cgroup_clean":%s,"e3b_rc":%s,"e3b_ms":%s,"e3b_old_active":"%s","e3b_old_restarted":%s,"e3b_hung_started":%s,"e3b_timeout_log":%s,"e3b_hung_state":"%s","e3d_rc":%s,"dbus_broker_state":"%s","dbus_socket_state":"%s","broker_no_reactivate":%s,"broker_killed_sig9":%s,"act_broker_killed":%s,"rev_p2p":%s,"act_p2p":%s,"no_dbus_masks":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$OV_RC" "$E3A_RC" "$E3A_MS" "$E3A_CGROUP_CLEAN" "$E3B_RC" "$E3B_MS" "$OLD_ACTIVE_B" "$E3B_OLD_RESTARTED" "$E3B_HUNG_STARTED" "$E3B_TIMEOUT_LOG" "$HUNG_STATE_B" \
  "$E3D_RC" "$DBUS_BROKER_STATE" "$DBUS_SOCK_STATE" "$BROKER_NO_REACTIVATE" "$BROKER_KILLED_SIG9" "$ACT_BROKER_KILLED" "$REV_P2P" "$ACT_P2P" "$NO_DBUS_MASKS"
"#;

const SCRIPT_E4_TRIGGER: &str = r#"#!/usr/bin/bash
set -euo pipefail
write_fault() {
  printf '%s' "$1" > /run/loam/fault-inject.json.tmp
  chmod 0600 /run/loam/fault-inject.json.tmp
  mv /run/loam/fault-inject.json.tmp /run/loam/fault-inject.json
}

STAGING="/persist/var/lib/loam/staging"
MODE="$(cat "$STAGING/e4-mode.txt" | tr -d '\n')"
systemctl is-active --quiet loam-boot-verify.service

OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 20 --json 2>&1)"
TX="$(printf '%s\n' "$OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
T0_MONO_MS="$(sed -n 's/.*"t0_mono_ms":\([0-9]\+\).*/\1/p' /run/loam/tx/state.json | head -n1)"
REV_DEADLINE_MS="$(sed -n 's/.*"revert_deadline_mono_ms":\([0-9]\+\).*/\1/p' /run/loam/tx/state.json | head -n1)"
ESC_DEADLINE_MS="$(sed -n 's/.*"escalation_deadline_mono_ms":\([0-9]\+\).*/\1/p' /run/loam/tx/state.json | head -n1)"
[ -n "$T0_MONO_MS" ]
[ -n "$REV_DEADLINE_MS" ]
[ -n "$ESC_DEADLINE_MS" ]
KBOOT="$(cat /proc/sys/kernel/random/boot_id)"
mkdir -p /persist/var/lib/loam
printf '{"mode":"%s","kernel_boot_id":"%s","tx_id":"%s","t0_mono_ms":%s,"revert_deadline_mono_ms":%s,"escalation_deadline_mono_ms":%s}\n' \
  "$MODE" "$KBOOT" "$TX" "$T0_MONO_MS" "$REV_DEADLINE_MS" "$ESC_DEADLINE_MS" > /persist/var/lib/loam/m2-e4-boot1-meta.json
sync

case "$MODE" in
  fence)
    write_fault '{"fail_fence_simulate_populated":true}'
    printf '\nLOAM_E4_ARMED mode=fence tx=%s kboot=%s\n' "$TX" "$KBOOT"
    /usr/bin/loam-switch abort --tx "$TX" --json >/dev/null 2>&1 &
    ;;
  timer)
    write_fault '{"pre_lock_stall_revert_secs":120}'
    printf '\nLOAM_E4_ARMED mode=timer tx=%s kboot=%s\n' "$TX" "$KBOOT"
    sleep 2
    /usr/bin/loam-switch abort --tx "$TX" --json >/dev/null 2>&1 &
    ;;
  helper)
    write_fault '{"pre_lock_stall_revert_secs":120,"fail_escalate_helper":true}'
    printf '\nLOAM_E4_ARMED mode=helper tx=%s kboot=%s\n' "$TX" "$KBOOT"
    sleep 2
    /usr/bin/loam-switch abort --tx "$TX" --json >/dev/null 2>&1 &
    ;;
  *)
    printf '\nLOAM_E4_PROBE_EXITED_WITHOUT_REBOOT bad_mode=%s\n' "$MODE"
    exit 1
    ;;
esac

sleep 65
printf '\nLOAM_E4_PROBE_EXITED_WITHOUT_REBOOT mode=%s\n' "$MODE"
exit 1
"#;

const SCRIPT_E4_VERIFY: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
PID1_COMM="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e4-verify","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
STEP="verify_post_reboot"
systemctl is-active --quiet loam-boot-verify.service
PROBE_READY=false
for _ in $(seq 1 50); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && [ -S "$LOAM_PROBE_SOCKET" ]; then
    PROBE_READY=true
    break
  fi
  sleep 0.1
done
[ "$PROBE_READY" = true ]
MSG_JSON="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" --expect-message-file /run/loam/expected-message.txt)"
CTX_JSON="$(cat /run/loam/trust/boot-context.json)"
BV_JSON="$(cat /run/loam/boot-verify-result.json)"
AUTH_JSON="$(cat /persist/var/lib/loam/deployments/authorized.json)"
META_JSON="$(cat /persist/var/lib/loam/m2-e4-boot1-meta.json)"
TRACE_ARR="[]"
if [ -f /persist/var/lib/loam/m2-e4-trace.jsonl ]; then
  TRACE_ARR="[$(paste -sd ',' /persist/var/lib/loam/m2-e4-trace.jsonl)]"
fi
CUR_TARGET="$(readlink /run/loam/current)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e4-verify","kernel_release":"%s","pid1_comm":"%s","current_target":"%s","probe_message":%s,"boot_context":%s,"boot_verify":%s,"authorized":%s,"boot1_meta":%s,"trace":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$CUR_TARGET" "$MSG_JSON" "$CTX_JSON" "$BV_JSON" "$AUTH_JSON" "$META_JSON" "$TRACE_ARR"
"#;
