//! Authenticated initrd live-switch smoke probe (`loam.m2_switch_smoke=1`)
//! exercising real `loam-switch status`, `switch`, overlapping `exit 4`,
//! `abort`, idempotent repeat `abort`, `switch` + `confirm`, `no-deploy`, and
//! `user@1001.service` continuity inside KVM (`M2_SPEC.md` §8 Step 4).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use anyhow::Result;
use loam_core::manifests::TrustedInitrdProbe;
use loam_core::seed::sha256_hex;

use crate::boot_mode::ResolvedBootAuth;
use crate::tier3::MountedProducts;

const M2_BOOT_PROBE_SCRIPT: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
PID1_COMM="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
STEP="init"
emit_fail() {
  local bv=""
  if [ -r /run/loam/boot-verify-result.json ]; then
    bv=" bv=$(tr -d '\n' </run/loam/boot-verify-result.json)"
  fi
  local msg="failed at step ${STEP}${bv}"
  msg="${msg//\"/\'}"
  msg="${msg//\\/\/}"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-boot-probe","kernel_release":"%s","pid1_comm":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' \
    "$KREL" "$PID1_COMM" "$STEP" "$msg"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

STEP="check_current_symlink"
[ -L /run/loam/current ]
CUR_TARGET="$(readlink /run/loam/current)"
[ "$CUR_TARGET" = "/run/loam/generations/${LOAM_BOOTED_SEED}" ]
[ "$(readlink /run/loam/current/apps)" = "/opt/loam/apps/${LOAM_APPS_DIGEST}" ]
[ "$(readlink /run/loam/current/config)" = "/opt/loam/configs/${LOAM_CONFIG_DIGEST}" ]
[ -s /run/loam/current/seed.json ]

STEP="check_trust_ro"
TRUST_OPTS="$(awk '$2 == "/run/loam/trust" { print $4; exit }' /proc/mounts)"
[[ ",$TRUST_OPTS," == *",ro,"* ]]
if touch /run/loam/trust/should-fail 2>/dev/null; then
  exit 1
fi
[ -s /run/loam/trust/pubkey.ed25519 ]
[ -s /run/loam/trust/expect.json ]
[ -s /run/loam/trust/boot-context.json ]

STEP="check_mounts_registry"
[ -s /run/loam/mounts.json ]
grep -Fq '"/usr"' /run/loam/mounts.json
grep -Fq '"mnt_id_unique":' /run/loam/mounts.json

STEP="check_persist_rw"
PERSIST_LINE="$(awk '$2 == "/persist" { print $3 " " $4; exit }' /proc/mounts)"
[[ "$PERSIST_LINE" == ext4\ * ]]
[[ ",${PERSIST_LINE#* }," == *",rw,"* ]]
[ -s /persist/var/lib/loam/deployments/authorized.json ]

STEP="check_pre_pid1_masks"
[ "$(systemctl show -p LoadState --value systemd-sysusers.service)" = "masked" ]
[ "$(systemctl show -p LoadState --value systemd-firstboot.service)" = "masked" ]

STEP="check_boot_verify_and_generator"
[ -z "$(ls -A /etc/systemd/system)" ]
systemctl is-active --quiet loam-boot-verify.service
[ -s /run/loam/boot-verify-result.json ]
BOOT_VERIFY_JSON="$(cat /run/loam/boot-verify-result.json)"
[ "$(systemctl show -p FragmentPath --value "$LOAM_PROBE_UNIT")" = "/run/systemd/generator/${LOAM_PROBE_UNIT}" ]
[ -s /run/loam/etc-state/managed-etc.json ]
[ -L /etc/loam/boot.json ]
[ "$(readlink /etc/loam/boot.json)" = "/run/loam/current/config/boot.json" ]

STEP="check_pam_user_manager"
IFS=$'\t' read -r E1_UID_EXP E1_GID_EXP E1_HOME_EXP < /run/loam/e1-account.tsv
[ -n "$E1_UID_EXP" ] && [ -n "$E1_GID_EXP" ] && [ -n "$E1_HOME_EXP" ]
systemctl start "user@${E1_UID_EXP}.service"
systemctl is-active --quiet "user@${E1_UID_EXP}.service"
[ -S "/run/user/${E1_UID_EXP}/systemd/private" ]
setpriv --reuid="$E1_UID_EXP" --regid="$E1_GID_EXP" --clear-groups -- \
  env HOME="$E1_HOME_EXP" XDG_RUNTIME_DIR="/run/user/${E1_UID_EXP}" \
  systemd-run --user --wait true

STEP="check_probe_service"
LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
for _ in $(seq 1 40); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && [ -S "$LOAM_PROBE_SOCKET" ]; then
    break
  fi
  sleep 0.1
done
systemctl is-active --quiet "$LOAM_PROBE_UNIT"
PROBE_MSG_JSON="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" --expect-message-file /run/loam/expected-message.txt)"
BOOT_CTX_JSON="$(cat /run/loam/trust/boot-context.json)"
AUTH_JSON="$(cat /persist/var/lib/loam/deployments/authorized.json)"
MOUNTS_JSON="$(cat /run/loam/mounts.json)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-boot-probe","kernel_release":"%s","pid1_comm":"%s","current_target":"%s","trust_ro":true,"persist_rw":true,"sysusers_masked":true,"pam_user_manager_ok":true,"probe_message":%s,"boot_context":%s,"boot_verify":%s,"authorized":%s,"mounts":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$CUR_TARGET" "$PROBE_MSG_JSON" "$BOOT_CTX_JSON" "$BOOT_VERIFY_JSON" "$AUTH_JSON" "$MOUNTS_JSON"
"#;

pub(crate) fn stage_m2_boot_probe(
    auth: &ResolvedBootAuth,
    mounted: &MountedProducts,
    unit_name_probe: &str,
    socket: &str,
    message: &str,
    runtime_exec: &str,
    run_unit_dir: &Path,
) -> Result<TrustedInitrdProbe> {
    let probe_dst = Path::new("/run/loam/m2-boot-probe.sh");
    fs::write(probe_dst, M2_BOOT_PROBE_SCRIPT)?;
    fs::set_permissions(probe_dst, fs::Permissions::from_mode(0o755))?;
    fs::write("/run/loam/expected-message.txt", message)?;
    fs::write("/run/loam/probe-exec.txt", runtime_exec)?;

    let probe_unit = format!(
        "[Unit]\n\
         Description=Loam M2 Boot Auth & Generator Verification Probe\n\
         After=multi-user.target loam-boot-verify.service {unit_name_probe}\n\
         SuccessAction=poweroff-immediate\n\
         FailureAction=poweroff-immediate\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Environment=LOAM_PROBE_UNIT={unit_name_probe}\n\
         Environment=LOAM_PROBE_SOCKET={socket}\n\
         Environment=LOAM_BOOTED_SEED={}\n\
         Environment=LOAM_APPS_DIGEST={}\n\
         Environment=LOAM_CONFIG_DIGEST={}\n\
         ExecStart=/run/loam/m2-boot-probe.sh\n\
         StandardOutput=tty\n\
         StandardError=tty\n\
         TTYPath=/dev/ttyS0\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        auth.seed_sha256, mounted.apps_hex, mounted.config_hex
    );
    let unit_name = "loam-m2-boot-probe.service".to_string();
    let unit_sha256 = sha256_hex(probe_unit.as_bytes());
    let wants_dir = run_unit_dir.join("multi-user.target.wants");
    fs::create_dir_all(&wants_dir)?;
    let unit_path = run_unit_dir.join(&unit_name);
    fs::write(&unit_path, &probe_unit)?;
    fs::set_permissions(&unit_path, fs::Permissions::from_mode(0o644))?;
    symlink(format!("../{unit_name}"), wants_dir.join(&unit_name))?;
    Ok(TrustedInitrdProbe {
        unit_name,
        unit_sha256,
        ordered_after_service: unit_name_probe.to_string(),
        wanted_by_basic: false,
    })
}

const M2_SWITCH_SMOKE_SCRIPT: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
PID1_COMM="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
STEP="init"
LAST_OUT=""

emit_fail() {
  local extra=""
  if [ -n "${TX1:-}" ]; then
    extra=" rev_log=$(journalctl -u "loam-revert@${TX1}.service" --no-pager -n 10 -o cat 2>/dev/null | tr '\n' '|' | cut -c1-200)"
  fi
  local clean_out
  clean_out="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-350)"
  local msg="failed at step ${STEP}: ${clean_out}${extra}"
  msg="${msg//\"/\'}"
  msg="${msg//\\/\/}"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-switch-smoke","kernel_release":"%s","pid1_comm":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' \
    "$KREL" "$PID1_COMM" "$STEP" "$msg"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

query_probe() {
  local exp_file="$1"
  local out=""
  for _ in $(seq 1 50); do
    if [ -S "$LOAM_PROBE_SOCKET" ] && out="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" --expect-message-file "$exp_file" 2>/dev/null)"; then
      printf '%s' "$out"
      return 0
    fi
    sleep 0.1
  done
  LAST_OUT="probe query failed for $exp_file"
  return 1
}

LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
CAND_SEED_PATH="/persist/var/lib/loam/staging/cand-d.json"
CAND_MSG_FILE="/persist/var/lib/loam/staging/cand-d-message.txt"

STEP="wait_initial_services"
systemctl is-active --quiet loam-boot-verify.service
for _ in $(seq 1 50); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && [ -S "$LOAM_PROBE_SOCKET" ]; then
    break
  fi
  sleep 0.1
done
MSG_A_JSON="$(query_probe /run/loam/expected-message.txt)"
IFS=$'\t' read -r E1_UID E1_GID E1_HOME < /run/loam/e1-account.tsv
systemctl start "user@${E1_UID}.service"
systemctl is-active --quiet "user@${E1_UID}.service"
[ -S "/run/user/${E1_UID}/systemd/private" ]
USER_PID_0="$(systemctl show -p MainPID --value "user@${E1_UID}.service")"
USER_INV_0="$(systemctl show -p InvocationID --value "user@${E1_UID}.service")"
USER_SOCK_INO_0="$(stat -c '%d:%i' "/run/user/${E1_UID}/systemd/private")"
[ "$USER_PID_0" -gt 0 ]
[ -n "$USER_INV_0" ]
[ -n "$USER_SOCK_INO_0" ]

STEP="status_initial"
LAST_OUT="$(/usr/bin/loam-switch status --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq "\"current_confirmed_seed\": \"${LOAM_BOOTED_SEED}\""

STEP="switch_1_to_cand"
LAST_OUT="$(/usr/bin/loam-switch switch "$CAND_SEED_PATH" --window 60 --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "pending-confirmation"'
TX1="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
ACT1_MS="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"activation_ms": \([0-9]\+\).*/\1/p' | head -n1)"
[ -n "$TX1" ]
[ -n "$ACT1_MS" ]
systemctl is-active --quiet "loam-revert@${TX1}.timer"
systemctl is-active --quiet "loam-revert-escalate@${TX1}.timer"
MSG_SWITCH1_JSON="$(query_probe "$CAND_MSG_FILE")"
STEP="verify_user_reexec_initial_baseline"
USER_PID_1="$(systemctl show -p MainPID --value "user@${E1_UID}.service")"
USER_INV_1="$(systemctl show -p InvocationID --value "user@${E1_UID}.service")"
USER_SOCK_INO_1="$(stat -c '%d:%i' "/run/user/${E1_UID}/systemd/private")"
[ "$USER_PID_1" = "$USER_PID_0" ]
[ "$USER_INV_1" = "$USER_INV_0" ]
[ "$USER_SOCK_INO_1" != "$USER_SOCK_INO_0" ]

STEP="overlapping_switch_refused_exit4"
set +e
LAST_OUT="$(/usr/bin/loam-switch switch "$CAND_SEED_PATH" --window 60 --json 2>&1)"
OV_RC=$?
set -e
[ "$OV_RC" -eq 4 ]

STEP="abort_tx1"
LAST_OUT="$(/usr/bin/loam-switch abort --tx "$TX1" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"terminal_state": "previous_confirmed"'
[ "$(readlink /run/loam/current)" = "/run/loam/generations/${LOAM_BOOTED_SEED}" ]
MSG_AFTER_ABORT_JSON="$(query_probe /run/loam/expected-message.txt)"
STEP="verify_user_reexec_stable_after_abort"
USER_PID_2="$(systemctl show -p MainPID --value "user@${E1_UID}.service")"
USER_INV_2="$(systemctl show -p InvocationID --value "user@${E1_UID}.service")"
USER_SOCK_INO_2="$(stat -c '%d:%i' "/run/user/${E1_UID}/systemd/private")"
[ "$USER_PID_2" = "$USER_PID_0" ]
[ "$USER_INV_2" = "$USER_INV_0" ]
[ "$USER_SOCK_INO_2" = "$USER_SOCK_INO_1" ]

STEP="abort_tx1_repeat_noop"
LAST_OUT="$(/usr/bin/loam-switch abort --tx "$TX1" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "terminal-noop"'

STEP="switch_2_to_cand"
LAST_OUT="$(/usr/bin/loam-switch switch "$CAND_SEED_PATH" --window 60 --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "pending-confirmation"'
TX2="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
ACT2_MS="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"activation_ms": \([0-9]\+\).*/\1/p' | head -n1)"
[ -n "$TX2" ]
[ "$TX2" != "$TX1" ]
MSG_SWITCH2_JSON="$(query_probe "$CAND_MSG_FILE")"
STEP="verify_user_reexec_stable_after_switch2"
USER_PID_3="$(systemctl show -p MainPID --value "user@${E1_UID}.service")"
USER_INV_3="$(systemctl show -p InvocationID --value "user@${E1_UID}.service")"
USER_SOCK_INO_3="$(stat -c '%d:%i' "/run/user/${E1_UID}/systemd/private")"
[ "$USER_PID_3" = "$USER_PID_0" ]
[ "$USER_INV_3" = "$USER_INV_0" ]
[ "$USER_SOCK_INO_3" = "$USER_SOCK_INO_1" ]

STEP="confirm_tx2"
LAST_OUT="$(/usr/bin/loam-switch confirm --tx "$TX2" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "confirmed"'
printf '%s' "$LAST_OUT" | grep -Fq '"authorized_revision": 2'
[ -s "/run/loam/tx/done/${TX2}.json" ]

STEP="switch_3_no_deploy"
LAST_OUT="$(/usr/bin/loam-switch switch "$CAND_SEED_PATH" --window 60 --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "no-deploy"'

STEP="verify_user_manager_after_switches"
systemctl is-active --quiet "user@${E1_UID}.service"
setpriv --reuid="$E1_UID" --regid="$E1_GID" --clear-groups -- \
  env HOME="$E1_HOME" XDG_RUNTIME_DIR="/run/user/${E1_UID}" \
  systemd-run --user --wait true

KBOOT="$(cat /proc/sys/kernel/random/boot_id)"
CUR_TARGET="$(readlink /run/loam/current)"
AUTH_JSON="$(cat /persist/var/lib/loam/deployments/authorized.json)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-switch-smoke","kernel_release":"%s","pid1_comm":"%s","kernel_boot_id":"%s","tx1":"%s","tx2":"%s","activation1_ms":%s,"activation2_ms":%s,"overlapping_exit_code":%s,"current_target":"%s","msg_initial":%s,"msg_switch1":%s,"msg_after_abort":%s,"msg_switch2":%s,"user_manager_ok":true,"user_reexec_initial_rebound":true,"user_reexec_unchanged_stable":true,"user_pid":%s,"user_sock_ino_before":"%s","user_sock_ino_after":"%s","authorized":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$KBOOT" "$TX1" "$TX2" "$ACT1_MS" "$ACT2_MS" "$OV_RC" "$CUR_TARGET" "$MSG_A_JSON" "$MSG_SWITCH1_JSON" "$MSG_AFTER_ABORT_JSON" "$MSG_SWITCH2_JSON" "$USER_PID_0" "$USER_SOCK_INO_0" "$USER_SOCK_INO_1" "$AUTH_JSON"
"#;

pub(crate) fn stage_m2_switch_smoke_probe(
    auth: &ResolvedBootAuth,
    unit_name_probe: &str,
    socket: &str,
    message: &str,
    runtime_exec: &str,
    run_unit_dir: &Path,
) -> Result<TrustedInitrdProbe> {
    let probe_dst = Path::new("/run/loam/m2-switch-smoke.sh");
    fs::write(probe_dst, M2_SWITCH_SMOKE_SCRIPT)?;
    fs::set_permissions(probe_dst, fs::Permissions::from_mode(0o755))?;
    fs::write("/run/loam/expected-message.txt", message)?;
    fs::write("/run/loam/probe-exec.txt", runtime_exec)?;

    // Type=simple ensures ListJobs is empty when the smoke script calls
    // loam-switch, while SuccessAction/FailureAction=poweroff-immediate cleanly
    // shuts down the KVM guest once the script exits.
    let probe_unit = format!(
        "[Unit]\n\
         Description=Loam M2 Live Switch Smoke Probe\n\
         After=multi-user.target loam-boot-verify.service {unit_name_probe}\n\
         SuccessAction=poweroff-immediate\n\
         FailureAction=poweroff-immediate\n\
         \n\
         [Service]\n\
         Type=simple\n\
         Environment=LOAM_PROBE_UNIT={unit_name_probe}\n\
         Environment=LOAM_PROBE_SOCKET={socket}\n\
         Environment=LOAM_BOOTED_SEED={}\n\
         ExecStart=/run/loam/m2-switch-smoke.sh\n\
         StandardOutput=tty\n\
         StandardError=tty\n\
         TTYPath=/dev/ttyS0\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        auth.seed_sha256,
    );
    let unit_name = "loam-m2-switch-smoke.service".to_string();
    let unit_sha256 = sha256_hex(probe_unit.as_bytes());
    let wants_dir = run_unit_dir.join("multi-user.target.wants");
    fs::create_dir_all(&wants_dir)?;
    let unit_path = run_unit_dir.join(&unit_name);
    fs::write(&unit_path, &probe_unit)?;
    fs::set_permissions(&unit_path, fs::Permissions::from_mode(0o644))?;
    symlink(format!("../{unit_name}"), wants_dir.join(&unit_name))?;
    Ok(TrustedInitrdProbe {
        unit_name,
        unit_sha256,
        ordered_after_service: unit_name_probe.to_string(),
        wanted_by_basic: false,
    })
}
