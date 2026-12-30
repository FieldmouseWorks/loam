//! Authenticated initrd KVM probe scripts for Milestone 2 exit criteria
//! `M2-E5` through `M2-E8` (`docs/M2_SPEC.md` §7.2).

pub(crate) const SCRIPT_E5: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e5","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

write_fault() {
  printf '%s' "$1" > /run/loam/fault-inject.json.tmp
  chmod 0600 /run/loam/fault-inject.json.tmp
  mv /run/loam/fault-inject.json.tmp /run/loam/fault-inject.json
}
clear_fault() { rm -f /run/loam/fault-inject.json /run/loam/fault-inject.json.tmp; }

wait_blocker_running() {
  mkdir -p /run/loam-m2-test
  rm -f /run/loam-m2-test/release-blocker
  systemctl start --no-block m2-long-blocker.service
  for _ in $(seq 1 50); do
    if systemctl list-jobs --no-legend | grep -Eq 'm2-long-blocker\.service[[:space:]]+start[[:space:]]+running'; then
      return 0
    fi
    sleep 0.1
  done
  LAST_OUT="m2-long-blocker.service did not reach running start job"
  return 1
}

release_blocker_and_wait() {
  touch /run/loam-m2-test/release-blocker
  local cleared=false
  for _ in $(seq 1 100); do
    local jobs_out
    jobs_out="$(systemctl list-jobs --no-legend)" || { LAST_OUT="systemctl list-jobs failed"; return 1; }
    if ! printf '%s\n' "$jobs_out" | grep -Fq 'm2-long-blocker.service'; then
      cleared=true
      break
    fi
    sleep 0.1
  done
  if [ "$cleared" != true ]; then
    LAST_OUT="timeout waiting for m2-long-blocker.service job to complete"
    return 1
  fi
  local res
  res="$(systemctl show -p Result --value m2-long-blocker.service)"
  if [ "$res" != "success" ]; then
    LAST_OUT="m2-long-blocker.service finished with Result=${res}, expected success"
    return 1
  fi
}

wait_done() {
  local tx="$1"
  local want="$2"
  for _ in $(seq 1 250); do
    if [ -f "/run/loam/tx/done/${tx}.json" ] && grep -Fq "\"terminal_state\":\"${want}\"" "/run/loam/tx/done/${tx}.json"; then
      return 0
    fi
    sleep 0.1
  done
  LAST_OUT="timeout waiting for done/${tx}.json == ${want}"
  return 1
}

LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
STAGING="/persist/var/lib/loam/staging"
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

STEP="e5a_held_dependent_switch"
wait_blocker_running
DEP_BEFORE="$(cat /run/loam-m2-test/dependent-ver.txt | tr -d '\n')"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e5a.json" --window 60 --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "pending-confirmation"'
TX_A="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
ACT_A_MS="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"activation_ms": \([0-9]\+\).*/\1/p' | head -n1)"
DEP_QUEUED=false
if systemctl list-jobs --no-legend | grep -Eq 'm2-dependent\.service[[:space:]]+start[[:space:]]+waiting'; then
  DEP_QUEUED=true
fi
DEP_WHILE_HELD="$(cat /run/loam-m2-test/dependent-ver.txt | tr -d '\n')"
MSG_E5A="$(cat "$STAGING/msg-e5a.txt")"
"$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" | grep -Fq "\"message\":\"${MSG_E5A}\""
/usr/bin/loam-switch confirm --tx "$TX_A" --json >/dev/null
release_blocker_and_wait
DEP_UPDATED=false
for _ in $(seq 1 50); do
  if [ "$(cat /run/loam-m2-test/dependent-ver.txt | tr -d '\n')" = "gen-e5a" ]; then
    DEP_UPDATED=true
    break
  fi
  sleep 0.1
done
[ "$DEP_UPDATED" = true ]
DEP_AFTER="$(cat /run/loam-m2-test/dependent-ver.txt | tr -d '\n')"

STEP="e5b_unrecorded_job_cancel_after_sigkill"
rm -f /run/loam-m2-test/cand-exec-started /run/loam-m2-test/cand-only-ran
wait_blocker_running
write_fault '{"kill_activate_after_start_before_record_unit":"m2-cand-only.service"}'
set +e
/usr/bin/loam-switch switch "$STAGING/cand-e5b.json" --window 60 --json >/dev/null 2>&1
E5B_RC=$?
set -e
clear_fault
TX_B="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
wait_done "$TX_B" "previous_confirmed"
E5B_JLOG="$(journalctl -u "loam-switch-activate@${TX_B}.service" --no-pager -o cat)"
E5B_ACT_KILLED_SIG9=false
if printf '%s' "$E5B_JLOG" | grep -Eq "code=killed, status=9/KILL|Failed with result 'signal'"; then
  E5B_ACT_KILLED_SIG9=true
fi
E5B_UNRECORDED_LOG=false
if printf '%s' "$E5B_JLOG" | grep -Fq "test-fault sigkill after StartUnit(m2-cand-only.service) job_id="; then
  E5B_UNRECORDED_LOG=true
fi
E5B_STATE_OMITS_CAND_ONLY=false
SUBMITTED_SLICE="$(sed -n 's/.*"submitted_jobs":\[\([^]]*\)\].*/\1/p' /run/loam/tx/state.json)"
if printf '%s' "$SUBMITTED_SLICE" | grep -Fq '"m2-cand-exec.service"' && \
   ! printf '%s' "$SUBMITTED_SLICE" | grep -Fq '"m2-cand-only.service"'; then
  E5B_STATE_OMITS_CAND_ONLY=true
fi
JOBS_AFTER_REV="$(systemctl list-jobs --no-legend)"
E5B_CAND_ONLY_JOB_ABSENT=false
if ! printf '%s\n' "$JOBS_AFTER_REV" | grep -Fq 'm2-cand-only.service'; then
  E5B_CAND_ONLY_JOB_ABSENT=true
fi
CAND_EXEC_RAN=false
[ -f /run/loam-m2-test/cand-exec-started ] && CAND_EXEC_RAN=true
CAND_EXEC_STATE="$(systemctl show -p ActiveState --value m2-cand-exec.service)"
release_blocker_and_wait
E5B_BLOCKER_DONE=true
sleep 1
CAND_ONLY_NEVER_RAN=true
[ -f /run/loam-m2-test/cand-only-ran ] && CAND_ONLY_NEVER_RAN=false

STEP="e5c_negative_control_new_blocker_not_held"
rm -f /run/loam-m2-test/e5c-new-blocker-started
set +e
/usr/bin/loam-switch switch "$STAGING/cand-e5c.json" --window 20 --json >/dev/null 2>&1
E5C_RC=$?
set -e
TX_C="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
wait_done "$TX_C" "previous_confirmed"
E5C_NEW_BLOCKER_STARTED=false
[ -f /run/loam-m2-test/e5c-new-blocker-started ] && E5C_NEW_BLOCKER_STARTED=true
E5C_TIMEOUT_LOG=false
E5C_JLOG="$(journalctl -u "loam-switch-activate@${TX_C}.service" --no-pager -o cat)"
if (printf '%s' "$E5C_JLOG" | grep -Fq "timed out waiting for systemd jobs" && printf '%s' "$E5C_JLOG" | grep -Fq "m2-new-blocker.service") || \
   printf '%s' "$E5C_JLOG" | grep -Eq "start operation timed out|Failed with result 'timeout'"; then
  E5C_TIMEOUT_LOG=true
fi
E5C_NEW_BLOCKER_STATE="$(systemctl show -p ActiveState --value m2-new-blocker.service)"
E5C_NEW_DEP_STATE="$(systemctl show -p ActiveState --value m2-new-dep.service)"

STEP="e5d_transitive_never_restart_live_guards"
E5D_RESULTS=""
for spec in partof:6 bindsto:6 requires:6 conflicts:6 reverse:6 alias:6 remove:6 flip:6; do
  NAME="${spec%%:*}"
  EXP="${spec##*:}"
  set +e
  /usr/bin/loam-switch switch "$STAGING/cand-e5d-${NAME}.json" --window 60 --json >/dev/null 2>&1
  RC=$?
  set -e
  if [ -n "$E5D_RESULTS" ]; then E5D_RESULTS="${E5D_RESULTS},"; fi
  E5D_RESULTS="${E5D_RESULTS}\"${NAME}\":${RC}"
  if [ "$RC" -ne "$EXP" ]; then
    LAST_OUT="e5d-${NAME} returned exit ${RC}, expected ${EXP}"
    exit 1
  fi
done
WORKER_PID_END="$(systemctl show -p MainPID --value m2-worker.service)"
WORKER_INV_END="$(systemctl show -p InvocationID --value m2-worker.service)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e5","kernel_release":"%s","act_a_ms":%s,"dep_before":"%s","dep_queued":%s,"dep_while_held":"%s","dep_after":"%s","e5b_rc":%s,"e5b_act_killed_sig9":%s,"e5b_unrecorded_log":%s,"e5b_state_omits_cand_only":%s,"e5b_cand_only_job_absent":%s,"e5b_blocker_done":%s,"cand_exec_ran":%s,"cand_exec_state":"%s","cand_only_never_ran":%s,"e5c_rc":%s,"e5c_new_blocker_started":%s,"e5c_timeout_log":%s,"e5c_new_blocker_state":"%s","e5c_new_dep_state":"%s","e5d_rcs":{%s},"worker_preserved":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$ACT_A_MS" "$DEP_BEFORE" "$DEP_QUEUED" "$DEP_WHILE_HELD" "$DEP_AFTER" \
  "$E5B_RC" "$E5B_ACT_KILLED_SIG9" "$E5B_UNRECORDED_LOG" "$E5B_STATE_OMITS_CAND_ONLY" "$E5B_CAND_ONLY_JOB_ABSENT" "$E5B_BLOCKER_DONE" \
  "$CAND_EXEC_RAN" "$CAND_EXEC_STATE" "$CAND_ONLY_NEVER_RAN" \
  "$E5C_RC" "$E5C_NEW_BLOCKER_STARTED" "$E5C_TIMEOUT_LOG" "$E5C_NEW_BLOCKER_STATE" "$E5C_NEW_DEP_STATE" "$E5D_RESULTS" \
  "$([ "$WORKER_PID_0" = "$WORKER_PID_END" ] && [ "$WORKER_INV_0" = "$WORKER_INV_END" ] && echo true || echo false)"
"#;

pub(crate) const SCRIPT_E6: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e6","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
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
systemctl is-active --quiet loam-boot-verify.service
IFS=$'\t' read -r E1_UID E1_GID E1_HOME < /run/loam/e1-account.tsv

STEP="e6_precheck_user_manager"
systemctl start "user@${E1_UID}.service"
systemctl is-active --quiet "user@${E1_UID}.service"
run_as_user() {
  setpriv --reuid="$E1_UID" --regid="$E1_GID" --clear-groups -- \
    env HOME="$E1_HOME" XDG_RUNTIME_DIR="/run/user/${E1_UID}" "$@"
}
count_reexecs() {
  local unit="$1"
  local c
  c="$(journalctl -u "$unit" --no-pager -o cat | grep -Fc "loam-switch: user_reexec uid=${E1_UID} reexeced" || true)"
  printf '%s' "${c:-0}"
}
run_as_user systemctl --user show --property=Version --value >/dev/null
run_as_user systemd-run --user --wait true
USER_PID_0="$(systemctl show -p MainPID --value "user@${E1_UID}.service")"
USER_INV_0="$(systemctl show -p InvocationID --value "user@${E1_UID}.service")"
SOCK="/run/user/${E1_UID}/systemd/private"
INO_0="$(stat -c '%d:%i' "$SOCK")"

STEP="e6_initial_baseline_switch"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e6-u1.json" --window 60 --json 2>&1)"
TX_U1="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX_U1" --json >/dev/null
INO_1="$(stat -c '%d:%i' "$SOCK")"
[ "$INO_1" != "$INO_0" ]
REEXEC_U1="$(count_reexecs "loam-switch-activate@${TX_U1}.service")"

STEP="e6_bg_loop_across_two_non_userconf_switches"
rm -f /run/loam/e6-bg.stop /run/loam/e6-bg.stats
(
  ITERS=0
  FAILS=0
  CONN_REF=0
  while [ ! -f /run/loam/e6-bg.stop ]; do
    OUT1="$(run_as_user systemctl --user show --property=Version --value 2>&1)" || {
      FAILS=$((FAILS + 1))
      printf '%s' "$OUT1" | grep -Fqi 'Connection refused' && CONN_REF=$((CONN_REF + 1))
    }
    OUT2="$(run_as_user systemd-run --user --wait true 2>&1)" || {
      FAILS=$((FAILS + 1))
      printf '%s' "$OUT2" | grep -Fqi 'Connection refused' && CONN_REF=$((CONN_REF + 1))
    }
    ITERS=$((ITERS + 1))
    sleep 0.05
  done
  printf '%s %s %s\n' "$ITERS" "$FAILS" "$CONN_REF" > /run/loam/e6-bg.stats
) &
BG_PID=$!
sleep 0.2
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e6-u2.json" --window 60 --json 2>&1)"
TX_U2="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX_U2" --json >/dev/null
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json 2>&1)"
TX_B="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX_B" --json >/dev/null
sleep 0.2
touch /run/loam/e6-bg.stop
wait "$BG_PID"
read -r BG_ITERS BG_FAILS BG_CONN_REF < /run/loam/e6-bg.stats
INO_STABLE="$(stat -c '%d:%i' "$SOCK")"
REEXEC_U2="$(count_reexecs "loam-switch-activate@${TX_U2}.service")"
REEXEC_B="$(count_reexecs "loam-switch-activate@${TX_B}.service")"

STEP="e6a_add_user_conf_dropin"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e6-add.json" --window 60 --json 2>&1)"
TX_ADD="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX_ADD" --json >/dev/null
INO_ADD="$(stat -c '%d:%i' "$SOCK")"
REEXEC_ADD="$(count_reexecs "loam-switch-activate@${TX_ADD}.service")"
MGR_TIMEOUT_ADD="$(run_as_user systemctl --user show -p DefaultTimeoutStopUSec --value)"
MANAGED_HAS_USERCONF=false
grep -Fq '"systemd/user.conf.d/50-loam.conf"' /run/loam/etc-state/managed-etc.json && MANAGED_HAS_USERCONF=true

STEP="e6b_edit_user_conf_dropin_content"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e6-edit.json" --window 60 --json 2>&1)"
TX_EDIT="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX_EDIT" --json >/dev/null
INO_EDIT="$(stat -c '%d:%i' "$SOCK")"
REEXEC_EDIT="$(count_reexecs "loam-switch-activate@${TX_EDIT}.service")"
MGR_TIMEOUT_EDIT="$(run_as_user systemctl --user show -p DefaultTimeoutStopUSec --value)"

STEP="e6c_crash_after_baseline_unlink_rollback_reexecs"
write_fault '{"crash_after_user_reexec_unlink":true}'
set +e
/usr/bin/loam-switch switch "$STAGING/cand-e6-add.json" --window 60 --json >/dev/null 2>&1
E6C_RC=$?
set -e
clear_fault
TX_CRASH="$(sed -n 's/.*"tx_id":"\([0-9a-f]\{32\}\)".*/\1/p' /run/loam/tx/state.json)"
wait_done "$TX_CRASH" "previous_confirmed"
INO_AFTER_CRASH_ROLLBACK="$(stat -c '%d:%i' "$SOCK")"
REEXEC_CRASH_FWD="$(count_reexecs "loam-switch-activate@${TX_CRASH}.service")"
REEXEC_CRASH_REV="$(count_reexecs "loam-revert@${TX_CRASH}.service")"
MGR_TIMEOUT_ROLLBACK="$(run_as_user systemctl --user show -p DefaultTimeoutStopUSec --value)"
BASELINE_RESTORED=false
[ -s "/run/loam/user-reexec/${E1_UID}.json" ] && BASELINE_RESTORED=true
CONF_AFTER_ROLLBACK="$(grep -F 'DefaultTimeoutStopSec=' /etc/systemd/user.conf.d/50-loam.conf | tr -d '\n')"

STEP="e6d_fifo_devzero_and_midscan_race"
USER_CONF_DIR="${E1_HOME}/.config/systemd/user.conf.d"
RACE_CTL_DIR="${E1_HOME}/.config/systemd/e6d-race-ctl"
run_as_user rm -rf "$RACE_CTL_DIR"
run_as_user mkdir -p "$USER_CONF_DIR" "$RACE_CTL_DIR"
run_as_user mkfifo "${USER_CONF_DIR}/10-fifo.conf"
run_as_user ln -s /dev/zero "${USER_CONF_DIR}/20-devzero.conf"
run_as_user bash -euo pipefail -c 'printf "[Manager]\n# initial\n" > "$1/30-race.conf"' _ "$USER_CONF_DIR"
E6D_INO_INIT="$(stat -c '%d:%i' "${USER_CONF_DIR}/30-race.conf")"
rm -f /run/loam/e6d-scan-entered /run/loam/e6d-race-done
write_fault "{\"sync_user_conf_scan_dir\":\"${E1_HOME}/.config/systemd\"}"
(
  set -euo pipefail
  ENTERED=false
  for _ in $(seq 1 200); do
    if [ -f /run/loam/e6d-scan-entered ]; then
      ENTERED=true
      break
    fi
    sleep 0.01
  done
  [ "$ENTERED" = true ]
  run_as_user bash -euo pipefail -c '
    printf "[Manager]\n# midscan-replaced\n" > "$1/.30-race.tmp"
    mv -f "$1/.30-race.tmp" "$1/30-race.conf"
  ' _ "$USER_CONF_DIR"
  INO_MID="$(stat -c '%d:%i' "${USER_CONF_DIR}/30-race.conf")"
  [ "$INO_MID" != "$E6D_INO_INIT" ]
  printf '1\n' > "${RACE_CTL_DIR}/count"
  touch /run/loam/e6d-race-done
  N=1
  while [ ! -f "${RACE_CTL_DIR}/stop" ]; do
    run_as_user bash -euo pipefail -c '
      printf "[Manager]\n# race %s\n" "$2" > "$1/.30-race.tmp"
      mv -f "$1/.30-race.tmp" "$1/30-race.conf"
    ' _ "$USER_CONF_DIR" "$N"
    N=$((N + 1))
    printf '%s\n' "$N" > "${RACE_CTL_DIR}/.count.tmp"
    mv -f "${RACE_CTL_DIR}/.count.tmp" "${RACE_CTL_DIR}/count"
    sleep 0.005
  done
) &
RACE_PID=$!
T0="$(now_ms)"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e6-add.json" --window 60 --json 2>&1)"
T1="$(now_ms)"
E6D_MS=$((T1 - T0))
clear_fault
E6D_SCAN_SYNCED=false
if [ -f /run/loam/e6d-scan-entered ] && [ -f /run/loam/e6d-race-done ]; then
  E6D_SCAN_SYNCED=true
fi
E6D_RACE_DURING="$(cat "${RACE_CTL_DIR}/count" 2>/dev/null || echo 0)"
touch "${RACE_CTL_DIR}/stop"
set +e
wait "$RACE_PID"
E6D_RACE_RC=$?
set -e
rm -f /run/loam/e6d-scan-entered /run/loam/e6d-race-done
[ "$E6D_SCAN_SYNCED" = true ]
[ "$E6D_RACE_RC" -eq 0 ]
[ "$E6D_RACE_DURING" -ge 1 ]
TX_D="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX_D" --json >/dev/null

USER_PID_END="$(systemctl show -p MainPID --value "user@${E1_UID}.service")"
USER_INV_END="$(systemctl show -p InvocationID --value "user@${E1_UID}.service")"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e6","kernel_release":"%s","bg_iters":%s,"bg_fails":%s,"bg_conn_refused":%s,"ino_0":"%s","ino_1":"%s","ino_stable":"%s","ino_add":"%s","ino_edit":"%s","ino_after_rollback":"%s","reexec_u1":%s,"reexec_u2":%s,"reexec_b":%s,"reexec_add":%s,"reexec_edit":%s,"reexec_crash_fwd":%s,"reexec_crash_rev":%s,"mgr_timeout_add":"%s","mgr_timeout_edit":"%s","mgr_timeout_rollback":"%s","managed_has_userconf":%s,"e6c_rc":%s,"baseline_restored":%s,"conf_after_rollback":"%s","e6d_ms":%s,"e6d_scan_synced":%s,"e6d_race_rc":%s,"e6d_race_during":%s,"user_pid_preserved":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$BG_ITERS" "$BG_FAILS" "$BG_CONN_REF" "$INO_0" "$INO_1" "$INO_STABLE" "$INO_ADD" "$INO_EDIT" "$INO_AFTER_CRASH_ROLLBACK" \
  "$REEXEC_U1" "$REEXEC_U2" "$REEXEC_B" "$REEXEC_ADD" "$REEXEC_EDIT" "$REEXEC_CRASH_FWD" "$REEXEC_CRASH_REV" \
  "$MGR_TIMEOUT_ADD" "$MGR_TIMEOUT_EDIT" "$MGR_TIMEOUT_ROLLBACK" \
  "$MANAGED_HAS_USERCONF" "$E6C_RC" "$BASELINE_RESTORED" "$CONF_AFTER_ROLLBACK" "$E6D_MS" "$E6D_SCAN_SYNCED" "$E6D_RACE_RC" "$E6D_RACE_DURING" \
  "$([ "$USER_PID_0" = "$USER_PID_END" ] && [ "$USER_INV_0" = "$USER_INV_END" ] && echo true || echo false)"
"#;

pub(crate) const SCRIPT_E7_LIVE: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e7-live","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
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

STEP="e7f_sysusers_masked"
SYSUSERS_LOAD="$(systemctl show -p LoadState --value systemd-sysusers.service)"

STEP="e7b_override_rejections"
printf '[Unit]\nDescription=rogue\n' > /etc/systemd/system/m1-probe.service
set +e; /usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json >/dev/null 2>&1; RC_ETC_UNIT=$?; set -e
rm -f /etc/systemd/system/m1-probe.service

mkdir -p /run/systemd/generator.late
ln -s /dev/null /run/systemd/generator.late/rogue.link
set +e; /usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json >/dev/null 2>&1; RC_GEN_LATE=$?; set -e
rm -f /run/systemd/generator.late/rogue.link

mkdir -p /etc/systemd/system/loam-.service.d
printf '[Service]\nTimeoutStopSec=99\n' > /etc/systemd/system/loam-.service.d/override.conf
set +e; /usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json >/dev/null 2>&1; RC_HIER_DROPIN=$?; set -e
rm -rf /etc/systemd/system/loam-.service.d

mkdir -p /etc/systemd/system-generators
printf '#!/bin/sh\nexit 0\n' > /etc/systemd/system-generators/rogue-gen
chmod 0755 /etc/systemd/system-generators/rogue-gen
set +e; /usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json >/dev/null 2>&1; RC_ROGUE_GEN=$?; set -e
rm -rf /etc/systemd/system-generators

STEP="e7c_live_partial_generator"
write_fault '{"partial_generator_omit_marker":true}'
set +e; /usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json >/dev/null 2>&1; RC_PARTIAL_GEN=$?; set -e
clear_fault
[ "$(readlink /run/loam/current)" = "$CUR_A" ]

STEP="e7a_real_generator_matrix"
GEN_BIN="/usr/lib/systemd/system-generators/loam-generator"
GEN_CTRL_DIR="/run/loam/e7a-gen-ctrl"
rm -rf "$GEN_CTRL_DIR" && mkdir -p "$GEN_CTRL_DIR/n" "$GEN_CTRL_DIR/e" "$GEN_CTRL_DIR/l"
E7A_GEN_CTRL_OK=false
if LOAM_GEN_TARGET="/run/loam/generations/${LOAM_BOOTED_SEED}" "$GEN_BIN" "$GEN_CTRL_DIR/n" "$GEN_CTRL_DIR/e" "$GEN_CTRL_DIR/l" >/dev/null 2>&1 && \
   [ -f "$GEN_CTRL_DIR/n/.loam-generator-complete.json" ]; then
  E7A_GEN_CTRL_OK=true
fi
rm -rf "$GEN_CTRL_DIR"

E7A_GEN_JSON=""
for NAME in reserved_name reserved_mask shadow_dbus reserved_alias before_reserved shadow_basic_target indirect_vendor_wants var_run_loam_socket rd_loam_tx rd_colon_loam_tx rd_space_loam_tx rd_specifier; do
  CAND="$STAGING/cand-e7a-${NAME}.json"
  SHA="$(sha256sum "$CAND" | awk '{print $1}')"
  set +e
  /usr/bin/loam-switch switch "$CAND" --window 60 --json >/dev/null 2>&1
  SW_RC=$?
  set -e
  GD="/run/loam/e7a-gen-${NAME}"
  rm -rf "$GD" && mkdir -p "$GD/n" "$GD/e" "$GD/l"
  set +e
  GEN_OUT="$(LOAM_GEN_TARGET="/run/loam/generations/${SHA}" "$GEN_BIN" "$GD/n" "$GD/e" "$GD/l" 2>&1)"
  GEN_RC=$?
  set -e
  HAS_MARKER=false
  [ -e "$GD/n/.loam-generator-complete.json" ] && HAS_MARKER=true
  rm -rf "$GD"
  CLEAN_ERR="$(printf '%s' "$GEN_OUT" | tr '\n' ' ' | cut -c1-260 | tr '"\\' "'/")"
  if [ -n "$E7A_GEN_JSON" ]; then E7A_GEN_JSON="${E7A_GEN_JSON},"; fi
  E7A_GEN_JSON="${E7A_GEN_JSON}\"${NAME}\":{\"sw_rc\":${SW_RC},\"gen_rc\":${GEN_RC},\"has_marker\":${HAS_MARKER},\"err\":\"${CLEAN_ERR}\"}"
done

STEP="e7d_socket_timer_path_service_bundle"
rm -rf /run/loam-m2-bundle
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e7d-bundle.json" --window 60 --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"status": "pending-confirmation"'
TX_BND="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
SOCK_ACT="$(systemctl is-active m2-bundle.socket || true)"
TIMER_ACT="$(systemctl is-active m2-bundle.timer || true)"
PATH_ACT="$(systemctl is-active m2-bundle.path || true)"
STAMP="/var/lib/systemd/timers/stamp-m2-bundle.timer"
STAMP_CREATED=false
for _ in $(seq 1 80); do
  if [ -e "$STAMP" ] && [ -f /run/loam-m2-bundle/ran ] && systemctl is-active --quiet m2-bundle.service; then
    STAMP_CREATED=true
    break
  fi
  sleep 0.1
done
if [ "$STAMP_CREATED" != true ]; then
  LAST_OUT="bundle stamp/service not ready: stamp=$([ -e "$STAMP" ] && echo y || echo n) ran=$([ -f /run/loam-m2-bundle/ran ] && echo y || echo n) svc=$(systemctl show -p ActiveState,Result --value m2-bundle.service | tr '\n' '/') tmr=$(systemctl show -p ActiveState,Result --value m2-bundle.timer | tr '\n' '/')"
  exit 1
fi
SVC_ACT="$(systemctl is-active m2-bundle.service || true)"
LAST_OUT="$(/usr/bin/loam-switch abort --tx "$TX_BND" --json 2>&1)"
printf '%s' "$LAST_OUT" | grep -Fq '"terminal_state": "previous_confirmed"'
STAMP_REMOVED=false
[ ! -e "$STAMP" ] && STAMP_REMOVED=true
SOCK_AFTER="$(systemctl show -p ActiveState --value m2-bundle.socket)"
TIMER_AFTER="$(systemctl show -p ActiveState --value m2-bundle.timer)"
PATH_AFTER="$(systemctl show -p ActiveState --value m2-bundle.path)"
SVC_AFTER="$(systemctl show -p ActiveState --value m2-bundle.service)"
SVC_RESULT="$(systemctl show -p Result --value m2-bundle.service)"
SOURCES_AT_STOP="$(cat /run/loam-m2-bundle/sources-at-stop.txt | tr -d '\n')"

STEP="e7e_live_etc_unmanaged_refusal"
printf 'admin-owned\n' > /etc/loam/unmanaged-collide.conf
set +e; /usr/bin/loam-switch switch "$STAGING/cand-e7e-collide.json" --window 60 --json >/dev/null 2>&1; RC_ETC_UNMANAGED=$?; set -e
UNMANAGED_INTACT=false
[ "$(cat /etc/loam/unmanaged-collide.conf)" = "admin-owned" ] && UNMANAGED_INTACT=true
rm -f /etc/loam/unmanaged-collide.conf

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e7-live","kernel_release":"%s","sysusers_load":"%s","rc_etc_unit":%s,"rc_gen_late":%s,"rc_hier_dropin":%s,"rc_rogue_gen":%s,"rc_partial_gen":%s,"e7a_gen_ctrl_ok":%s,"e7a_gen_cases":{%s},"bundle_active":{"socket":"%s","timer":"%s","path":"%s","service":"%s"},"stamp_created":%s,"stamp_removed":%s,"bundle_after":{"socket":"%s","timer":"%s","path":"%s","service":"%s"},"bundle_svc_result":"%s","bundle_sources_at_stop":"%s","rc_etc_unmanaged":%s,"unmanaged_intact":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$SYSUSERS_LOAD" "$RC_ETC_UNIT" "$RC_GEN_LATE" "$RC_HIER_DROPIN" "$RC_ROGUE_GEN" "$RC_PARTIAL_GEN" \
  "$E7A_GEN_CTRL_OK" "$E7A_GEN_JSON" \
  "$SOCK_ACT" "$TIMER_ACT" "$PATH_ACT" "$SVC_ACT" "$STAMP_CREATED" "$STAMP_REMOVED" \
  "$SOCK_AFTER" "$TIMER_AFTER" "$PATH_AFTER" "$SVC_AFTER" "$SVC_RESULT" "$SOURCES_AT_STOP" "$RC_ETC_UNMANAGED" "$UNMANAGED_INTACT"
"#;

pub(crate) const SCRIPT_E7C_BOOT: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="wait_boot_verify_fail"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e7c-boot","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

BV_DONE=false
for _ in $(seq 1 150); do
  if [ -f /run/loam/boot-verify-result.json ]; then
    BV_STATE="$(systemctl show -p ActiveState --value loam-boot-verify.service)"
    if [ "$BV_STATE" = "failed" ] || [ "$BV_STATE" = "active" ]; then
      BV_DONE=true
      break
    fi
  fi
  sleep 0.1
done
[ "$BV_DONE" = true ]
sleep 0.5
BV_STATE="$(systemctl show -p ActiveState --value loam-boot-verify.service)"
MU_STATE="$(systemctl show -p ActiveState --value multi-user.target)"
SYSUSERS_LOAD="$(systemctl show -p LoadState --value systemd-sysusers.service)"
BV_JSON="$(cat /run/loam/boot-verify-result.json)"
PASSWD_SHA="$(sha256sum /etc/passwd | awk '{print $1}')"
GROUP_SHA="$(sha256sum /etc/group | awk '{print $1}')"
IFS=$'\t' read -r PRE_PASSWD_SHA PRE_GROUP_SHA < /run/loam/pre-pid1-etc-hashes.txt
ETC_UNMODIFIED=false
if [ "$PASSWD_SHA" = "$PRE_PASSWD_SHA" ] && [ "$GROUP_SHA" = "$PRE_GROUP_SHA" ]; then
  ETC_UNMODIFIED=true
fi

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e7c-boot","kernel_release":"%s","boot_verify_state":"%s","multi_user_state":"%s","sysusers_load":"%s","etc_unmodified":%s,"boot_verify":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$BV_STATE" "$MU_STATE" "$SYSUSERS_LOAD" "$ETC_UNMODIFIED" "$BV_JSON"
"#;

pub(crate) const SCRIPT_E8_LIVE: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
STEP="init"
LAST_OUT=""
emit_fail() {
  local clean
  clean="$(printf '%s' "$LAST_OUT" | tr '\n' ' ' | cut -c1-400 | tr '"\\' "'/")"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-e8-live","kernel_release":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' "$KREL" "$STEP" "$clean"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

STAGING="/persist/var/lib/loam/staging"
AUTH_PATH="/persist/var/lib/loam/deployments/authorized.json"
systemctl is-active --quiet loam-boot-verify.service

run_rc() {
  set +e
  "$@" >/dev/null 2>&1
  local rc=$?
  set -e
  printf '%s' "$rc"
}

STEP="e8a_incompatible_abi"
RC_ABI_INTERNAL="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-e8-abi-internal.json" --window 60 --json)"
RC_ABI_RUNNING="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-e8-abi-running.json" --window 60 --json)"

STEP="e8b_boot_id_changes"
RC_BOOT_CRIT="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-e8-boot-crit.json" --window 60 --json)"
RC_PAIRED_BASE="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-e8-paired-base.json" --window 60 --json)"

STEP="e8c_live_i7"
RC_I7_ROLLBACK="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-e8-i7-rollback.json" --window 60 --json)"
printf '{"format":1,"schemas":{"/home/dev":99}}' > /persist/var/lib/loam/state-schemas.json
RC_I7_OBSERVED="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json)"
rm -f /persist/var/lib/loam/state-schemas.json

STEP="e8e_bad_sig_retired_and_epoch_floor"
RC_BAD_SIG="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-e8-bad-sig.json" --window 60 --json)"
# A -> B (epoch 1) -> C (epoch 1) retires A!
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-b.json" --window 60 --json 2>&1)"
TX="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX" --json >/dev/null
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-c.json" --window 60 --json 2>&1)"
TX="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX" --json >/dev/null
RC_RETIRED_REPLAY="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-a.json" --window 60 --json)"

# C(1) -> D1(2) -> D2(2) ratchets min_policy_epoch to 2!
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e8-ep2-a.json" --window 60 --json 2>&1)"
TX="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX" --json >/dev/null
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e8-ep2-b.json" --window 60 --json 2>&1)"
TX="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch confirm --tx "$TX" --json >/dev/null
RC_BELOW_EPOCH="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-e8-fresh-ep1.json" --window 60 --allow-downgrade --json)"

STEP="e8g_confirm_rejections"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e8-ep2-a.json" --window 60 --json 2>&1)"
TX_G="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
AUTH_SHA_0="$(sha256sum "$AUTH_PATH" | awk '{print $1}')"
RC_CONF_WRONG_TX="$(run_rc /usr/bin/loam-switch confirm --tx 00000000000000000000000000000000 --json)"
AUTH_SHA_1="$(sha256sum "$AUTH_PATH" | awk '{print $1}')"

cp "$AUTH_PATH" /run/loam/auth-backup.json
sed 's/"revision":[0-9]\+/"revision":99/' /run/loam/auth-backup.json > /run/loam/auth-mut.json
chmod 0644 /run/loam/auth-mut.json
mv /run/loam/auth-mut.json "$AUTH_PATH"
AUTH_MUT_SHA_0="$(sha256sum "$AUTH_PATH" | awk '{print $1}')"
RC_CONF_REV_DRIFT="$(run_rc /usr/bin/loam-switch confirm --tx "$TX_G" --json)"
AUTH_MUT_SHA_1="$(sha256sum "$AUTH_PATH" | awk '{print $1}')"
mv /run/loam/auth-backup.json "$AUTH_PATH"

cp /run/loam/tx/state.json /run/loam/state-backup.json
CUR_KBOOT="$(cat /proc/sys/kernel/random/boot_id)"
sed "s/${CUR_KBOOT}/11111111-2222-3333-4444-555555555555/" /run/loam/state-backup.json > /run/loam/state-mut.json
chmod 0600 /run/loam/state-mut.json
mv /run/loam/state-mut.json /run/loam/tx/state.json
RC_CONF_FORGED_KBOOT="$(run_rc /usr/bin/loam-switch confirm --tx "$TX_G" --json)"
AUTH_SHA_2="$(sha256sum "$AUTH_PATH" | awk '{print $1}')"

sed 's/"revert_deadline_mono_ms":[0-9]\+/"revert_deadline_mono_ms":1/' /run/loam/state-backup.json > /run/loam/state-mut.json
chmod 0600 /run/loam/state-mut.json
mv /run/loam/state-mut.json /run/loam/tx/state.json
RC_CONF_EXPIRED="$(run_rc /usr/bin/loam-switch confirm --tx "$TX_G" --json)"
AUTH_SHA_3="$(sha256sum "$AUTH_PATH" | awk '{print $1}')"

mv /run/loam/state-backup.json /run/loam/tx/state.json
/usr/bin/loam-switch abort --tx "$TX_G" --json >/dev/null

STEP="e8f_substituted_valid_verity_mount"
CFG_SUB_HEX="$(cat "$STAGING/e8f-cfg-hex.txt" | tr -d '\n')"
CFG_A_HEX="$(cat "$STAGING/cfg-a-hex.txt" | tr -d '\n')"
LAST_OUT="$(/usr/bin/loam-switch switch "$STAGING/cand-e8f.json" --window 60 --json 2>&1)"
TX_F="$(printf '%s\n' "$LAST_OUT" | sed -n 's/.*"tx_id": "\([0-9a-f]\{32\}\)".*/\1/p' | head -n1)"
/usr/bin/loam-switch abort --tx "$TX_F" --json >/dev/null
umount "/opt/loam/configs/${CFG_SUB_HEX}"
mount --bind "/opt/loam/configs/${CFG_A_HEX}" "/opt/loam/configs/${CFG_SUB_HEX}"
RC_SUB_MOUNT="$(run_rc /usr/bin/loam-switch switch "$STAGING/cand-e8f.json" --window 60 --json)"
umount "/opt/loam/configs/${CFG_SUB_HEX}" || true

AUTH_UNCHANGED=false
if [ "$AUTH_SHA_0" = "$AUTH_SHA_1" ] && [ "$AUTH_SHA_0" = "$AUTH_SHA_2" ] && [ "$AUTH_SHA_0" = "$AUTH_SHA_3" ] && [ "$AUTH_MUT_SHA_0" = "$AUTH_MUT_SHA_1" ]; then
  AUTH_UNCHANGED=true
fi

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-e8-live","kernel_release":"%s","rc_abi_internal":%s,"rc_abi_running":%s,"rc_boot_crit":%s,"rc_paired_base":%s,"rc_i7_rollback":%s,"rc_i7_observed":%s,"rc_bad_sig":%s,"rc_retired_replay":%s,"rc_below_epoch":%s,"rc_sub_mount":%s,"rc_conf_wrong_tx":%s,"rc_conf_rev_drift":%s,"rc_conf_forged_kboot":%s,"rc_conf_expired":%s,"confirm_auth_unchanged":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$RC_ABI_INTERNAL" "$RC_ABI_RUNNING" "$RC_BOOT_CRIT" "$RC_PAIRED_BASE" \
  "$RC_I7_ROLLBACK" "$RC_I7_OBSERVED" "$RC_BAD_SIG" "$RC_RETIRED_REPLAY" "$RC_BELOW_EPOCH" "$RC_SUB_MOUNT" \
  "$RC_CONF_WRONG_TX" "$RC_CONF_REV_DRIFT" "$RC_CONF_FORGED_KBOOT" "$RC_CONF_EXPIRED" "$AUTH_UNCHANGED"
"#;
