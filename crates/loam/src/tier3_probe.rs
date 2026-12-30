use serde::{Deserialize, Serialize};

use crate::builder::EXPECTED_KERNEL_RELEASE;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Tier3HappyReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    #[serde(default)]
    pub pid1_comm: Option<String>,
    #[serde(default)]
    pub base_mount_ok: bool,
    #[serde(default)]
    pub apps_mount_ok: bool,
    #[serde(default)]
    pub config_mount_ok: bool,
    #[serde(default)]
    pub current_links_ok: bool,
    #[serde(default)]
    pub probe_service_active: bool,
    #[serde(default)]
    pub probe_exec_confined: bool,
    #[serde(default)]
    pub probe_main_pid: Option<u32>,
    #[serde(default)]
    pub probe_message: Option<String>,
    #[serde(default)]
    pub boot_json_runners: usize,
    #[serde(default)]
    pub health_probe_ok: bool,
    #[serde(default)]
    pub ca_bundle_ok: bool,
    #[serde(default)]
    pub ld_so_cache_ok: bool,
    #[serde(default)]
    pub accounts_ok: bool,
    #[serde(default)]
    pub machine_id_ok: bool,
    #[serde(default)]
    pub e1_uid: Option<u32>,
    #[serde(default)]
    pub e1_run_output: Option<String>,
    #[serde(default)]
    pub e1_elf_interp: Option<String>,
    #[serde(default)]
    pub e1_no_nix_store: bool,
    #[serde(default)]
    pub failed_step: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Tier3InitRejectionReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    pub failed_phase: Option<String>,
    pub error_kind: Option<String>,
    pub error: Option<String>,
}

pub fn evaluate_happy_tier3(report: &Tier3HappyReport, expected_message: &str) -> bool {
    report.ok
        && report.kernel_release == EXPECTED_KERNEL_RELEASE
        && report.pid1_comm.as_deref() == Some("systemd")
        && report.base_mount_ok
        && report.apps_mount_ok
        && report.config_mount_ok
        && report.current_links_ok
        && report.probe_service_active
        && report.probe_exec_confined
        && report.probe_main_pid.is_some_and(|pid| pid > 1)
        && report.probe_message.as_deref() == Some(expected_message)
        && report.boot_json_runners == 6
        && report.health_probe_ok
        && report.ca_bundle_ok
        && report.ld_so_cache_ok
        && report.accounts_ok
        && report.machine_id_ok
        && report.e1_uid == Some(1001)
        && report.e1_run_output.as_deref() == Some("E1_NATIVE_RUST_OK")
        && report.e1_elf_interp.as_deref() == Some("/lib64/ld-linux-x86-64.so.2")
        && report.e1_no_nix_store
}

pub fn evaluate_tier3_rejection(
    report: &Tier3InitRejectionReport,
    expected_phase: &str,
    expected_kind: &str,
) -> bool {
    !report.ok
        && report.kernel_release == EXPECTED_KERNEL_RELEASE
        && report.failed_phase.as_deref() == Some(expected_phase)
        && report.error_kind.as_deref() == Some(expected_kind)
}

pub const TIER3_PROBE_SCRIPT: &str = r#"#!/usr/bin/bash
set -euo pipefail

KREL="$(uname -r)"
PID1_COMM="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
STEP="init"
FAIL_ERR=""

emit_fail() {
  local extra=""
  if [ -s /tmp/dev-e1/rustup.log ]; then
    extra=" rustup_log=$(tail -n 8 /tmp/dev-e1/rustup.log | tr '\n' ' ')"
  fi
  if [ -s /tmp/dev-e1/cargo.log ]; then
    extra="${extra} cargo_log=$(tail -n 8 /tmp/dev-e1/cargo.log | tr '\n' ' ')"
  fi
  local msg="${FAIL_ERR:-command failed at step $STEP}${extra}"
  msg="${msg//\"/\'}"
  msg="${msg//\\/\/}"
  msg="${msg//$'\n'/ }"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"tier3-boot","kernel_release":"%s","pid1_comm":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' \
    "$KREL" "$PID1_COMM" "$STEP" "$msg"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

check_composefs_mount() {
  local mp="$1"
  local line
  line="$(awk -v m="$mp" '$2 == m { print $3 " " $4; exit }' /proc/mounts)"
  local fstype="${line%% *}"
  local opts="${line#* }"
  [ "$fstype" = "overlay" ] || return 1
  [[ ",$opts," == *",ro,"* ]] || return 1
  [[ ",$opts," == *",verity=require,"* ]] || return 1
  [[ ",$opts," != *",upperdir="* ]] || return 1
}

STEP="check_mounts"
check_composefs_mount "/usr"
check_composefs_mount "/opt/loam/apps/${LOAM_APPS_DIGEST}"
check_composefs_mount "/opt/loam/configs/${LOAM_CONFIG_DIGEST}"

STEP="check_current_links"
[ "$(readlink /run/loam/current/apps)" = "/opt/loam/apps/${LOAM_APPS_DIGEST}" ]
[ "$(readlink /run/loam/current/config)" = "/opt/loam/configs/${LOAM_CONFIG_DIGEST}" ]
[ -s /run/loam/current/seed.json ]

STEP="check_probe_service"
LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
for _ in $(seq 1 40); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && [ -S "$LOAM_PROBE_SOCKET" ]; then
    break
  fi
  sleep 0.1
done
systemctl is-active --quiet "$LOAM_PROBE_UNIT"
MAIN_PID="$(systemctl show -p MainPID --value "$LOAM_PROBE_UNIT")"
[ "$MAIN_PID" -gt 1 ]
ACTUAL_EXE="$(readlink -f "/proc/${MAIN_PID}/exe")"
[ "$ACTUAL_EXE" = "$LOAM_PROBE_EXEC" ]
[[ "$ACTUAL_EXE" == "/opt/loam/apps/${LOAM_APPS_DIGEST}/"* ]]
PROBE_MSG_JSON="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" --expect-message-file /run/loam/expected-message.txt)"

STEP="check_etc_and_accounts"
[ -s /etc/ca-certificates/extracted/tls-ca-bundle.pem ]
[ -s /etc/ssl/certs/ca-certificates.crt ]
[ -s /etc/ld.so.cache ]
LD_OUT="$(ldconfig -p)"
for req_lib in libc.so.6 libgcc_s.so.1; do
  LIB_TARGET="$(printf '%s\n' "$LD_OUT" | awk -v lib="$req_lib" '$1 == lib { print $NF; exit }')"
  [[ "$LIB_TARGET" == /usr/lib/* ]]
  [ -r "$LIB_TARGET" ]
done
[ "$(cat /etc/machine-id)" = "0123456789abcdef0123456789abcdef" ]
[ "$(id -u dev)" = "1001" ]
[ "$(id -g dev)" = "1001" ]
[ "$(id -u actions-ci)" = "2001" ]
[ "$(id -u career-ci)" = "2004" ]
[ "$(stat -c %a /home/dev)" = "750" ]
[ "$(stat -c %a /var/lib/actions-ci)" = "750" ]
[ -s /etc/loam/deploy.json ]
RUNNERS_COUNT="$(grep -o 'actions-runner[^"]*\.service' /etc/loam/boot.json | wc -l)"
[ "$RUNNERS_COUNT" -eq 6 ]
[ -s /etc/loam/health.d/m1-probe.json ]
grep -Fq "\"unit\":\"${LOAM_PROBE_UNIT}\"" /etc/loam/health.d/m1-probe.json
grep -Fq "\"socket\":\"${LOAM_PROBE_SOCKET}\"" /etc/loam/health.d/m1-probe.json
[ -s /etc/loam/state-contracts.json ]
grep -Fq 'TimeoutAbortSec=' "/etc/systemd/system/${LOAM_PROBE_UNIT}"

STEP="e1_offline_rustup"
E1_TOOLCHAIN="$(tr -d '\r\n' </run/loam/e1-toolchain.txt)"
[ -n "$E1_TOOLCHAIN" ]
mkdir -p /tmp/dev-e1
chown 1001:1001 /tmp/dev-e1
E1_TOOLCHAIN="$E1_TOOLCHAIN" setpriv --reuid=1001 --regid=1001 --clear-groups -- /usr/bin/bash -euo pipefail -c '
  export HOME=/home/dev
  export RUSTUP_HOME=/home/dev/.rustup
  export CARGO_HOME=/home/dev/.cargo
  export TMPDIR=/tmp/dev-e1
  export RUSTUP_DIST_SERVER=file:///mnt/rustup-mirror
  export RUSTUP_UPDATE_ROOT=file:///mnt/rustup-mirror/rustup
  export RUSTUP_INIT_SKIP_PATH_CHECK=yes
  export PATH="/home/dev/.cargo/bin:/usr/bin"

  [ "$(id -u)" = "1001" ]
  cp /mnt/rustup-mirror/rustup-init "$TMPDIR/rustup-init"
  chmod 0755 "$TMPDIR/rustup-init"
  "$TMPDIR/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none >/tmp/dev-e1/rustup.log 2>&1
  /home/dev/.cargo/bin/rustup set auto-self-update disable >>/tmp/dev-e1/rustup.log 2>&1
  /home/dev/.cargo/bin/rustup toolchain install "$E1_TOOLCHAIN" --profile minimal --no-self-update >>/tmp/dev-e1/rustup.log 2>&1
  /home/dev/.cargo/bin/rustup default "$E1_TOOLCHAIN" >>/tmp/dev-e1/rustup.log 2>&1

  mkdir -p "$TMPDIR/hello/src"
  cat >"$TMPDIR/hello/Cargo.toml" <<EOF
[package]
name = "e1-hello"
version = "0.1.0"
edition = "2024"
EOF
  cat >"$TMPDIR/hello/src/main.rs" <<EOF
fn main() {
    println!("E1_NATIVE_RUST_OK");
}
EOF
  cd "$TMPDIR/hello"
  /home/dev/.cargo/bin/cargo build --offline --release >/tmp/dev-e1/cargo.log 2>&1
  ./target/release/e1-hello >/tmp/dev-e1/run.out
'

E1_UID="$(stat -c %u /tmp/dev-e1/hello/target/release/e1-hello)"
E1_OUT="$(tr -d '\r\n' </tmp/dev-e1/run.out)"
E1_READELF="$(readelf -l -d /tmp/dev-e1/hello/target/release/e1-hello)"
E1_LDD="$(ldd /tmp/dev-e1/hello/target/release/e1-hello)"
E1_INTERP="$(printf '%s\n' "$E1_READELF" | sed -n 's/.*Requesting program interpreter: \([^]]*\)\].*/\1/p')"
NO_NIX=true
if printf '%s\n%s\n' "$E1_READELF" "$E1_LDD" | grep -q '/nix/store'; then
  NO_NIX=false
fi
if [ -e /nix/store ] || [ -e /run/current-system ]; then
  NO_NIX=false
fi

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"tier3-boot","kernel_release":"%s","pid1_comm":"%s","base_mount_ok":true,"apps_mount_ok":true,"config_mount_ok":true,"current_links_ok":true,"probe_service_active":true,"probe_exec_confined":true,"probe_main_pid":%s,"probe_message":%s,"boot_json_runners":%s,"health_probe_ok":true,"ca_bundle_ok":true,"ld_so_cache_ok":true,"accounts_ok":true,"machine_id_ok":true,"e1_uid":%s,"e1_run_output":"%s","e1_elf_interp":"%s","e1_no_nix_store":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$MAIN_PID" "$PROBE_MSG_JSON" "$RUNNERS_COUNT" "$E1_UID" "$E1_OUT" "$E1_INTERP" "$NO_NIX"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier3_evaluators_enforce_exact_fields() {
        let mut good = Tier3HappyReport {
            ok: true,
            mode: "tier3-boot".into(),
            kernel_release: EXPECTED_KERNEL_RELEASE.into(),
            pid1_comm: Some("systemd".into()),
            base_mount_ok: true,
            apps_mount_ok: true,
            config_mount_ok: true,
            current_links_ok: true,
            probe_service_active: true,
            probe_exec_confined: true,
            probe_main_pid: Some(123),
            probe_message: Some("hello-from-m1-v1".into()),
            boot_json_runners: 6,
            health_probe_ok: true,
            ca_bundle_ok: true,
            ld_so_cache_ok: true,
            accounts_ok: true,
            machine_id_ok: true,
            e1_uid: Some(1001),
            e1_run_output: Some("E1_NATIVE_RUST_OK".into()),
            e1_elf_interp: Some("/lib64/ld-linux-x86-64.so.2".into()),
            e1_no_nix_store: true,
            failed_step: None,
            error: None,
        };
        assert!(evaluate_happy_tier3(&good, "hello-from-m1-v1"));
        good.probe_main_pid = Some(1);
        assert!(!evaluate_happy_tier3(&good, "hello-from-m1-v1"));
        good.probe_main_pid = Some(123);
        good.e1_no_nix_store = false;
        assert!(!evaluate_happy_tier3(&good, "hello-from-m1-v1"));

        let rej = Tier3InitRejectionReport {
            ok: false,
            mode: "tier3-boot".into(),
            kernel_release: EXPECTED_KERNEL_RELEASE.into(),
            failed_phase: Some("verify_seed".into()),
            error_kind: Some("replay_rejected".into()),
            error: Some("retired epoch".into()),
        };
        assert!(evaluate_tier3_rejection(
            &rej,
            "verify_seed",
            "replay_rejected"
        ));
        assert!(!evaluate_tier3_rejection(
            &rej,
            "verify_seed",
            "invalid_signature"
        ));
    }
}
