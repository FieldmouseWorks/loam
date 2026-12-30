# Loam — Milestone 2 Specification

Concrete engineering specification for **M2: Dead-Man's-Switch Live Activation, Writer Fencing, Systemd Generator, `/etc` Reconciliation, and Boot Authorization**.

- **Authoritative canon:** [docs/CANON.md](CANON.md) (invariants `I1`–`I12`, especially §3, §5, §6, §7, §8, §10).
- **Baseline:** Milestone 1 complete on `main` (`595df4e`, `E1`–`E8` green). Every M1 invariant (`I1`–`I12`) and exit criterion (`E1`–`E8`) remains enforced throughout M2; zero verification or tamper checks may be weakened.
- **Target environment:** Developed on `remi` (`x86_64-linux-gnu`) strictly inside `/data/scratch/loam-m1/` (preserving the M1–M3 safety boundary in `AGENTS.md`: zero host `zfs`/`zpool`, zero host block devices, zero host mounts or `sudo`, zero writes outside workspace/scratch, zero real host secrets).
- **Hard M2 Exit Gate:** Crash, abort, timeout, hung-writer, hung-service, fence-failure, broker-loss, and reboot fault injection in KVM cannot leave an unconfirmed generation as boot default (`I5`, `I6`); ordinary live activation completes in **`< 5.0 s`** (`M2-E1`).

---

## 1. M2 Scope & Deliberate Boundaries

M2 builds the complete live activation, generator, `/etc` reconciliation, and boot-authorization layer on top of M1's signed 3-product verified storage and 5-phase compiler. Disk partitioning, ZFS mirrors, OpenZFS module builds, and GRUB dual-ESP trial boot management remain in M3.

| Deliverable | Disposition |
|---|---|
| Shared process-safety primitive (`write_atomic_durable` + `BoundedFlock` + monotonic clock + `kernel_boot_id`) in `loam-core` | **In M2** *(single owner per `CANON.md` §8)* |
| Deterministic `boot_id` derivation + authoritative `/persist/var/lib/loam/deployments/authorized.json` + single-use `pending_trial` consumption + same-epoch retired-Seed replay tracking | **In M2** |
| Production `loam.boot=<boot_id>` boot mode in `loam-init` (preserving M1 `loam.seed=<seed_sha256>` direct-launch mode intact) + explicit `boot_id` binding check + unconditional boot-time `I7` schema verification | **In M2** |
| Read-only runtime trust anchor & boot context (`/run/loam/trust/{pubkey.ed25519,expect.json,boot-context.json}`) + immutable generation symlink layout (`/run/loam/current -> /run/loam/generations/<seed>`) + `STATX_MNT_ID_UNIQUE` mount registry projected by `loam-init` | **In M2** |
| Reviewed vendor PAM configuration closure (`/etc/pam.d/`, `/etc/security/`) retained from Arch `base` so unprivileged `user@UID.service` (`PAMName=systemd-user`) runs natively | **In M2** |
| Trusted `base` binaries (`/usr/bin/loam-switch`, `/usr/lib/systemd/system-generators/loam-generator`) & static trusted base units (`loam-revert@.service`, `loam-revert-escalate@.service`, `loam-boot-verify.service`) built deterministically via one shared cold/warm path | **In M2** |
| General `loam-generator` systemd generator with private candidate preflight, post-reload tree across `early`/`normal`/`late` + per-unit-kind D-Bus verification, fail-closed boot verification publishing `boot-verify-result.json`, pre-PID-1 mandatory vendor masks, vendor-namespace & vendor-activation-edge protection (`I3`), and competing-unit/drop-in/generator rejection | **In M2** |
| Journaled, manifest-tracked `/etc` reconciler with pre-publication immutable manifests, inode-verifiable staged `Add`, deterministic trash displace-validate-restore `Remove`/`Remap`, per-op crash-idempotent replay, and directional `managed-etc.json` commits shared by `loam-init` and `loam-switch` | **In M2** |
| Dead-man's-switch `loam-switch` state machine with single authoritative confirmation commit (`authorized.json`), single monotonic deadline origin, lock-independent terminal callback markers, per-`tx_id` instantiated recovery units, pre-publication absolute escalation watchdog, recursive cgroup v2 writer fencing (`cgroup.events` `populated=0`), and bounded reboot escalation | **In M2** |
| Pure-Rust systemd D-Bus client (`zbus` with `blocking-api`, `tokio`, `p2p`) with subscribe-before-submit, exact job correlation, mid-call disconnect reconnect/reconcile, and `/run/systemd/private` p2p broker-loss fallback | **In M2** |
| Strict recursive `Job.GetBefore` held-job reconciliation (`held` with persisted pre-activation snapshot) & `O_PATH`-pinned, crash-safe selective `user@UID.service` continuity (`user_reexec`) | **In M2** |
| Complete KVM fault-injection & live-switch suite (`M2-E1`–`M2-E8`) via `loam test --tier m2` | **In M2** |
| Two-disk `disk.toml` ZFS installer, OpenZFS 2.4.5+ kernel modules, ZVOL writeback stress test, dual-ESP BIOS+UEFI GRUB trial boots | **Deferred to M3** |
| Age/`sops` secret decryption staging (`/run/loam/secrets/<gen>`) & full `remi`/`burrow` service modules | **Deferred to M4** *(compiler `I8` secret-marker containment remains enforced)* |

---

## 2. Workspace Layout & Single-Owner Boundaries

Every code file stays modular (`< 1,000` non-test lines per `house/file-size`), `#![forbid(unsafe_code)]`, zero clippy warnings (`-D warnings`).

```text
crates/
├── loam-core/
│   └── src/
│       ├── durable.rs          # Single owner: write_atomic_durable, BoundedFlock, monotonic_now_ms, kernel_boot_id
│       ├── boot_auth.rs        # compute_boot_id, AuthorizedDeployments, retired_seeds, pending_trial consumption
│       ├── manifests.rs        # UnitsManifest, EtcManifest, BootContext, BootVerifyResult, reserved classes/paths, deterministic unit renderer
│       ├── etc_reconcile.rs    # Single owner: inode-verifiable, displace-validate-restore /etc reconciler (boot + live + revert)
│       ├── state_contract.rs   # Single owner: I7 check_state_contract_transition + state_digest auth + state-schemas.json
│       └── ...                 # Existing seed.rs, jcs.rs, app_ref.rs, systemd.rs, vendor_units.rs, rpc.rs
├── loam-generator/             # NEW: tiny zero-D-Bus systemd generator -> /usr/lib/systemd/system-generators/loam-generator
│   └── src/main.rs
├── loam-switch/                # NEW: trusted base activator & boot verifier -> /usr/bin/loam-switch (minimal boot verifier in Step 3; full engine in Step 4)
│   └── src/
│       ├── main.rs             # CLI: switch | confirm | abort | status | internal-{activate,activation-stopped,revert,escalate-reboot,verify-boot}
│       ├── state.rs            # Durable TxRecord state machine, per-tx done/<tx>.json markers, Retiring takeover, authorized.json reconciliation
│       ├── dbus_systemd.rs     # Pure-Rust zbus client (subscribe-before-submit, reconnect/reconcile, /run/systemd/private p2p fallback)
│       ├── held.rs             # Strict recursive Job.GetBefore held-job snapshot & graph
│       ├── user_reexec.rs      # O_PATH-pinned, crash-safe selective user@UID.service fingerprinting & invocation-bound baseline
│       ├── verify.rs           # Live Seed/I7/I12/boot_id/I11 checks, STATX_MNT_ID_UNIQUE mount registry, private preflight & post-reload D-Bus verifier
│       ├── fence.rs            # Recursive cgroup v2 writer fencing (populated=0) & bounded reboot escalation
│       └── reconcile.rs        # Single shared convergence pipeline (snapshot -> quiesce -> flip -> /etc -> reload+verify -> converge)
├── loam-init/                  # Extended with loam.boot=<boot_id>, boot-time I7, pre-PID-1 mandatory masks, /run/loam/trust, symlink current
├── loam-agent/                 # Unified cold/warm base binary build & installation + reviewed PAM retention
├── loam/                       # Extended compiler/linker/renderer/cache + aligned Tier 2/3 probes + `loam test --tier m2` suite
└── m1-probe-svc/               # Existing first-party FHS app service
```

### Forbidden Duplications Preserved (`CANON.md` §8)

1. **`durable.rs` is the sole owner** of durable atomic file replacement (`O_CREAT|O_EXCL|O_NOFOLLOW` + `fchmod` + `fsync` + `renameat` + parent dir `fsync`) and bounded exclusive locks (`BoundedFlock`, never unlinking lock files on drop).
2. **`state_contract.rs` is the sole owner** of `I7` state-contract transition checking, `state.digest` authentication, and on-disk schema marker loading — shared directly by `loam plan`/`build`, `loam-init`, and `loam-switch`.
3. **`manifests.rs` is the sole owner** of deterministic systemd unit rendering from `UnitsManifest` + resolved `AppRef`s — shared by `loam-generator` (emission) and `loam-switch` (expected tree hash & resolved-unit diffing).
4. **`etc_reconcile.rs` is the sole owner** of managed `/etc` symlink projection, ownership preflight, and directional crash replay — shared by `loam-init` (boot) and `loam-switch` (live switch & revert).
5. **D-Bus client:** `zbus = { version = "5", default-features = false, features = ["blocking-api", "tokio", "p2p"] }` (100% pure Rust, zero C `libdbus-1` dependency, reuses workspace `tokio`, supports both system bus and `/run/systemd/private` peer-to-peer emergency recovery). Adding crates or `zbus` updates `Cargo.lock`, `fixtures/seed.lock`'s `cargo_lock_sha256` pin, and the offline `/data/scratch/loam-m1/cache/cargo-home` closure in the same PR.

---

## 3. Boot Deployment Identity (`boot_id`), `authorized.json` & Boot Mode (`I6`, `I7`, `I11`)

### 3.1 Deterministic `boot_id` Derivation

`BaseProduct` adds two optional fields with `#[serde(default, skip_serializing_if = "Option::is_none")]` preserving compatibility with M1 `format: 1` manifests:
- `microcode_sha256: Option<String>`
- `cmdline_policy: Option<String>` (defaults to `"loam-default-v1"` during `boot_id` derivation when omitted)

`loam_core::boot_auth::compute_boot_id(manifest: &SeedManifest) -> Result<String>` computes `"sha256:<64-hex>"` over the RFC 8785 canonical JSON of:

```json
{
  "base_erofs_verity_digest": "fsverity-sha256:...",
  "boot_critical_digest": "sha256:...",
  "cmdline_policy": "loam-default-v1",
  "host": "m1-lab",
  "initrd_sha256": "sha256:...",
  "kernel_sha256": "sha256:...",
  "microcode_sha256": null,
  "state_digest": "sha256:...",
  "target": "x86_64-linux-gnu"
}
```

`boot_id` is always recomputed from verified signed `SeedManifest` fields — never accepted as an unsigned input. `classify.rs` (`plan`/`build`) and `loam-switch` share the exact same `microcode_sha256`, `cmdline_policy`, evidence-only `no-deploy`, and classification order (§6.2).

### 3.2 Authoritative `/persist/var/lib/loam/deployments/authorized.json` & Production Boot Verification

Root-owned (`0644`, parent dir `0755`), written exclusively via `write_atomic_durable` under `/persist/var/lib/loam/deployments/authorized.lock` (`BoundedFlock`), canonical RFC 8785 JSON (`#[serde(deny_unknown_fields)]`, duplicate keys rejected):

```json
{
  "format": 1,
  "revision": 1,
  "host": "m1-lab",
  "target": "x86_64-linux-gnu",
  "min_policy_epoch": 1,
  "deployments": {
    "sha256:<boot_id_hex>": {
      "current_confirmed": "<seed_sha256_hex>",
      "previous_confirmed": "<seed_sha256_hex or null>",
      "pinned_fallback": "<seed_sha256_hex or null>",
      "confirmed_tx": {
        "tx_id": "<128-bit hex>",
        "kernel_boot_id": "<uuid>"
      }
    }
  },
  "retired_seeds": [],
  "pending_trial": null
}
```

- `revision: u64` increments monotonically on every durable mutation of `authorized.json`.
- `confirmed_tx: Option<{ tx_id, kernel_boot_id }>` binds confirmation atomically to the exact live transaction inside `authorized.json`, making **`authorized.json` the single authoritative commit point**.
- `pending_trial: Option<{ boot_id, seed_sha256, trial_id }>` authorizes a single-use trial boot.
- Content-addressed signed Seed manifests live at `/persist/var/lib/loam/seeds/<seed_sha256>.json` (`0444`). Unconfirmed live candidates live **strictly in `/run/loam/generations/<seed_sha256>/seed.json`** and never touch `/persist` until `confirm` commits.

**Complete production boot verification sequence (`loam-init` in `loam.boot=<boot_id>` mode, `R3-16`):**
1. Mount `/dev/vdb` (`ext4`, R/W) at `/mnt/persist`, acquire `BoundedFlock` on `authorized.lock`, read and strictly validate `authorized.json`, asserting `authorized.host == embedded_expect.host` and `authorized.target == embedded_expect.target`.
2. Resolve `target_seed_sha256` and `boot_selection` strictly for the requested `loam.boot=<loam_boot>`:
   - If `pending_trial` is `Some(t)` AND `t.boot_id == loam_boot`: **durably consume `pending_trial`** by clearing `pending_trial = null` and incrementing `revision` via `write_atomic_durable` (`fsync` + `renameat` + dir `fsync`) **BEFORE** mounting products or calling `switch_root`; select `target_seed_sha256 = t.seed_sha256`, `boot_selection = "pending_trial"`, `consumed_trial_id = Some(t.trial_id)`.
   - Else look up `deployments[loam_boot]` (missing key fails closed!): select `current_confirmed` (`boot_selection = "confirmed"`), or `previous_confirmed`/`pinned_fallback` ONLY when explicit `loam.fallback=previous|pinned` is set on cmdline (`boot_selection = "fallback_previous" | "fallback_pinned"`).
3. Read `/mnt/persist/var/lib/loam/seeds/<target_seed_sha256>.json`.
4. Call `loam_core::seed::verify_seed(&seed_bytes, &target_seed_sha256, &embedded_pubkey, &embedded_expect, Some(&epoch_policy))` verifying: exact `sha256(bytes) == target_seed_sha256`, canonical RFC 8785, Ed25519 signature against embedded initrd pubkey, independent embedded `host` and `target`, `seed.policy_epoch >= authorized.min_policy_epoch`, and `apps.requires_base == base.abi_id`.
5. **Enforce `compute_boot_id(&seed)? == loam_boot` (`CANON.md` §3):** reject any validly signed Seed mapped under an incorrect `boot_id` deployment key in `authorized.json`!
6. Open `/mnt/store/repo` (`/dev/vda`, R/O `ext4 -O verity`), assert `repo.require_verity()`, set `IntegrityPolicy::Explicit(VerityState::Enabled)`, mount `base`, `apps`, and `config` read-only with `verity=require`.
7. Authenticate `state.digest` from verified `config` and enforce unconditional boot-time `I7` (§3.3) before `switch_root`.

**Live candidate admission & epoch ratchet (`loam-switch`, `I11`):**
- **Hard floor:** Rejects any Seed with `seed.policy_epoch < authorized.min_policy_epoch` unconditionally (`exit 3`, even with `--allow-downgrade`).
- **Retired-Seed replay:** Any Seed rotated out of `{current_confirmed, previous_confirmed, pinned_fallback}` across all deployments is added to `retired_seeds`. A Seed in `retired_seeds` absent from the active deployment's retained set is **REJECTED (`exit 3`) even at the same `policy_epoch`** (`A -> B -> C -> replay A`), unless explicitly re-authorized by operator action moving it out of `retired_seeds` into `pinned_fallback`.
- **Authorized rollback:** A Seed in the active deployment's `{previous_confirmed, pinned_fallback}` with `policy_epoch >= min_policy_epoch` is admissible (requiring `--allow-downgrade` if `cand.policy_epoch < running.policy_epoch`).
- **New candidate:** A validly signed Seed not in `retired_seeds` with `cand.policy_epoch >= running.policy_epoch` (or `--allow-downgrade` while still `>= min_policy_epoch`) is admissible.
- **Global epoch floor ratchet on `confirm`:** Under `switch.lock` -> `authorized.lock`, `confirm` writes `<cand_seed_sha256>.json` to `/persist/var/lib/loam/seeds/`, rotates `previous_confirmed = old current_confirmed` and `current_confirmed = cand_seed_sha256`, records `confirmed_tx = Some({ tx_id, kernel_boot_id })`, appends any evicted old `previous_confirmed` (unreferenced elsewhere) to `retired_seeds`, increments `revision`, and ratchets `min_policy_epoch` up to `min(policy_epoch of every retained Seed across ALL deployments[*].{current,previous,pinned} AND pending_trial)` (never lowering `min_policy_epoch`, and never stranding any retained fallback or pending trial).

### 3.3 Authenticated `I7` State Contracts & Schema Markers (Unconditional Boot + Live)

1. **Authentication:** Because `SeedManifest.products.state` carries only `digest`, every caller (`loam-init` and `loam-switch`) loads `accounts.json` and `state-contracts.json` from verified `composefs` `config` mounts for the running Seed, candidate Seed, and every retained fallback Seed in `authorized.json`, recomputes `sha256(jcs({ "accounts": accounts_str, "state_contracts": contracts_str }))` (identical to `crates/loam/src/render.rs`), and fails closed if any recomputed digest differs from that Seed's signed `products.state.digest`.
2. **Observed on-disk schema markers:** Stored at `/persist/var/lib/loam/state-schemas.json` (`{ "format": 1, "schemas": { "<path>": <u32> } }`, canonical JSON, written via `write_atomic_durable`):
   - Entry `v` present -> `existing_schemas[path] = v` (`v ∈ cand.reads` required).
   - Absent and persistent directory absent/empty -> uninitialized (allowed when `cand.reads` is non-empty).
   - Absent and persistent directory **non-empty** (unknown existing schema) -> `check_state_contract_transition` conservatively requires `cand.reads` to cover `prev.reads ∪ prev.may_write` (and rejects unversioned existing data absent from `prev`).
3. **Unconditional boot-time `I7` enforcement (`loam-init` in `loam.boot=` mode):**
   - On **EVERY** production boot (confirmed, fallback, AND `pending_trial`), `loam-init` authenticates the booted Seed's `state.digest`, reads `/mnt/persist/var/lib/loam/state-schemas.json`, and enforces forward safety (`existing_schema ∈ booted.reads` for all observed persistent data) **BEFORE `switch_root`**.
   - On `pending_trial` or cross-deployment boot relative to retained entries in `authorized.json`, `loam-init` additionally mounts and authenticates every retained confirmed/fallback deployment's `config` from `/mnt/store/repo` and enforces full rollback & ownership safety (`cand.may_write ⊆ retained.reads`) **BEFORE `switch_root`**.

### 3.4 Production `loam.boot=` vs. M1 `loam.seed=`, Symlink `current`, Pre-PID-1 Masks & `/run/loam/trust`

- **Mutual exclusion:** Specifying both `loam.boot=` and `loam.seed=` on kernel cmdline is rejected.
- **Unified immutable generation layout (both modes):** `loam-init` materializes `/run/loam/generations/<booted_seed_sha256>/{apps,config,seed.json}` (`0755` dir, symlinks to `/opt/loam/{apps,configs}/<digest>`, `0444` verified `seed.json`) and creates `/run/loam/current` as a **symlink** (`-> /run/loam/generations/<booted_seed_sha256>`) from boot so live `renameat` flips always succeed.
- **Pre-PID-1 boot-critical vendor masks:** Before `switch_root`, `loam-init` creates `/dev/null` symlinks in `/run/systemd/system/` (ephemeral tmpfs, NOT wiped by systemd generators and NOT in `/etc/systemd/system/`) for the exact boot-critical vendor masks (`systemd-sysusers.service`, `systemd-firstboot.service`, `serial-getty@ttyS0.service`, `getty@tty1.service`) and records this exact list in `boot-context.json` (`boot_critical_masks`), guaranteeing `systemd-sysusers.service` can NEVER mutate `/etc/{passwd,group}` even if `loam-generator` fails at boot.
- **Read-only trust anchor & boot context:** `loam-init` writes `/run/loam/trust/{pubkey.ed25519, expect.json, boot-context.json}` (`0444`), then bind-mounts `/run/loam/trust` onto itself with `MS_BIND` followed by `MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`.
  - `BootContext` records `schema: 1`, `boot_mode: "boot" | "seed"`, `boot_selection: "confirmed" | "pending_trial" | "fallback_previous" | "fallback_pinned" | "direct_seed"`, `boot_id`, `kernel_boot_id` (`/proc/sys/kernel/random/boot_id`), `booted_seed_sha256`, `base_erofs_verity_digest`, `base_abi_id`, `boot_critical_digest`, `state_digest`, `store_repo_path: "/run/loam/store/repo"`, `persist_root: Option<"/persist">`, `consumed_trial_id: Option<String>`, `boot_critical_masks: Vec<String>`.
- **`STATX_MNT_ID_UNIQUE` mount registry seeded at boot:** `loam-init` queries `statx(..., STATX_MNT_ID_UNIQUE)` (non-reusable 64-bit mount ID supported natively on Linux 6.18; fails closed if unavailable) for `/sysroot/usr`, `/sysroot/opt/loam/apps/<hex>`, and `/sysroot/opt/loam/configs/<hex>`, writing `/run/loam/mounts.json` (`{ kernel_boot_id, mounts: { path -> { kind, erofs_verity_digest, mnt_id_unique } } }`).
- **Exact `switch_root` move ordering preserved:**
  1. Move `/mnt/store -> /run/loam/store` (`MS_RDONLY`) BEFORE moving `/run -> /sysroot/run` (preserving M1's exact ordering so `/run` never hides `/sysroot/run/loam/store`).
  2. In `loam.boot=` mode, move `/mnt/persist -> /sysroot/persist` (R/W, outside `/run`).
  3. Project boot-critical `/etc` (including retained PAM closure, §4.1) and initial live-managed `/etc` symlinks via `loam_core::etc_reconcile` (seeding `/run/loam/etc-state/managed-etc.json` with verified inode identities).
  4. Move `/dev`, `/proc`, `/sys`, `/run` -> `/sysroot/{dev,proc,sys,run}` (carrying read-only `/run/loam/trust`, `/run/loam/store`, `/run/loam/mounts.json`, `/run/loam/current`, and `/run/systemd/system` pre-PID-1 masks atomically into `/sysroot`).
  5. `switch_root /sysroot /sbin/init` -> PID 1 invokes `/usr/lib/systemd/system-generators/loam-generator`, and `multi-user.target` requires `loam-boot-verify.service`.

---

## 4. Trusted `base` Binaries, Reviewed PAM Closure, Cache Key & Reserved Units

### 4.1 Unified Deterministic `base` Build & Reviewed PAM Closure

`loam-agent` uses **one shared** base-assembly & trusted-binary installation routine across both cold (`compose.rs`) and warm (`rpc_daemon.rs`) builder paths:
1. Run `finalize_arch_base` FIRST over the pure Arch `pacman` rootfs:
   - Enforce `fixtures/vendor-units.lock.toml` over `/usr/lib/systemd/system` (`I3`) and verify `/usr/local/lib/systemd/system` and `/usr/local/lib/systemd/system-generators` are absent/empty.
   - Assert **zero** Arch package provides any unit matching the reserved recovery prefixes (`loam-revert`, `loam-switch-activate`, `loam-boot-settle`, `loam-boot-verify`), `/usr/bin/loam-switch`, or `/usr/lib/systemd/system-generators/loam-generator`.
   - Emit `/usr/share/loam/vendor-units-names.json` (sorted set of all reviewed vendor unit & alias names from `vendor-units.lock.toml`, reviewed `[generator_allowlist]` entries for `early`/`normal`/`late`, and reviewed `[allowed_vendor_edges]` target/service allowlist for `I3` candidate-to-vendor edge checks).
   - **Retained vendor PAM closure (boot-critical):** Validate and retain `/etc/pam.d/` and `/etc/security/` (from locked `pambase` + `systemd` + `pam`: regular files only, zero symlinks escaping `/etc/{pam.d,security}`, normalized modes, hashed into `finalize` summary) under `usr/share/loam/vendor-etc/{pam.d,security}` and project them at boot in `loam-init` so unprivileged `user@UID.service` (`PAMName=systemd-user` -> `include system-login`) works natively.
2. Compile `loam-switch` and `loam-generator` inside the target Arch base chroot (`--release --locked --frozen --offline`, `CARGO_INCREMENTAL=0`, deterministic `--remap-path-prefix`, counting every `cargo` invocation accurately in `cargo_invocations`), and verify both binaries with `loam-agent`'s ELF architecture / `DT_NEEDED` / symbol-version ABI check against target `base`.
3. Install deterministically into `base/usr` (normalized `0755`/`0644`, `uid=0`/`gid=0`, epoch-0 mtime) before `composefs` ingestion:
   - `/usr/bin/loam-switch`
   - `/usr/lib/systemd/system-generators/loam-generator`
   - `/usr/lib/systemd/system/loam-revert@.service`:
     ```ini
     [Unit]
     Description=Loam Dead-Man's-Switch Revert (%i)
     DefaultDependencies=no
     After=local-fs.target
     JobTimeoutSec=105s
     JobTimeoutAction=reboot-force
     FailureAction=reboot-force

     [Service]
     Type=oneshot
     ManagedOOMPreference=omit
     TimeoutStartSec=90s
     TimeoutStartFailureMode=kill
     TimeoutStopSec=10s
     TimeoutAbortSec=5s
     ExecStart=/usr/bin/loam-switch internal-revert --tx %i
     ```
     *(Note: `JobTimeoutSec=105s > TimeoutStartSec=90s`, so `JobTimeoutSec` never preempts normal revert execution or the independent escalation timer in `M2-E4(b)` while still bounding queued-job hangs.)*
   - `/usr/lib/systemd/system/loam-revert-escalate@.service`:
     ```ini
     [Unit]
     Description=Loam Revert Reboot Escalation (%i)
     DefaultDependencies=no
     JobTimeoutSec=20s
     JobTimeoutAction=reboot-force
     FailureAction=reboot-force

     [Service]
     Type=oneshot
     ManagedOOMPreference=omit
     TimeoutStartSec=15s
     TimeoutStartFailureMode=kill
     TimeoutStopSec=5s
     ExecStart=/usr/bin/loam-switch internal-escalate-reboot --tx %i
     ```
   - `/usr/lib/systemd/system/loam-boot-verify.service` **required** by `multi-user.target` via `/usr/lib/systemd/system/multi-user.target.requires/loam-boot-verify.service -> ../loam-boot-verify.service`:
     ```ini
     [Unit]
     Description=Loam Boot Generator & Unit Verification
     DefaultDependencies=no
     After=local-fs.target systemd-journald.service
     Before=multi-user.target

     [Service]
     Type=oneshot
     RemainAfterExit=yes
     ManagedOOMPreference=omit
     TimeoutStartSec=30s
     TimeoutStartFailureMode=kill
     ExecStart=/usr/bin/loam-switch internal-verify-boot
     ```
     On complete Stage B verification success, `internal-verify-boot` atomically publishes `/run/loam/boot-verify-result.json` via `write_atomic_durable` containing `{ "schema": 1, "ok": true, "kernel_boot_id": "<uuid>", "boot_id": "<boot_id>", "booted_seed_sha256": "<hex>" }` (`R3-15`); on any failure, it publishes `"ok": false` with reason and exits non-zero, cancelling `multi-user.target`.
4. **Complete `base` cache key & full workspace staging:**
   - `appliance.rs` extends its workspace staging list to include root `Cargo.toml`, `Cargo.lock`, and **all seven workspace members**: `crates/loam`, `crates/loam-core`, `crates/loam-init`, `crates/loam-agent`, `crates/m1-probe-svc`, `crates/loam-generator`, and `crates/loam-switch`.
   - `compute_base_cache_key` and `base_inputs_digest` hash: workspace root `Cargo.toml`, `Cargo.lock`, canonical source trees of `loam-core`/`loam-switch`/`loam-generator`, pinned `rustup_offline_fixture` version + component tarball SHA-256s (`rustc`, `cargo`, `rust-std`), normalized Cargo build flags, and the exact bytes of the static trusted base unit files (alongside all M1 Arch archive & vendor-unit inputs).
   - Config-only edits (`E2`) and `m1-probe-svc`-only edits (`E3`) leave `base` cache key unchanged (`0 pacman`, `0` base `cargo`).

### 4.2 Reserved Recovery Unit Classes, Vendor Namespace/Edges, Continuity & Path Protections (`I3`, `I5`, `I6`)

`loam-core::manifests` defines three explicit reserved classes and prefix guards (`loam-revert`, `loam-switch-activate`, `loam-boot-settle`, `loam-boot-verify`):

| Class | Units | Expected Provenance & Invariants |
|---|---|---|
| **Static trusted base templates & boot verifier** | `loam-revert@.service`, `loam-revert-escalate@.service`, `loam-boot-verify.service` | Verified via concrete instances (`loam-revert@<tx>.service`, `loam-revert-escalate@<tx>.service`, or non-started `loam-revert@bootcheck.service` / `loam-revert-escalate@bootcheck.service` at boot): `FragmentPath == /usr/lib/systemd/system/<template-or-unit>`, `DropInPaths == []`, expected expanded `ExecStart`, `ManagedOOMPreference=omit`, finite timeouts, `JobTimeoutAction`/`FailureAction == reboot-force` (on revert/escalate) |
| **Transient per-tx runtime units** | `loam-revert@<tx>.timer`, `loam-revert-escalate@<tx>.timer`, `loam-switch-activate@<tx>.service` | Either `LoadState == "not-found"` or `FragmentPath == /run/systemd/transient/<unit>` with `DropInPaths == []` and zero shadowing anywhere |
| **Reserved forbidden/future names** | `loam-boot-settle.service`, bare non-template `loam-revert.{service,timer}`, `loam-revert-escalate.{service,timer}`, `loam-switch-activate.service` | Strictly `LoadState == "not-found"` in M2; rejected from all candidates |

**Five-layer defense (compiler/linker, `loam-generator`, `loam-switch`, and `loam-boot-verify`):**
1. **Reserved recovery names & edges:** Reject any candidate unit, drop-in, alias, or mask matching any reserved prefix (`E_RESERVED_RECOVERY_UNIT`), AND reject any candidate dependency directive (`Before=`, `After=`, `Requires=`, `Requisite=`, `Wants=`, `PartOf=`, `BindsTo=`, `Conflicts=`, `WantedBy=`, `RequiredBy=`, `Alias=`) referencing any reserved prefix.
2. **Vendor namespace & indirect enablement protection (`I3`, `R3-11`):**
   - Reject any candidate managed unit name or alias colliding with any unit or alias in `vendor-units.lock.toml` / `/usr/share/loam/vendor-units-names.json` (only explicitly reviewed masks in `masks` may target vendor names).
   - Validate EVERY candidate-to-vendor activation/ordering edge (`Wants=`, `Requires=`, `Requisite=`, `BindsTo=`, `PartOf=`, `WantedBy=`, `RequiredBy=`) against an explicit reviewed `[allowed_vendor_edges]` allowlist in `vendor-units.lock.toml` (standard system targets + reviewed base services such as `multi-user.target`, `basic.target`, `local-fs.target`, `network.target`, `timers.target`, `sockets.target`, `paths.target`, `systemd-journald.service`, `dbus.service`), rejecting indirect enablement of disabled vendor services (e.g. `Wants=auditd.service`)!
3. **Transitive `never-restart-live` propagation protection (`R3-9`):**
   - Perform transitive dependency-propagation analysis over the full unit graph (resolving aliases and both forward & reverse edges of `PartOf=`, `BindsTo=`, `Requires=`, `Requisite=`, `Conflicts=`).
   - Compiler/linker rejects any configuration where a `restart-on-change` unit can directly or transitively propagate a `stop` or `restart` to a `never-restart-live` unit.
   - Live admission additionally evaluates transitive propagation across BOTH `prev` and `cand` manifests in both forward and reverse directions (and refuses live removal OR live `never-restart-live -> restart-on-change` policy change of any active protected worker with `exit 6` `TRIAL_BOOT_REQUIRED`).
4. **Strict path grammar & reserved runtime/control namespaces (`R3-10`):**
   - Reject any candidate `EtcFile` targeting `/etc/systemd/system*`, `/etc/systemd/system-generators*`, `/etc/systemd/system-preset*`, `/etc/systemd/system.conf*`, `/etc/systemd/logind.conf*`, or any boot-critical path — in M2, live-managed `/etc/systemd/` `EtcFile`s are allowlisted strictly to `/etc/systemd/user.conf.d/*.conf`.
   - **`RuntimeDirectory=` strict grammar:** single relative token matching `^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)?$` — explicitly rejecting whitespace (multiple entries), `:` (systemd `dir:symlink` destination syntax!), `%` (specifiers), `$`, leading `/`, `.`, `..`, and any top-level component in `{loam, systemd, dbus, udev, lock, log, user, credentials}`.
   - **`ListenStream=` / `PathExists=` / `socket` strict grammar:** canonical normalized absolute path strictly matching `^/run/[a-z0-9][a-z0-9._-]*(/[a-z0-9A-Za-z._-]+)+$` — explicitly rejecting `/var/run*` (preventing `/var/run -> ../run` symlink bypass!), `..`, `.`, `//`, `%`, `$`, whitespace, and any path under `/run/{loam,systemd,dbus,udev,user,credentials}`, `/etc`, `/persist`, `/usr`, or `/opt`.
5. **Full higher-priority, hierarchical drop-in & generator directory scan:** Scan `/etc/systemd/system.control`, `/run/systemd/system.control`, `/run/systemd/transient`, `/run/systemd/generator.early`, `/run/systemd/generator.late`, `/etc/systemd/system`, `/etc/systemd/system.attached`, `/run/systemd/system` (allowing ONLY `boot_context.boot_critical_masks` `/dev/null` symlinks!), `/run/systemd/system.attached`, `/etc/systemd/system-generators`, `/run/systemd/system-generators`, `/usr/local/lib/systemd/system-generators`, `/usr/local/lib/systemd/system` — rejecting any rogue unit, alias, hierarchical drop-in (`service.d`, `timer.d`, `loam-.service.d`, `loam-.timer.d`, `loam-revert@.service.d`, etc.), or competing generator.

---

## 5. Systemd Generator (`loam-generator`) & Manifest-Tracked `/etc` Reconciler

### 5.1 Canonical Config Manifests Inside `config` EROFS

Rendered deterministically by `crates/loam/src/render.rs` (zero `/opt/loam/apps/<digest>` literals, zero secret markers):

1. **`units-manifest.json`** (`schema: 1`, single authoritative unit manifest consumed by `loam-generator`, `loam-switch`, Tier 2, and Tier 3 — replacing M1's separate `app-service.json`):
   - `units`: sorted list of typed `ManagedUnitEntry` (`name`, `kind`: `service|socket|timer|path|target`, `description`, `service_type`: `simple|oneshot`, `restart_policy`: `restart-on-change|never-restart-live`, `inert: bool`, `exec`: `UnitExec::AppRef | Static`, `exec_stop`, `user`, `runtime_directory`, `environment`, `timeout_stop_secs`, `timeout_abort_secs`, `timeout_start_secs`, `remain_after_exit`, `wanted_by`, `required_by`, `after`, `before`, `wants`, `requires`, `requisite`, `part_of`, `binds_to`, `conflicts`, `socket_listen_stream`, `timer_on_calendar`, `timer_on_active_sec`, `timer_persistent`, `path_exists`, `activation_sources`, `aliases`).
   - `masks`: sorted list of disabled vendor unit names (`systemd-sysusers.service`, `systemd-firstboot.service`, `serial-getty@ttyS0.service`, `getty@tty1.service`).
2. **`etc-manifest.json`** (`schema: 1`):
   - `entries`: sorted map `etc_rel_path -> { config_rel_path, mode, sha256 }` for all live-managed `/etc` files (`loam/boot.json`, `loam/runners.json`, `loam/deploy.json`, `loam/health.d/*`, `systemd/user.conf.d/*`, and declared non-boot-critical `EtcFile`s). Excludes `/run/loam/etc-state/*` and `/etc/.loam-etc-trash/*` from its own checksum list.

### 5.2 `loam-generator`, Private Preflight & Post-Reload Effective Verification

Invoked by PID 1 as `loam-generator <normal-dir> <early-dir> <late-dir>` (and by `loam-switch` preflight with `LOAM_GEN_TARGET=<cand-gen-dir>` into a private `0700` temp dir):
1. Resolves and pins the target generation directory once (`LOAM_GEN_TARGET` or `realpath("/run/loam/current")` opened via `O_DIRECTORY` fd).
2. Reads `<gen>/seed.json`, `<gen>/config/units-manifest.json`, and `/usr/share/loam/vendor-units-names.json`; enforces all §4.2 rules (reserved names/edges, vendor namespace + `[allowed_vendor_edges]`, `never-restart-live` propagation, strict runtime/socket path grammar).
3. Resolves every `UnitExec::AppRef` via `AppRef::resolve_on_mounted_root` against `<gen>/apps` and `seed.products.apps.entries` (`I12`), and renders exact unit text via shared `loam_core::manifests::render_resolved_units`.
4. Emits every non-inert unit file, explicit `<target>.wants/<unit> -> ../<unit>` and `<target>.requires/<unit> -> ../<unit>` symlink, alias symlink, and vendor mask (`<mask> -> /dev/null`) strictly inside `<normal-dir>`.
5. Writes `<normal-dir>/.loam-generator-complete.json` **LAST** (`{ schema: 1, generation_dir, seed_sha256, config_verity_digest, apps_verity_digest, files: { rel_path -> sha256 }, symlinks: { rel_path -> target } }`).

**Two explicitly separated verification stages:**
- **Stage A — Private candidate preflight (BEFORE publication, NO D-Bus queries for candidate units):**
  1. Run `/usr/lib/systemd/system-generators/loam-generator` against `<cand-gen-dir>` into a private `0700` temp dir `(normal, early, late)`.
  2. Require **exact 1-to-1 equality** between `normal` and `expected_loam_tree ∪ { ".loam-generator-complete.json" }`, and empty `early` & `late` dirs.
  3. Run full §4.2 directory scan and verify live D-Bus provenance of concrete trusted recovery instances (`loam-revert@<tx>.service`, `loam-revert-escalate@<tx>.service`).
- **Stage B — Post-reload & boot effective verification (AFTER `Manager.Reload()`, AND in `loam-boot-verify.service`, `R3-12`):**
  1. Parse `/run/systemd/generator/.loam-generator-complete.json` and assert exact match on `seed_sha256`, `config_verity_digest`, `apps_verity_digest`.
  2. Walk ALL THREE shared generator output directories (`/run/systemd/generator.early`, `/run/systemd/generator`, `/run/systemd/generator.late`):
     - In `/run/systemd/generator`: require every entry in `expected_loam_tree` with exact SHA-256 / `readlink` target, explicitly account for `.loam-generator-complete.json`, permit ONLY reviewed entries in `/usr/share/loam/vendor-units-names.json` `[generator_allowlist.normal]` (e.g. `systemd-getty-generator`'s `getty.target.wants/serial-getty@ttyS0.service -> /usr/lib/systemd/system/serial-getty@.service`), and reject ANY unexpected file/symlink!
     - In `/run/systemd/generator.early` and `/run/systemd/generator.late`: permit ONLY reviewed entries in `[generator_allowlist.{early,late}]` (empty in M2), rejecting ANY unreviewed file, drop-in, or `.wants`/`.requires` symlink!
  3. Run full §4.2 higher-priority/drop-in/generator directory scan.
  4. Query systemd D-Bus (`Manager.LoadUnit`) for **every** non-inert managed unit (active OR inactive), every mask, and concrete trusted base recovery instances (`loam-revert@<tx|bootcheck>.service`, `loam-revert-escalate@<tx|bootcheck>.service`, `loam-boot-verify.service`):
     - **Common unit checks:** `LoadState == "loaded"`, `FragmentPath == "/run/systemd/generator/<name>"`, `DropInPaths == []`, `Names == {name} ∪ aliases`, and loaded dependency properties (`After`, `Before`, `Wants`, `Requires`, `Requisite`, `PartOf`, `BindsTo`, `Conflicts`) **equal** `declared_edges ∪ documented_systemd_implicit_defaults(unit_kind, DefaultDependencies)` (rejecting BOTH missing declared edges AND unexpected arbitrary additional edges outside systemd's documented defaults, `R3-12`!); every declared `WantedBy`/`RequiredBy` target includes `<name>` in its `Wants`/`Requires`.
     - **Per-unit-kind checks:**
       - `.service`: `Type`, `ExecStart` (exact executable path + argv), `TimeoutStopUSec`, `TimeoutAbortUSec`, `TimeoutStartUSec`, `RemainAfterExit`, `User`, plus explicit `TimeoutStopSec=`/`TimeoutAbortSec=` lines present in the generated fragment.
       - `.socket`: `Listen` exact stream path, `Triggers` includes target service.
       - `.timer`: `Unit` equals target service, `Persistent`, `TimersCalendar`/`TimersMonotonic` matching declaration.
       - `.path`: `Paths` exact `PathExists` path, `Unit` equals target service.
       - `.target`: exact expected `Wants`/`Requires`/`After`/`Before`.
     - **Masks:** `LoadState == "masked"`.
     - **Trusted base recovery instances:** `FragmentPath == "/usr/lib/systemd/system/loam-revert@.service"` (and `loam-revert-escalate@.service`), `DropInPaths == []`, expanded `ExecStart` args match `--tx <tx|bootcheck>`, `ManagedOOMPreference == "omit"`, `FailureAction == "reboot-force"`, `JobTimeoutAction == "reboot-force"`, expected timeouts.

### 5.3 Journaled, Inode-Verifiable, Race-Free `/etc` Reconciler (`loam-core::etc_reconcile`, `R3-5`, `R3-6`, `R3-7`)

State directory `/run/loam/etc-state/` (`0700`, independent of `/run/loam/current`) plus same-filesystem root-owned staging dir `/etc/.loam-etc-trash/` (`0700`, excluded from managed manifests):
- `managed-etc.json` — authoritative inventory of currently owned `/etc` relative paths -> `{ target_symlink, config_sha256, st_dev, st_ino, generation_seed }`.
- `tx-<tx_id>/{prev-manifest.json, cand-manifest.json, ops.json}` — immutable manifests + durable per-operation intent/inode/completion journal persisted via `write_atomic_durable` **during `Preparing` BEFORE `/run/loam/current` is flipped**.

**Core invariants:**
1. **Stable links are NEVER rewritten:** When `prev` and `cand` map `/etc/<rel>` to the same `/run/loam/current/config/<config_rel>`, **zero filesystem ops** run on `/etc/<rel>`. Only genuine `Add(target)`, `Remove(old_target, old_inode)`, and `Remap(old_target, old_inode, new_target)` execute.
2. **Inode-bound ownership (zero ambient adoption):** Ownership requires exact membership in `managed-etc.json` (or `tx-<tx_id>/ops.json` during replay) **AND** matching `(st_dev, st_ino)` + exact `readlink`!
3. **Pinned `O_NOFOLLOW` parent walk:** Every operation opens `/etc` and walks components with `openat(fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)`, rejecting symlinked parent dirs or escapes.
4. **Deterministic trash slots & exact crash-idempotent mutation protocol (`R3-5`, `R3-6`):**
   - Each op `i` in `ops.json` uses two deterministic slots inside `0700` `/etc/.loam-etc-trash/`: `stage-<tx_id>-<i>` (for newly created symlinks) and `disp-<tx_id>-<i>` (for displaced existing entries), recording `{ rel, op, stage_inode: Option<(st_dev, st_ino)>, status: Pending | Applied }`.
   - **`Add(target)` (inode-verifiable staged install — defeats identical-target unmanaged collision!):**
     1. If `stage_inode` is `None`: create symlink at `trash/stage-<tx_id>-<i>` (`symlinkat(target, ...)`), `lstat` its exact `(st_dev, st_ino)`, and durably record `stage_inode = Some((st_dev, st_ino))` in `ops.json` BEFORE moving it into `/etc`!
     2. Install atomically via **`renameat2(trash_fd, stage_name, parent_fd, name, RENAME_NOREPLACE)`**.
     3. `Ok(())` -> mark `Applied`!
     4. `EEXIST` -> inspect `lstat` + `readlinkat` at `/etc/<rel>`:
        - If `(st_dev, st_ino) == stage_inode` AND `readlink == target` -> this exact staged symlink already landed before a crash! Mark `Applied`!
        - Otherwise (even if an unmanaged symlink has the identical target string!) -> unlink `trash/stage-...` and fail with **`E_UNMANAGED_ETC_COLLISION`**!
   - **`Remove(old_target, old_inode)` (displace-validate-restore):**
     1. First check deterministic `trash/disp-<tx_id>-<i>`: if absent, displace `/etc/<rel>` -> `trash/disp-<tx_id>-<i>` via `renameat2(..., RENAME_NOREPLACE)` (if `/etc/<rel>` is `ENOENT` during replay and `trash/disp-...` is absent -> already removed, mark `Applied`!).
     2. Validate `trash/disp-<tx_id>-<i>` inside `0700` trash:
        - If symlink matching `old_target` AND `old_inode` -> `unlinkat(trash_fd, disp_name, 0)` + prune empty managed-only parent dirs + mark `Applied`!
        - If NOT matching (unmanaged entry raced in!) -> atomically restore `renameat2(trash_fd, disp_name, parent_fd, name, RENAME_NOREPLACE)` and fail with **`E_UNMANAGED_ETC_COLLISION`** (never stranding unmanaged content in trash!).
   - **`Remap(old_target, old_inode, new_target)`:**
     1. Stage `new_target` in `trash/stage-<tx_id>-<i>` and durably record `stage_inode` (if not already staged).
     2. Check `trash/disp-<tx_id>-<i>`: if absent and `/etc/<rel>` is not already `stage_inode`, displace `/etc/<rel>` -> `trash/disp-...` via `RENAME_NOREPLACE`.
     3. Validate `trash/disp-...` matches `(old_target, old_inode)` (restoring via `RENAME_NOREPLACE` and unlinking `trash/stage-...` on mismatch!).
     4. Move `trash/stage-...` -> `/etc/<rel>` via `RENAME_NOREPLACE` (restoring `trash/disp-...` on collision/error!).
     5. Unlink `trash/disp-...` and mark `Applied`!
5. **Directional replay on `Reverting` (`target = prev-manifest.json`, `R3-5`, `R3-6`):**
   - For every op `i` in `ops.json`, inspect **BOTH** `/etc/<rel>` AND deterministic trash slots (`trash/disp-<tx_id>-<i>`, `trash/stage-<tx_id>-<i>`):
     - If `trash/disp-...` exists and does NOT match our owned `(old_target, old_inode)` -> restore it unconditionally to `/etc/<rel>` and fail closed!
     - Reverse of `Add`: remove `/etc/<rel>` ONLY if its `(st_dev, st_ino)` matches `op.stage_inode` (an unmanaged symlink with identical target has a different inode and is NEVER deleted!); unlink any leftover `trash/stage-...`.
     - Reverse of `Remove`: if `trash/disp-...` holds our owned `prev` symlink, restore it atomically via `RENAME_NOREPLACE`; else if `/etc/<rel>` is `ENOENT`, recreate `prev` symlink via staged `RENAME_NOREPLACE` and record its new inode; if `/etc/<rel>` already matches `(old_target, old_inode)`, clean!
     - Reverse of `Remap`: if `/etc/<rel>` matches `op.stage_inode`, displace-remove it (or if absent after mid-remap crash, proceed directly); then restore `trash/disp-...` via `RENAME_NOREPLACE` (or recreate `prev` if `trash/disp-...` was already unlinked); unlink any leftover `trash/stage-...`!
6. **Mandatory directional inventory commit (`R3-7`):** BOTH successful forward (`Reconciling`) AND successful reverse (`Reverting`) reconciliation atomically replace `/run/loam/etc-state/managed-etc.json` via `write_atomic_durable` (recording verified `(target_symlink, config_sha256, st_dev, st_ino, generation_seed)` for every owned entry!). Recovery around an interrupted inventory commit re-derives and commits `managed-etc.json` from the converged target manifest and verified live inodes.

---

## 6. Dead-Man's-Switch Live Switch State Machine, Fencing & Reconciliation

### 6.1 CLI Surface & Exit Codes

```bash
loam-switch switch <seed.json> [--window <secs>] [--allow-downgrade] [--json]
loam-switch confirm --tx <tx-id> [--json]
loam-switch abort [--tx <tx-id>] [--json]
loam-switch status [--json]
```

Internal entrypoints (invoked only by trusted systemd units):
`internal-activate --tx <tx-id>`, `internal-activation-stopped --tx <tx-id>`, `internal-revert --tx <tx-id>`, `internal-escalate-reboot --tx <tx-id>`, `internal-verify-boot`.

Deterministic exit codes:
- `0`: success (`no-deploy`, `pending-confirmation`, `confirmed`, `reverted`, `status`)
- `1`: generic operational/D-Bus error (or reboot escalation already in progress)
- `3`: `DOWNGRADE_OR_REPLAY` (below `min_policy_epoch`, downgrade without `--allow-downgrade`, or same-epoch retired-Seed replay)
- `4`: `PENDING` (overlapping active transaction refused, or `--tx` mismatch)
- `5`: `ACTIVATION` (activation failed or timed out; revert triggered)
- `6`: `TRIAL_BOOT_REQUIRED` (`boot_id` changed, or live removal / policy flip / transitive stop propagation affecting an active `never-restart-live` worker)
- `7`: `MIGRATION_REQUIRED` (`I7` state contract violation)
- `8`: `REJECTED` (`I12` ABI mismatch on same `boot_id`, signature/verity/mount-provenance failure, unsettled-trial/fallback/failed-boot-verify refusal, `authorized.revision` drift at confirm, generator/etc preflight refusal)

### 6.2 Shared Classification Order, Evidence-Only `no-deploy` & Lock Ordering

**Shared classification order (`plan`, `build`, AND live `loam-switch`):**
1. Host/target binding match (`exit 8`)
2. Candidate internal compatibility: `cand.apps.requires_base == cand.base.abi_id` (`exit 8`)
3. `I7` state-contract transition across running + every retained fallback + observed `state-schemas.json` (`exit 7`, `MIGRATION_REQUIRED`)
4. `boot_id` equality (includes `base`, kernel, initrd, `microcode_sha256`, `cmdline_policy`, `boot_critical_digest`, `state.digest`): mismatch -> `exit 6` (`TRIAL_BOOT_REQUIRED`)
5. Running ABI equality (`cand.apps.requires_base == boot_context.base_abi_id`): mismatch -> `exit 8` (`REJECTED`)
6. `I11` admission/downgrade/retired-Seed replay check (`exit 3`)
7. **Deployment-relevant equality** (`{ format, target, host, products.{base, apps, config, state} }` equal, checked ONLY after verifying zero active pending tx!):
   - `cand.policy_epoch == running.policy_epoch` (evidence-only / docs-only edit) -> **`no-deploy` (`exit 0`)**.
   - `cand.policy_epoch > running.policy_epoch` -> policy-only `live` update (zero unit restarts; commits new Seed & policy epoch on confirm).
   - Otherwise -> check transitive `never-restart-live` continuity across both manifests (`exit 6` on violation), else `live`.

**Global lock order (never inverted):**
`switch.lock` (`/run/loam/tx/switch.lock`) -> `authorized.lock` (`/persist/var/lib/loam/deployments/authorized.lock`).
Separate non-overlapping staging lock: `stage.lock` (`/run/loam/stage.lock`, acquired strictly OUTSIDE `switch.lock` and `authorized.lock`).
`switch.lock` and `authorized.lock` guard **ONLY short, bounded, non-blocking state transitions** — NEVER held across systemd job waits, `daemon-reload`, fencing loops, or retirement drains.

### 6.3 State Machine, Single Monotonic Origin, Lock-Independent Terminal Markers & Single Commit Point

```text
Preparing -> Arming -> Armed -> Published -> Reconciling -> PendingConfirmation -> Confirmed (authorized.json)
    │          │         │          │             │                  │
    ▼          ▼         └──────────┴──────┬──────┴─────────┬────────┘
Retiring -> AbortedPrePublish              │ (fail/abort/   │
                                           │  timeout/kill) │
                                           ▼                │
                                        Fencing ────────────┘ (cgroup populated=0 verified)
                                           │        │
                              (fence fail) │        │ (fenced cleanly)
                                           ▼        ▼
                                  RebootEscalation  Reverting -> PreviousConfirmed
                                                       │ (revert error/hang)
                                                       └──> RebootEscalation
```

**Active-transaction exclusion set:** `{ Preparing, Arming, Retiring, Armed, Published, Reconciling, PendingConfirmation, Fencing, Reverting, RebootEscalation }`.
**Lock-independent terminal markers (`R3-1`):** Before releasing locks when ANY transaction enters `Confirmed`, `PreviousConfirmed`, or `AbortedPrePublish`, write `/run/loam/tx/done/<tx_id>.json` (`{ tx_id, kernel_boot_id, terminal_state }`) via `write_atomic_durable`! Once `state.state == RebootEscalation`, NO subsequent transition may overwrite `RebootEscalation`.

**Exact end-to-end protocol:**
1. **Snapshot & lock-free immutable staging (outside `switch.lock`):**
   - Allocate fresh random 128-bit `tx_id` FIRST and pin `/run/loam/gc-roots/tx-<tx_id>`.
   - Read `/run/loam/trust/{pubkey.ed25519, expect.json, boot-context.json}` and `/run/loam/boot-verify-result.json`: require `boot_mode == "boot"`, `boot_selection == "confirmed"`, and `boot_verify.ok == true && boot_verify.kernel_boot_id == live_boot && boot_verify.boot_id == boot_context.boot_id && boot_verify.booted_seed_sha256 == boot_context.booted_seed_sha256` (`exit 8` otherwise, `R3-15`).
   - Verify candidate `seed.json` (`I11` signature, canonical JCS, host/target, `cand.apps.requires_base == cand.base.abi_id`).
   - Briefly take `authorized.lock` to snapshot `(revision_0, retained_seed_sha256s)`, release `authorized.lock`.
   - Under `stage.lock` (outside transaction locks):
     - Mount candidate `apps` + `config` AND every retained fallback's `config` from `/run/loam/store/repo` (`repo.require_verity()` + `Explicit(Enabled)`), validating every reused mount against `/run/loam/mounts.json` **`STATX_MNT_ID_UNIQUE`** + `/proc/self/mountinfo` (`ro`, `verity=require`, zero stacked mounts) and rejecting any unknown/substituted mount (`exit 8`).
     - Authenticate `state.digest` for running, candidate, and every retained fallback Seed into memory.
     - Publish immutable `/run/loam/generations/<cand_seed_sha256>/`: if already present, verify exact `{apps, config, seed.json}` contents, targets, and `STATX_MNT_ID_UNIQUE` mount identities before reusing; if absent, stage into `.tmp-<seed>-<rand>`, `fsync`, and publish via `renameat2(..., RENAME_NOREPLACE)`.
   - Run **Stage A private candidate preflight** (§5.2) on `<cand-gen-dir>` into a private `0700` temp dir.
2. **Serialized admission, bounded `Retiring` takeover & `Preparing` (under `switch.lock` -> `authorized.lock`, `R3-2`, `R3-4`):**
   - Reconcile `state.json` against `authorized.json` ONLY for `state.tx_id` when `state.kernel_boot_id == live_boot && state.state != RebootEscalation` (if `authorized.deployments[boot_id].confirmed_tx == Some({ state.tx_id, live_boot })`, write `done/<tx>.json` + mark `Confirmed`, stop timers outside lock).
   - **Idempotent takeover of abandoned pre-publication states (`R3-2`):** If `state.state ∈ {Preparing, Arming, Retiring}` and its active actor (`owner_pid`/`owner_start_time_ticks` for `Preparing|Arming`, or `retirer_pid`/`retirer_start_time_ticks` for `Retiring`) is dead OR exceeded its `15s` bound: claim/refresh `state -> Retiring` with our `(retirer_pid, retirer_start_time_ticks, retiring_started_mono_ms)` under `switch.lock`, release locks, idempotently stop/drain `loam-revert@<old_tx>.timer` + `loam-revert-escalate@<old_tx>.timer` + `loam-switch-activate@<old_tx>.service` + clean GC root & `/etc` tx dir **outside locks**, reacquire `switch.lock`, verify `state.tx_id == old_tx && state.state == Retiring`, write `done/<old_tx>.json` (`AbortedPrePublish`), and transition `state -> AbortedPrePublish`!
   - If ANY transaction in the exclusion set remains active for this `kernel_boot_id`, remove temp GC root and return `PENDING` (`exit 4`) IMMEDIATELY (before `no-deploy`!).
   - If `authorized.revision != revision_0`, release locks and re-snapshot/re-stage (bounded `max 3` retries).
   - Verify `authorized.pending_trial.is_none()` and `running_seed_sha256 == authorized.deployments[boot_id].current_confirmed` (`exit 8` otherwise).
   - Run full classification (§6.2) including `I7` and transitive `never-restart-live` checks (`R3-9`). On `no-deploy`, remove temp GC root and exit `0`.
   - Run `/etc` ownership preflight AND §4.2 higher-priority/drop-in/generator scan against locked state.
   - Persist immutable `/run/loam/etc-state/tx-<tx_id>/{prev-manifest.json, cand-manifest.json, ops.json}` via `write_atomic_durable`.
   - **Consistent window bounds & single monotonic origin (`R3-4`):**
     - Supported `window_secs ∈ 20..=3600` (default `600s`; reject `< 20` or `> 3600`).
     - `activation_budget_secs = (window_secs * 3) / 4` (always `>= 15s` and leaves `>= 5s` margin before `window_secs`!).
     - `revert_budget_secs = min(60, max(10, window_secs - activation_budget_secs))` (always `>= 10s`).
     - Capture single origin `t0_mono_ms = monotonic_now_ms()`:
       - `activation_deadline_mono_ms = t0_mono_ms + activation_budget_secs * 1000`
       - `revert_deadline_mono_ms = t0_mono_ms + window_secs * 1000`
       - `escalation_deadline_mono_ms = t0_mono_ms + (window_secs + revert_budget_secs) * 1000`
   - Write `state.json` (`Preparing` -> `Arming`) with `tx_id`, `kernel_boot_id`, `authorized_revision`, `owner_pid`, `owner_start_time_ticks`, all three absolute monotonic deadlines, `prev_seed_sha256`, `cand_seed_sha256`, `expected_cgroup`, `pre_activation_running_jobs: None`, `intended_actions`, `affected_units`, `submitted_jobs: []`. Release locks.
3. **Arming both timers BEFORE publication (`Arming -> Armed`, D-Bus waits outside lock, `R3-4`):**
   - Subscribe to `JobRemoved` BEFORE calling `StartTransientUnit`.
   - Immediately before submitting `loam-revert-escalate@<tx_id>.timer`: compute `rem_esc_usec = (escalation_deadline_mono_ms - monotonic_now_ms()) * 1000`; require `rem_esc_usec >= 15s`; start transient timer (`TimersMonotonic: [("OnActiveSec", rem_esc_usec)]`, `AccuracyUSec: 1_000_000`, `RemainAfterElapse: true`), wait for job `"done"`, verify `LoadState == "loaded"`, `ActiveState == "active"`, `SubState == "waiting"`, `Unit == "loam-revert-escalate@<tx_id>.service"`, and `|observed_esc - escalation_deadline| <= 2s`.
   - Immediately before submitting `loam-revert@<tx_id>.timer`: compute `rem_rev_usec = (revert_deadline_mono_ms - monotonic_now_ms()) * 1000`; require `rem_rev_usec >= 10s`; start transient timer (`TimersMonotonic: [("OnActiveSec", rem_rev_usec)]`, `AccuracyUSec: 1_000_000`, `RemainAfterElapse: true`), wait for job `"done"`, verify `LoadState == "loaded"`, `ActiveState == "active"`, `SubState == "waiting"`, `Unit == "loam-revert@<tx_id>.service"`, `|observed_rev - revert_deadline| <= 2s`, and `observed_rev + 5s <= observed_esc`.
   - Verify concrete trusted recovery instances `loam-revert@<tx_id>.service` and `loam-revert-escalate@<tx_id>.service` via `LoadUnit` (§5.2).
   - Reacquire `switch.lock` -> `authorized.lock`: assert `state.tx_id == tx_id && state.state == Arming && authorized.revision == state.authorized_revision` (if retired while stalled, release locks, stop timers just created, exit `1`!). Write `state.json = Armed`; release locks.
   - **Immediately before submitting `loam-switch-activate@<tx_id>.service`** (AFTER releasing locks!): recompute `rem_act_usec = (activation_deadline_mono_ms - monotonic_now_ms()) * 1000`; require `rem_act_usec >= 5s` AND `now_usec + rem_act_usec + 4s <= observed_rev` (if exhausted, trigger revert immediately via `StartUnit("loam-revert@<tx_id>.service", "replace")` instead of publishing late!).
   - Start transient `loam-switch-activate@<tx_id>.service` (`Type = "oneshot"`, `ManagedOOMPreference = "omit"`, `KillMode = "control-group"`, `TimeoutStartUSec = rem_act_usec`, `TimeoutStartFailureMode = "kill"`, `TimeoutStopUSec = 3_000_000`, `TimeoutAbortUSec = 3_000_000`, `ExecStart`/`ExecStopPost` as `a(sasb)`).
   - Wait on `loam-switch-activate@<tx_id>.service` completion; return `0` if `PendingConfirmation`, else `5` (`ACTIVATION`).
4. **Shared convergence pipeline (`internal-activate` for `prev -> cand`, `internal-revert` for `cand -> prev`, `R3-4`, `R3-8`):**
   - `internal-activate` checks `monotonic_now_ms() < state.activation_deadline_mono_ms` at entry and before each phase (failing fast instead of executing past its absolute budget!), takes `held::begin` snapshot of pre-existing running `start` jobs `(job_id, unit, kind, invocation_id)`, then under `switch.lock`: asserts `state.kernel_boot_id == live_boot && state.tx_id == tx_id && state.state == Armed`, records observed `ControlGroup` AND **persists `pre_activation_running_jobs` in `state.json`** (`R3-8`), transitions `state -> Published -> Reconciling`, releases `switch.lock`.
   - Execute the **one shared convergence order**:
     1. **Load snapshot & manifests:** Forward uses the persisted `pre_activation_running_jobs` just captured; **Revert reuses `state.pre_activation_running_jobs` directly (NEVER calling `held::begin` fresh, `R3-8`!)**. Load resolved `from` and `to` unit manifests.
     2. **Pre-reload quiesce (`whole(true)` barrier):**
        - In `Reverting`: query live `Manager.ListJobs`, cancel (`Manager.CancelJob`) every waiting job whose `id ∈ submitted_jobs` OR whose `unit ∈ affected_units / candidate-only` (excluding `pre_activation_running_jobs` with unchanged `InvocationID`), **AND explicitly `StopUnit` (+ bounded wait / `KillUnit` fallback) any already-executing candidate-only job/unit** (since `CancelJob` does not abort running jobs, `R3-8`!) verifying `ActiveState ∈ {inactive, failed}` AND zero jobs before flipping back!
        - Stop removed activation sources (`.socket`, `.timer`, `.path` in `from \ to`; delete `/var/lib/systemd/timers/stamp-<name>` only when a `Persistent=true` timer unit is removed); stop removed non-protected services (`from \ to`, while their old `ExecStop=` definitions are still loaded) and verify `ActiveState ∈ {inactive, failed}`.
     3. **Flip & `/etc`:** Under `switch.lock`, verify `state.tx_id == tx_id` still owns this phase (`Reconciling` or `Reverting`, never overwriting `RebootEscalation`) and atomically flip `/run/loam/current` via temp symlink + `renameat` to `to` generation dir; release `switch.lock`. Execute directional race-free `/etc` reconciliation (§5.3) including mandatory `managed-etc.json` commit (`R3-7`).
     4. **Reload & verify:** Call `Manager.Reload()`; execute **Stage B post-reload disk-tree (`early`/`normal`/`late`) + collision + per-unit-kind D-Bus verification** (§5.2) for `to`.
     5. **Post-reload converge (`whole(false)` with `held`):** Diff resolved `from` vs `to` unit digests (including resolved `AppRef` paths); exclude `never-restart-live` units and vendor infinite oneshots in BOTH directions; persist `intended_actions` before submission, associate returned `(job_id, unit, kind)` in `submitted_jobs`, start/restart changed/added units via D-Bus using strict recursive `held` waiting (bounded by `activation_deadline_mono_ms` in forward mode); run crash-safe `user_reexec` for active `user@UID.service` managers.
   - `internal-activate` finishes (under `switch.lock`): verify `state.tx_id == tx_id && state.state == Reconciling`; transition `state -> PendingConfirmation`; release `switch.lock`.
5. **`internal-activation-stopped --tx <tx_id>` (`ExecStopPost`):**
   - Check `/run/loam/tx/done/<tx_id>.json` first; then under `switch.lock` -> `authorized.lock`: gate FIRST on `state.kernel_boot_id == live_boot && state.tx_id == tx_id`; if `state.state == RebootEscalation` or terminal, exit `0`; reconcile `authorized.json` for `tx_id`; if `state.state ∈ {Armed, Published, Reconciling}`, transition `state -> Fencing`, release locks, and trigger `StartUnit("loam-revert@<tx_id>.service", "replace")` immediately!
6. **Confirm (`loam-switch confirm --tx <tx_id>`):**
   - Acquire `switch.lock` -> `authorized.lock`.
   - Validate: `boot_mode == "boot"`, `boot_selection == "confirmed"`, `authorized.pending_trial.is_none()`, `authorized.revision == state.authorized_revision` (else `exit 8` without mutating!), `state.tx_id == tx_id`, `state.kernel_boot_id == live_boot`, `monotonic_now_ms() < state.revert_deadline_mono_ms`, `state.state == PendingConfirmation`, `realpath("/run/loam/current") == cand_generation_dir`, `authorized.deployments[boot_id].current_confirmed == state.prev_seed_sha256`, and `loam-revert@<tx_id>.service` is NOT `activating`/`active`.
   - **Single authoritative commit:** write verified `<cand_seed_sha256>.json` to `/persist/var/lib/loam/seeds/` (`write_atomic_durable`), then atomically replace `authorized.json` (`current_confirmed = cand`, `previous_confirmed = prev`, `confirmed_tx = { tx_id, kernel_boot_id }`, `retired_seeds` & `min_policy_epoch` updated, `revision += 1`) via `write_atomic_durable`.
   - Write `/run/loam/tx/done/<tx_id>.json` (`Confirmed`) and update `state.json -> Confirmed`; release `authorized.lock` and `switch.lock`.
   - Stop `loam-revert@<tx_id>.timer` and `loam-revert-escalate@<tx_id>.timer`; clean old superseded GC pin.
7. **Per-state `abort` table (`R3-3`) & `internal-revert --tx <tx_id>`:**
   - **`loam-switch abort [--tx <tx_id>]`** acquires `switch.lock` -> `authorized.lock`, verifies `state.kernel_boot_id == live_boot` and optional `--tx` matches `state.tx_id` (checking `done/<tx_id>.json` first: if already `Confirmed | PreviousConfirmed | AbortedPrePublish`, return `0` terminal no-op!; if no matching tx, return `exit 4`):
     - `Confirmed` (or `authorized.json` committed for `state.tx_id`): write `done/<tx>.json`, update `state -> Confirmed`, return `0` (no revert!).
     - `PreviousConfirmed | AbortedPrePublish`: terminal no-op -> return `0` without mutating `state.json` or invoking revert!
     - `Preparing | Arming | Retiring`: claim `Retiring`, release locks, drain timers/units/GC root outside locks, reacquire `switch.lock`, write `done/<tx>.json` + `AbortedPrePublish`, return `0`!
     - `Armed | Published | Reconciling | PendingConfirmation`: transition `state -> Fencing`, release locks, synchronously start & wait for `loam-revert@<tx>.service`!
     - `Fencing | Reverting`: **idempotent recovery join** — leave `state` untouched, release locks, ensure `loam-revert@<tx>.service` is started/awaited to completion!
     - `RebootEscalation`: leave `RebootEscalation` untouched, return `exit 1`!
   - **`internal-revert --tx <tx_id>`:**
     - Check `/run/loam/tx/done/<tx_id>.json` first (exit `0` if already terminal!).
     - Connects via system bus with mid-call disconnect reconnect & `/run/systemd/private` p2p fallback (§6.4).
     - Under `switch.lock` -> `authorized.lock`:
       1. Gate FIRST on `state.kernel_boot_id == live_boot && state.tx_id == tx_id`; if mismatched or `state.state == RebootEscalation`, exit `0` harmlessly!
       2. If `state.state ∈ {Preparing, Arming, Retiring}` (unpublished!): run lock-safe retirement to `AbortedPrePublish` + `done/<tx>.json`, exit `0` WITHOUT rebooting!
       3. Reconcile `authorized.json` ONLY for `tx_id`: if `confirmed_tx == Some({ tx_id, live_boot })`, write `done/<tx>.json` + `Confirmed`, release locks, stop timers, exit `0`!
       4. Otherwise transition `state -> Fencing`, release locks.
     - **Recursive cgroup v2 writer fencing (`I5`):**
       - Stop (`2s`) then `KillUnit("all", SIGKILL)` `loam-switch-activate@<tx_id>.service` (treating `NoSuchUnit` as absent).
       - Poll up to `fence_timeout_secs` (default `min(10s, revert_budget_secs / 3)`) until ALL hold:
         1. Zero jobs for `loam-switch-activate@<tx_id>.service` in `Manager.ListJobs`.
         2. Unit is either **loaded with `ActiveState ∈ {"inactive", "failed"}`** OR **absent (`LoadState == "not-found"` / `NoSuchUnit`)**.
         3. Independently recorded cgroup `/sys/fs/cgroup<expected_cgroup>` is absent (`ENOENT`) **OR** `cgroup.events` reads `populated 0` AND `cgroup.procs` is empty!
       - Any timeout or ambiguous read -> claim `RebootEscalation` under `switch.lock` -> invoke `internal-escalate-reboot --tx <tx_id>` immediately!
     - **Replay revert (`Fencing -> Reverting -> PreviousConfirmed`):**
       - Under `switch.lock`: verify `state.tx_id == tx_id && state.state != RebootEscalation`; transition `state -> Reverting`; release lock.
       - Run shared convergence pipeline (`cand -> prev`, §6.3 step 4); verify zero pending candidate jobs and every candidate-only unit is `inactive`/`failed`.
       - Under `switch.lock`: verify `state.tx_id == tx_id && state.state == Reverting` (never overwriting `RebootEscalation`!); write `/run/loam/tx/done/<tx_id>.json` (`PreviousConfirmed`) and transition `state -> PreviousConfirmed`; release lock; stop `loam-revert@<tx_id>.timer` and `loam-revert-escalate@<tx_id>.timer`.
     - Any revert failure -> claim `RebootEscalation` under `switch.lock` -> invoke `internal-escalate-reboot --tx <tx_id>`.
8. **`internal-escalate-reboot --tx <tx_id>` (`R3-1`):**
   - **Step 1 (Lock-independent terminal & boot check):** Read `/run/loam/tx/done/<tx_id>.json` directly (no lock required!). If present with `kernel_boot_id == live_boot` -> `tx_id` is already terminal (`Confirmed | PreviousConfirmed | AbortedPrePublish`); exit `0` WITHOUT rebooting!
   - **Step 2 (Bounded lock claim):** Attempt bounded (`2s`) acquisition of `switch.lock` -> `authorized.lock`:
     - **If locks acquired:**
       - Gate FIRST on `state.kernel_boot_id == live_boot && state.tx_id == tx_id`! If `state.tx_id != tx_id` (superseded by a newer tx!) or wrong `kernel_boot_id` -> exit `0` WITHOUT rebooting!
       - If `state.state ∈ {Preparing, Arming, Retiring}` -> unpublished! Retire cleanly to `AbortedPrePublish` + `done/<tx>.json` and exit `0` WITHOUT rebooting!
       - If `state.state ∈ {Confirmed, PreviousConfirmed, AbortedPrePublish}` OR `authorized.deployments[boot_id].confirmed_tx == Some({ tx_id, live_boot })` -> ensure `done/<tx>.json` written and exit `0` WITHOUT rebooting!
       - Otherwise: **atomically claim `state.state = RebootEscalation`** via `write_atomic_durable` BEFORE releasing locks (prohibiting any concurrent revert/confirm from overwriting `RebootEscalation` or admitting a new tx during reboot prep!).
     - **If lock acquisition times out (`2s`):** Perform lock-free read of atomically-replaced `/run/loam/tx/state.json` and `/persist/var/lib/loam/deployments/authorized.json`:
       - If `done/<tx_id>.json` now exists, OR `authorized.deployments[boot_id].confirmed_tx == Some({ tx_id, live_boot })`, OR lock-free `state.json` parses cleanly and shows `state.kernel_boot_id != live_boot || state.tx_id != tx_id` (a newer tx B holds the lock!) or unpublished/terminal state -> exit `0` WITHOUT rebooting!
       - ONLY if lock-free `state.json` shows `state.kernel_boot_id == live_boot && state.tx_id == tx_id` in a published/in-flight state (or is unreadable/corrupted while `done/<tx_id>.json` is absent) -> proceed to reboot!
   - **Step 3 (Bounded reboot execution):** Write bounded (`1s`) append-only escalation trace entry, run bounded (`2s`) best-effort `sync()` on a helper thread, invoke `Manager.Reboot()` (system bus or `/run/systemd/private` p2p, `2s` timeout), falling back directly to `rustix::system::reboot(RebootCommand::Restart)`. If the helper itself crashes or hangs, `loam-revert-escalate@.service`'s `FailureAction=reboot-force` / `TimeoutStartSec=15s` forces reboot independently.

### 6.4 Resilient D-Bus, Strict Recursive `held` & `O_PATH` `user_reexec` (`R3-13`)

- **Resilient D-Bus client (`loam-switch/src/dbus_systemd.rs`):**
  - Always calls `Manager.Subscribe()` and registers `JobRemoved` signal match BEFORE submitting any unit job; checks `ListJobs` once after submission to catch jobs that completed before entering the wait loop.
  - On mid-call disconnect / EOF / broken-pipe / `NoReply`: performs bounded reconnect (`max 3` attempts; system bus `1s`, then immediately `unix:path=/run/systemd/private` via `zbus` `p2p`), re-subscribes, and reconciles ambiguous in-flight job outcomes by inspecting live `ListJobs` + unit `ActiveState`/`SubState`/`InvocationID` rather than blindly re-issuing non-idempotent calls.
- **Strict recursive `held` predicate (`loam-switch/src/held.rs`):**
  - `held::begin` snapshots currently `running` `start` jobs with non-zero `Unit.InvocationID` (persisted in `state.json` as `pre_activation_running_jobs` and reused during revert).
  - Barrier phases (`whole(true)`) always wait whole.
  - Convergence phase (`whole(false)`) accepts `held` ONLY when:
    1. Every waited root job AND **every intermediate DFS vertex** visited via `GetBefore` satisfies `state == "waiting" && kind == "start"` (strictly excluding `stop`, `restart` stop-phase, or any non-`start` job at root OR intermediate depth),
    2. Every root and intermediate vertex has a non-empty `GetBefore` list, zero cycles, zero missing vertices, zero D-Bus errors,
    3. Every leaf terminates strictly in pre-activation `running` `start` jobs with unchanged `job.id`, `kind == "start"`, and unchanged non-zero `Unit.InvocationID`, AND
    4. A second `ListJobs` snapshot revalidates that every referenced terminal run is still running with unchanged `InvocationID` and no waited job changed state.
- **`O_PATH`-pinned, crash-safe `user_reexec` (`loam-switch/src/user_reexec.rs`, `R3-13`):**
  - Enumerates active `user@<uid>.service` managers, reading `MainPID`, `InvocationID`, `/proc/<pid>/exe`, and bounded (`1 MiB`) `/proc/<pid>/environ` (`XDG_CONFIG_HOME` / `HOME`).
  - Scans `user.conf` and `user.conf.d/*` across user dir + `["/etc/systemd", "/run/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd"]` (`MAX_ENTRIES = 4096`/dir, `MAX_BYTES = 1 MiB`/file, `MAX_TOTAL_BYTES = 8 MiB` aggregate):
    - Walks directories with `O_DIRECTORY | O_NOFOLLOW` and opens each candidate entry with **`O_PATH | O_NOFOLLOW | O_CLOEXEC`** FIRST (never invoking device `open()` handlers or blocking on FIFOs).
    - For managed symlinks recorded in `managed-etc.json`, hashes the target directly through the verified `/run/loam/current/config` generation descriptor.
    - For user-controlled symlinks, resolves bounded hops with `O_PATH | O_NOFOLLOW` and checks `fstat(opath_fd)`: non-regular targets (`S_ISCHR`, `S_ISBLK`, `S_ISFIFO`, `S_ISSOCK`, `S_ISDIR`) are described structurally and **NEVER opened with `O_RDONLY`**.
    - Only when `fstat(opath_fd)` proves `S_ISREG && st_size <= 1 MiB`: reopens `/proc/self/fd/<opath_fd>` with `O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, verifies `(st_dev, st_ino)` match + `S_ISREG`, reads bounded bytes, and hashes SHA-256.
  - Baseline at `/run/loam/user-reexec/<uid>` binds `(pid, invocation_id, exe, fingerprint)`.
  - **Explicit missing/invalidated baseline rule (`R3-13`):**
    - A missing or invalidated baseline (whether first observation after boot OR after an interrupted re-exec crash during forward switch or rollback!) **ALWAYS triggers `daemon-reexec`** — NEVER silently writes a fresh baseline without re-execing!
    - Before issuing `daemon-reexec`, **durably delete** `/run/loam/user-reexec/<uid>` (`unlink` + dir `fsync`).
    - Write the verified new baseline ONLY AFTER observing `/run/user/<uid>/systemd/private` inode rebound + manager ready, guaranteeing that an interrupted forward re-exec causes rollback to unconditionally re-exec the user manager back onto the previous configuration!

---

## 7. M1 Probe Alignment & Executable M2 Exit Criteria (`M2-E1`–`M2-E8`)

### 7.1 Clean M1 Probe Alignment

When `loam-generator` replaces direct `/etc/systemd/system/m1-probe.service` writes in Step 3:
- Remove `Wants=m1-probe.service` from `loam-tier3-probe.service` so M1 `E8` genuinely proves generator-driven `multi-user.target.wants/m1-probe.service` enablement rather than masking broken enablement.
- Update `crates/loam/src/tier3_probe.rs` to verify `FragmentPath == /run/systemd/generator/m1-probe.service` via `systemctl show`, **retain the explicit `TimeoutStopSec=` and `TimeoutAbortSec=` declaration checks against that generated fragment**, AND verify effective D-Bus `TimeoutStopUSec`/`TimeoutAbortUSec` properties.
- Update Tier 2 (`crates/loam-agent/src/tier2.rs`) to consume the authoritative `units-manifest.json` while preserving all M1 `E1`–`E8` cold-read and 3-product tamper anchors (`base`: `ld.so.cache`, `apps`: `m1-probe-svc`, `config`: `accounts.json`).

### 7.2 Executable M2 Exit Criteria (`M2-E1`–`M2-E8`)

All eight criteria run offline inside real KVM guests under `heavy -- loam test --tier m2 --json` with a real read-only `ext4 -O verity` store (`/dev/vda`) and a real persistent writable `/persist` ext4 disk (`/dev/vdb`) persisted across genuine Linux reboots.

| # | Criterion | Exact Verification & Assertions |
|---|---|---|
| **M2-E1** | **Live config & compatible `apps` switch + `confirm` persistence + `< 5s` activation + live worker continuity + evidence-only `no-deploy`.** | Boot via `loam.boot=<boot_id>` from `/persist/.../authorized.json` (Gen A), running `m1-probe.service` AND real long-running `never-restart-live` `m2-worker.service`. (a) Live-switch to Gen B (config-only: updated `m1-probe` message + live-managed `/etc/loam/custom.conf` + updated `m2-worker.service` description), assert activation **`< 5.0 s`** (report ms), `m1-probe` serves new message, `/etc/loam/custom.conf` resolves to Gen B (and `managed-etc.json` records it!), and `m2-worker.service` keeps exact same `MainPID` AND `InvocationID`. Confirm (`--tx <tx>`). (b) Live-switch to Gen C (compatible `apps`-only: updated `m1-probe-svc` binary, bit-for-bit identical `config` & `base`), assert **`< 5.0 s`**, resolved-unit diff restarts `m1-probe.service` (`/proc/<pid>/exe` inside Gen C `/opt/loam/apps/<digest>/...`), `m2-worker.service` untouched, confirm. (c) Evidence-only edit (`host_git_rev`/`built_at` changed, identical products & epoch) returns `no-deploy` (`exit 0`) across `plan`, `build`, and `loam-switch`. (d) Genuine reboot with same `loam.boot=<boot_id>` -> changed `kernel_boot_id` and Gen C boots from durable `authorized.json`. |
| **M2-E2** | **Timeout, idempotent `--abort`, single-commit crash recovery, stale callbacks under held locks, `Retiring` crash takeover, hard-reboot ignore & single-use `pending_trial` (`I6`).** | (a) Switch to Gen B (`--window 20`), do NOT confirm -> `loam-revert@<tx>.timer` reverts cleanly to Gen A (`m2-worker` PID+InvocationID preserved). (b) Switch to Gen B (`--window 60`), `abort --tx <tx>` -> immediate revert; repeating `abort --tx <tx>` after `PreviousConfirmed` returns `0` terminal no-op without changing state (`R3-3`); wrong `--tx` abort returns `exit 4`. (c) Crash-point tests on BOTH sides of `authorized.json` commit (before rename -> timer reverts to A; after rename before `state.json` -> timer reconciles `authorized.json`, marks `Confirmed`, does NOT revert). (d) Delayed callbacks from confirmed tx A (`internal-revert --tx A`, `internal-activation-stopped --tx A`, AND `internal-escalate-reboot --tx A` **while tx B holds `switch.lock`**, `R3-1`) -> zero mutation to B, zero reboot! (e) Pre-pub crash tests: crash after submitting escalation timer, crash after submitting revert timer, crash during `Retiring` after timer drain before `AbortedPrePublish` (`R3-2`), and delayed owner resumption -> cleanly taken over and retired to `AbortedPrePublish`, zero reboot, zero publication. (f) Hard-reset during `PendingConfirmation` -> reboot boots Gen A. (g) Arm `pending_trial`, boot once -> `loam-init` consumes `pending_trial` before `switch_root`; live `loam-switch` refused (`exit 8`); hard-reset & re-boot same `loam.boot=<cand_boot_id>` -> `loam-init` refuses re-entry. |
| **M2-E3** | **Hung writer & hung participant killed at `3/4 * window`, fenced (`populated=0`), reverted within window & broker-loss recovery (`I5`).** | Compatible bounds (`--window 40`, `TimeoutStartUSec=30s` from `t0`, `TimeoutStartFailureMode=kill`, `TimeoutStopUSec=3s`, `fence_timeout=3s`, participant `TimeoutStopSec=2s`): **(a) Hung activation writer** (`internal-activate` ignores `SIGTERM`) -> killed at `~30s`, `ExecStopPost` triggers `loam-revert@<tx>.service`, cgroup `populated=0` proven, Gen A restored well before `40s`. **(b) Hung managed participant service** (candidate oneshot in its own cgroup runs `trap '' TERM; sleep 600` while Gen A service was stopped) -> killed at `~30s`, revert fences writer, stops hung candidate (`2s`), restores stopped Gen A service before `40s`. **(c) Overlapping switch** during pending/reconciling returns `exit 4` (`PENDING`) even for the already-published candidate. **(d) Conclusive broker-loss recovery without weakening verifier rules (`R3-14`):** stop `dbus.socket` AND `dbus-broker.service` cleanly (no forbidden masks in `/etc` or `/run`!) and kill `dbus-broker` mid-call during an outstanding post-verification convergence job -> Stage B verifier runs unmodified, `loam-revert@<tx>.service` reconnects over `/run/systemd/private` (`transport=systemd_private_p2p`), reverts to Gen A, and `dbus-broker.service` + `dbus.socket` remain `inactive` throughout! |
| **M2-E4** | **Fence failure, pre-lock stalled revert (independent escalation timer) & escalation-helper failure escalate to reboot (`I5`).** | Ordered durable trace `/persist/var/lib/loam/m2-e4-trace.jsonl` verified across genuine guest reboots (changed `kernel_boot_id`; rejects unrelated shutdowns/harness restarts): **(a) Fence failure:** activation cgroup stays populated past `fence_timeout` -> `fence_failed` -> `reboot_escalation(source="fence_failure")` -> reboot -> Gen A. **(b) Independent escalation timer wins:** `--window 20`, `revert_budget=10s` (`escalation_deadline = t0 + 30s`, strictly earlier than `loam-revert@.service`'s `TimeoutStartSec=90s` / `JobTimeoutSec=105s`); abort at `t0 + 2s` with fault-injected `120s` pre-lock stall in `internal-revert` -> at `t0 + 30s`, pre-armed `loam-revert-escalate@<tx>.timer` fires, claims `RebootEscalation`, logs `reboot_escalation(source="escalation_timer")`, and reboots -> Gen A (test fails if `escalation_timer` trace marker is missing). **(c) Escalation helper failure:** non-zero exit in `internal-escalate-reboot` -> `FailureAction=reboot-force` reboots -> Gen A. |
| **M2-E5** | **Strict recursive `Job.GetBefore` held-job reconciliation (`held`), persisted-snapshot recovery, unrecorded-job cancellation & transitive continuity guards.** | Start pre-existing long oneshot `m2-long-blocker.service` (`Before=m2-dependent.service`). (a) Live-switch updating `m1-probe.service` + `m2-dependent.service` -> `< 5s`, `m1-probe` updated, `m2-dependent` queued behind blocker and runs updated config upon release. (b) Live-switch adding candidate-only `m2-cand-only.service` (`After=m2-long-blocker.service`) AND an already-executing candidate oneshot; inject writer SIGKILL immediately after PID 1 accepts `StartUnit` BEFORE writer records `job_id`, revert using persisted `pre_activation_running_jobs` (`R3-8`), stop executing candidate work, then release `m2-long-blocker.service` -> assert `m2-cand-only.service` NEVER starts! (c) Negative control: newly-started hanging service (not running pre-switch) is NOT held and triggers timeout + revert. (d) Transitive `never-restart-live` guards (`R3-9`): test `PartOf=`, `BindsTo=`, `Requires=`, `Conflicts=`, reverse propagation, alias resolution, live removal, and live policy flip (`never-restart-live -> restart-on-change`) -> all rejected without disturbing `m2-worker.service`. Unit tests cover intermediate non-start DFS vertex, restart stop-phase, empty graph, cycles, missing vertices. |
| **M2-E6** | **PAM-backed `user@1001.service` & `O_PATH`-pinned, crash-safe `user_reexec` continuity.** | Pre-check: prove `user@1001.service` (`dev`, backed by retained `/etc/pam.d/` + `/etc/security/`) starts cleanly and `systemctl --user` / `systemd-run --user --wait true` succeeds. Establish initial baseline (first switch re-execs once), run continuous background `systemctl --user` / `systemd-run --user --wait true` loop across two live unit/config switches not touching `user.conf*` -> **0 `Connection refused`**, unchanged `/run/user/1001/systemd/private` inode. Next: (a) switch adding `/etc/systemd/user.conf.d/50-loam.conf` -> **exact 1 re-exec**; (b) edit **contents** of same `/etc/systemd/user.conf.d/50-loam.conf` -> **exact 1 re-exec**; (c) simulate crash after deleting baseline + re-exec before writing new baseline -> rollback observes absent baseline and unconditionally re-execs user manager back to previous config (`R3-13`); (d) drop FIFO + `/dev/zero` symlink + mid-scan replacement into `~dev/.config/systemd/user.conf.d/` -> `O_PATH` completes promptly with zero hang, zero device open, zero OOM. |
| **M2-E7** | **Generator (`early`/`normal`/`late`) & boot verification, vendor-namespace/edge & path guards, unit quiescing & inode-verifiable `/etc` reconciler (`I3`, `I4`, `I5`).** | (a) Compiler/linker + generator reject reserved names/drop-ins/aliases/masks, `Before=loam-revert@...` edges, vendor-unit shadowing (`dbus.service`/`basic.target`), indirect vendor enablement (`Wants=auditd.service`, `R3-11`), `/var/run/loam/...` sockets, `RuntimeDirectory=loam/tx`, `RuntimeDirectory=ok:loam/tx`, `RuntimeDirectory=ok loam/tx`, `RuntimeDirectory=%t/loam` (`R3-10`), and `/etc/systemd/system*` / `/etc/systemd/system-generators*` `EtcFile`s. (b) Live switch rejects rogue `/etc/systemd/system/m1-probe.service`, rogue `/run/systemd/generator.late` link (`R3-12`), hierarchical `loam-.service.d` drop-in, or rogue generator (`exit 8`). (c) Fault-injected partial generator output fails live switch AND causes `loam-boot-verify.service` to write `boot-verify-result.json { ok: false }` and block `multi-user.target` at boot while pre-PID-1 masks keep `/etc/{passwd,group}` untouched. (d) Adding `.socket` + `Persistent=true` `.timer` + `.path` + `.service` activates all; switching back quiesces sources first, deletes stale persistent timer stamp, stops service cleanly. (e) `/etc` reconciler refuses pre-existing unmanaged file, refuses intervening replacement after pre-check, **refuses deleting an unmanaged symlink with identical target (`R3-6`)**, restores displaced unmanaged entries from trash (`R3-5`), commits `managed-etc.json` on BOTH forward & reverse (`R3-7`), and converges cleanly after crashes injected between EVERY individual filesystem op in both directions! (f) `systemd-sysusers.service` reports `LoadState=masked`. |
| **M2-E8** | **Unconditional boot & live `I7`, `I12`, `boot_id`, `STATX_MNT_ID_UNIQUE` mount-provenance & `I11` rejections.** | (a) Live switch with incompatible `apps.requires_base` (same `boot_id`) -> `exit 8`. (b) Live switch changing `boot_critical_digest` or valid paired `base`+`apps` upgrade (`boot_id` changed) -> `exit 6` (`TRIAL_BOOT_REQUIRED`). (c) Live switch violating `I7` (rollback-unsafe `may_write` against retained fallback OR same-`boot_id` observed `state-schemas.json` violation) -> `exit 7` (`MIGRATION_REQUIRED`); unsafe confirmed boot AND unsafe `pending_trial` violating `I7` both rejected by `loam-init` BEFORE `switch_root`. (d) Boot test mapping a validly signed Seed under the wrong `boot_id` key in `authorized.json` -> rejected by `loam-init` before `switch_root` (`R3-16`). (e) Same-epoch retired-Seed replay (`A -> B -> C`, then live switch to retired `A`) AND `< min_policy_epoch` downgrade AND bad signature -> rejected (`exit 3` / `exit 8`). (f) Pre-existing substituted valid verity-enabled mount at candidate `/opt/loam/...` path (different `STATX_MNT_ID_UNIQUE`) -> rejected (`exit 8`). (g) `confirm` with wrong `--tx`, forged `kernel_boot_id`, expired monotonic deadline, OR mutated `authorized.revision` -> rejected without mutating `authorized.json`. |

---

## 8. Stepwise PR Execution Plan

Each step lands as its own focused, ready-for-review PR on `main`, reviewed by a second model (up to 3 rounds), passing full local checks + KVM suites + CI (`10/10`) before squash-merge:

| PR | Scope | Verification |
|---|---|---|
| **M2 Step 1 (PR #6)** | `docs/M2_SPEC.md` (this specification) | Adversarial spec review + CI house checks |
| **M2 Step 2** | `loam-core::{durable, boot_auth, manifests, state_contract}`, `BaseProduct` optional fields, shared classification order & evidence-only `no-deploy`, `loam-init` `loam.boot=<boot_id>` + `boot_id` check + unconditional boot-time `I7` + pre-PID-1 mandatory masks + read-only `/run/loam/trust` + `STATX_MNT_ID_UNIQUE` mount registry + symlink `current` + single-use `pending_trial` consumption | Unit tests + M1 regression + KVM `loam.boot=` boot, wrong-`boot_id`, consumed-trial, and boot-time `I7` negatives |
| **M2 Step 3** | `crates/loam-generator`, minimal `crates/loam-switch` (`internal-verify-boot` publishing `boot-verify-result.json`), `loam-core::etc_reconcile`, compiler/linker reserved-unit/edge/path + vendor-namespace/edge + transitive `never-restart-live` guards & `units-manifest.json`/`etc-manifest.json`, unified cold/warm `loam-agent` base build + reviewed PAM closure + full 7-crate workspace staging + complete base cache key + updated `seed.lock` `Cargo.lock` pin, M1 probe alignment | Unit tests + cache-invalidation tests + full M1 `E1`–`E8` regression driven by `loam-generator` & `loam-boot-verify.service` + `user@1001.service` PAM boot proof |
| **M2 Step 4** | Full `crates/loam-switch` (`switch`, `confirm`, `abort`, `status`, `internal-{activate,activation-stopped,revert,escalate-reboot}`, resilient `zbus`+`p2p`, strict recursive `held` + persisted snapshot, `O_PATH` `user_reexec`, serialized `STATX_MNT_ID_UNIQUE` staging + `verify`, recursive `cgroup.events` fencing + pre-armed escalation watchdog + lock-independent `done/<tx>.json` markers, shared `reconcile`) | Unit tests (`held`, `user_reexec`, `state`, `etc_reconcile`, `boot_auth`, `state_contract`) + live KVM switch/confirm/abort smoke |
| **M2 Step 5** | Full `loam test --tier m2` KVM fault-injection harness executing `M2-E1`–`M2-E8` + unified M1+M2 regression sign-off | Full `M2-E1`–`M2-E8` green + `E1`–`E8` green + CI green |
