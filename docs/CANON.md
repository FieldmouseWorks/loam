# Loam — Canon

Architecture specification for **loam**: a declarative, FHS-native host-seed compiler and deployment system for Linux machines.

Target class: single-repo, bare-metal Linux hosts (such as agent-operated workstations and servers) that require NixOS-grade host guarantees (declarative intent, cross-module static invariants, wipe-on-boot root, atomic dead-man's-switch deploy, trial boots, and reproducible VM rehearsals) without Nix's non-FHS binary tax (`patchelf` repair, `nix-ld` library allowlists), lazy evaluator overhead, slow whole-system activation, or distro release-upgrade cliffs.

---

## 1. Repository Seam & Boundaries

`loam` is a standalone, general-purpose host-seed OS engine with clean boundaries and zero circular dependencies:

| Repository | Owns alone | Never owns |
|---|---|---|
| **Machine repo** (e.g., `remi`) | Host TOML manifests (`hosts/<name>.toml`), `seed.lock`, `vendor-units.lock.toml`, `disk.toml`, `keys/`, `secrets/*.yaml`, ahead-of-channel `[[patch]]` records, host-local policy assertions, and hardware/network values | Generic compiler machinery, package format internals, or ledger implementation |
| **`loam`** (`FieldmouseWorks/loam`) | The Seed Compiler (`loam`), core typed host module SDK & linker, verified `composefs` builder/store, initrd verifier (`loam-init`), dead-man's-switch live activator (`loam switch` / `loam confirm`), GRUB trial-boot manager (`loam boot`), and `disk.toml` ZFS installer | Host-specific secrets, disk serials, personal data, agent-workstation opinionated apps, or PR provenance ledger |
| **Optional host toolkits** (e.g., `burrow`, `Conary`) | Higher-level operational services & CLIs (`heavy`, `gh-token`, `burrow-gate`, `burrow-browser`, `burrow-desktop`, `burrow-backup`, `burrow-health`, `burrow-robot`, `burrow-undo`, `conaryd`), consumed purely as pinned `apps` payloads and optional typed `loam` modules | OS image compilation, `composefs` storage, or host boot/activation machinery |

---

## 2. Canonical Target & Product Model

### Canonical Target

Initial supported target is canonical `x86_64-linux-gnu`:
- Arch Linux architecture: `x86_64`
- Rust target triple: `x86_64-unknown-linux-gnu`
- Linux kernel architecture: `x86_64`

### Three Independently Verified Products Inside One Signed Seed

Every build emits a canonical signed **Seed** manifest (`seed.json`) binding three independently verified `composefs` EROFS runtime products — sharing one `ext4 -O verity` backing-object repository — plus three supporting records:

| Product / Record | Contents | Identity & Verification | Activation Path |
|---|---|---|---|
| **`base`** | Pinned Arch Linux rolling FHS `/usr`, merged-usr links, systemd, glibc, `linux-lts` kernel, initrd (`loam-init`), microcode, firmware, builder-compiled OpenZFS kernel modules & userspace, trusted recovery activator | `erofs_verity_digest` (`fsverity-sha256:...`), `kernel_sha256`, `initrd_sha256`, `abi_id` | Staged + `loam boot` GRUB trial boot (never swapped live) |
| **`apps`** | Immutable first-party & fast-moving payloads (host tools, `conary`, `burrow-*`, patched `sccache`, Python helpers, pinned standalone FHS CLIs) mounted read-only under `/opt/loam/apps/<fsverity-digest>/` | `erofs_verity_digest` (`fsverity-sha256:...`) + `requires_base` (`base.abi_id`) binding | **Live** when ABI-compatible with running `base` (atomic generation flip + restart declared consumers) |
| **`config`** | Rendered managed `/etc` files, systemd units/drop-ins/enablement edges, `nftables.conf`, `boot.json`, health probes, managed host manifests, activation metadata, using symbolic `AppRef`s rather than embedded `apps` digests | `erofs_verity_digest` (`fsverity-sha256:...`) + `boot_critical_digest` (`sha256:...`) | **Live** when `boot_critical_digest` is unchanged and classification permits |
| **`state`** | Persistent directory contract (`/persist/*`), explicit fixed UIDs/GIDs, ZFS dataset expectations, backup classification, explicit `reads` and `may_write` schema sets | Canonical contract `sha256` | Validated pre-activation; rollback-unsafe schema transitions require migration |
| **`builder`** | Complete coherent builder root / locked package archive closure used to materialize `base` | Locked closure digest | Never mounted on production runtime |
| **`evidence`** | Host git revision, `seed.lock` digest, build timestamps, test/attestation records | Manifest metadata only | Provenance, promotion, and audit policy |

**Digest & ABI definitions:**
- `fsverity-sha256:<hex>` denotes a Linux `fs-verity` file digest (SHA-256 of the fs-verity descriptor containing the Merkle tree root over 4 KiB blocks, distinct from raw file-byte `sha256:<hex>`). Schema fields always carry their explicit algorithm prefix.
- `base.abi_id` is the SHA-256 of a canonical JSON record binding `target`, `base.erofs_verity_digest` (or explicitly normalized core ABI closure: dynamic loader, `glibc`, `libgcc`, `libstdc++`, and exported SONAME/symbol-version table of shared libraries in `base` — exact `base.erofs_verity_digest` + target in M1 for maximum conservatism).
- `AppRef(app, relpath)` paths are normalized and strictly confined inside the verified `apps` root; absolute paths, `..` traversal, and symlinks escaping the verified app root are rejected at link and materialization time.

### Four Distinct Determinism Properties

Do not conflate these properties; each is specified and tested independently:
1. **Host-provenance independence (`I1`):** Host git SHAs, commit messages, and build timestamps live strictly in `evidence` and never enter `base`, `apps`, `config`, or `state` digests.
2. **Deterministic rendering:** Given identical decoded manifest, locked inputs, and normalized metadata (modes, ownership, symlink targets, epoch-0 mtimes), `config` renders bit-for-bit identical trees and EROFS images.
3. **Cache reuse:** Unchanged products (`base`, `apps`, `config`) are reused without re-invoking their builders (`pacman` or `cargo`). Because `config` references apps symbolically via `AppRef(app, relpath)` — resolved against the verified `apps` mount at generation materialization — an app-only edit reuses **both** `base` and `config` bit-for-bit.
4. **Independent source-build reproducibility:** Not guaranteed for upstream or Rust compilers until empirically demonstrated (Non-Goal #11).

### Empirical Grounding (100-Commit `remi` Replay)

Replaying `remi`'s last 100 first-parent commits (`2026-11-28` to `2026-12-29`, 79 deployable) through the strict classifier showed:
- **3-product (`base` + `apps` + `config`):** `73.4%` live (`24.1%` config-only + `49.4%` apps), `26.6%` trial boot.
- **2-product (no separate `apps`):** only `24.1%` live (`75.9%` forced reboots).
- **Capability sprints** (e.g., Dec 18–29) push trial boots to `~47%`, driven primarily by system account/`/persist` additions and new OS packages/drivers.

Separating `apps` makes live deployment viable; frequent trial boots make fast, boring, verified `loam boot` settlement a first-class requirement.

---

## 3. Chain of Trust, Boot Selection & Signature Protocol

### Canonical Signing (`I11`)

- The signed Seed manifest is serialized canonically per **RFC 8785 (JSON Canonicalization Scheme)** excluding the `signature` object, prefixed with domain separator `loam/manifest/v1\0`, and signed with **Ed25519**.
- The **Seed digest** (`seed_sha256`) is the SHA-256 of the exact canonical serialized **signed** `seed.json` bytes.
- Verifiers reject duplicate JSON keys, unknown format versions, unknown fields, and unexpected algorithms.
- The signed payload binds: `target`, `host`, `policy_epoch`, `products.{base,apps,config,state}`, `apps.requires_base`, and `config.boot_critical_digest`.
- Private signing keys never enter builder guests, Seed artifacts, caches, or logs.

### Two Distinct Boot-Selection Identities (Resolving Live Confirm vs. GRUB)

A live `apps` or `config` update changes `seed_sha256` without updating GRUB. To avoid GRUB rejecting or losing confirmed live deployments on reboot, boot selection separates **boot deployment identity** from **Seed digest**:

1. **Boot deployment identity (`boot_id`):** SHA-256 over canonical `{ target, host, kernel_sha256, initrd_sha256, microcode_sha256, cmdline_policy, base.erofs_verity_digest, config.boot_critical_digest, state.digest }`. Any change to `boot_id` requires a `loam boot` GRUB trial boot. Note that two boot deployments sharing one `base` with different `boot_critical_digest` or `state` have distinct `boot_id`s.
2. **Production GRUB mode (M2–M3+):**
   - GRUB passes `loam.boot=<boot_id>` on the kernel command line.
   - `loam-init` embeds the trusted Ed25519 public key(s) and independent expected `host` and `target` (never the mutable Seed digest).
   - `loam-init` mounts `/persist` and reads the durable, root-owned **confirmed deployment record** at `/persist/var/lib/loam/deployments/authorized.json` (keyed by complete `boot_id`, updated via `fsync` + atomic rename under bounded flock).
   - That record specifies for each authorized `boot_id`: its confirmed `seed_sha256`, `min_policy_epoch`, and explicit authorized rollback set (`{ current_confirmed, previous_confirmed, pinned_fallback }`), plus an optional **single-use pending trial authorization** `{ boot_id, seed_sha256, trial_id }` armed by `loam boot trial` for a newly staged candidate's first trial boot.
   - For a pending trial boot, `loam-init` **durably consumes** the single-use trial authorization *before* `switch_root` while keeping the previous confirmed `boot_id` as the recovery default; only successful boot settlement promotes the candidate into the confirmed set (interruption before settlement falls back to the previous confirmed `boot_id` and cannot re-enter the consumed trial).
   - `loam-init` loads the corresponding `seed.json`, verifies its bytes match the authorized (or consumed-trial) `seed_sha256`, verifies the Ed25519 signature against the embedded public key, verifies `host` and `target` against its independent expectations, verifies `seed.boot_id == loam.boot`, verifies `seed.policy_epoch >= min_policy_epoch`, verifies `apps.requires_base == base.abi_id`, and mounts all three products with `composefs::repository::Repository::mount_digest` under `IntegrityPolicy::Explicit(VerityState::Enabled)` (read-only, no writable upper, `verity=require`).
3. **Direct-launch mode (M1 KVM & hermetic testing):**
   - The trusted KVM launcher verifies kernel/initrd hashes pre-launch, supplies `seed.json` on a dedicated read-only manifest device (separate from the detached read-only `seed-store.ext4`), and passes `loam.seed=<seed_sha256>` directly on the kernel command line (plus optional read-only authorization state `min_policy_epoch` / authorized rollback set for replay tests).
   - `loam-init` checks `sha256(seed.json) == loam.seed` first, then verifies the Ed25519 signature, independent embedded `host`/`target`, `policy_epoch`, `apps.requires_base`, and all three `composefs` mounts.

### Boot Threat Model & Authorized Rollback vs. Replay

- **Legacy BIOS GRUB + writable ESPs + root-owned `/persist` deployment record** (as on `remi`) form the host's trusted computing base (TCB): they protect against accidental corruption, bad switches, untrusted runtime store tampering, and replay of retired Seeds, **not** against an adversary with raw root write access to `/boot`, `/persist`, or BIOS firmware. Hardware-rooted boot verification (UEFI Secure Boot + UKI/TPM) is an optional future hardening layer, never falsely claimed under legacy BIOS.
- **Authorized rollback vs. replay:** Confirming a Seed advances the durable `boot_id`-keyed record and updates `min_policy_epoch` / the authorized rollback set. Any validly signed retired Seed outside the authorized set or with `policy_epoch < min_policy_epoch` is rejected unless explicitly re-authorized by the operator.

---

## 4. Two-Plane Compilation & Module System

```text
hosts/<name>.toml + seed.lock + vendor-units.lock.toml + host policy crate (optional)
                       │
            [1. Decode & SourceMap]
                       │
            [2. Typed Module Adapters -> Contribution]  (pure, parallel, Send + Sync)
                       │
            [3. Resolve Requirements & Artifacts]
              ┌────────┴────────────────┐
              │                         │
      Plane A: Arch Builder      Plane A2: Apps Builder
      (KVM appliance, pacman)    (isolated Cargo / FHS tarballs)
              │                         │
      base EROFS + boot +        apps EROFS + ABI check
      vendor /etc baseline              │
              │                         │
              └────────┬────────────────┘
                       │
            [4. Deterministic Linker]
              (capabilities, nftables, health, boot.json, /etc overlay)
                       │
            [5. Static & Post-Link Validate -> Render config EROFS -> Sign Seed]
```

### Plane A: Upstream FHS Base Builder (Arch Linux Rolling + `linux-lts`)

- **Why Arch rolling + `linux-lts`:** Eliminates distro major-release upgrade cliffs while keeping kernel/ZFS ABI stability via `linux-lts` (e.g., `6.18.71-2`, verified directly from `linux-lts-headers`: `CONFIG_EXT4_FS=y`, `CONFIG_FS_VERITY=y`, `CONFIG_VIRTIO_{BLK,PCI,CONSOLE}=y`, `CONFIG_EROFS_FS=m` with `CONFIG_EROFS_FS_BACKED_BY_FILE=y`, and `CONFIG_OVERLAY_FS=m` — native kernel `>= 6.15` `composefs` support with zero `pre-6.15` workaround). Updating the OS base advances one dated Arch Linux Archive pin (`https://archive.archlinux.org/repos/YYYY/MM/DD/`), builds in isolation, tests in KVM, and promotes via `loam boot trial` with instant GRUB rollback if a rolling bump regresses.
- **Arch bootstrap trust & archive locking (`seed.lock`):**
  - Dated Arch Archive repo databases (`core.db`, `extra.db`) are **unsigned** (`SigLevel = Required DatabaseOptional` in Arch's pacman config). Trust therefore anchors on **independent keyring and package PGP verification**, not database signatures.
  - **Lock refresh:** Bootstraps trust from independently reviewed Arch master keys / previously trusted `archlinux-keyring` and a signed/pinned builder image, verifies every resolved `.pkg.tar.zst` against its `.sig` using `SigLevel = TrustedOnly DatabaseOptional` (rejecting any unsigned or untrusted package), and records in `seed.lock`: snapshot date/URL, `db_sha256` per repo, locked `archlinux-keyring` version + SHA-256, and the complete sorted package closure (`repo`, `name`, `arch`, `version`, `filename`, `sha256`, `pgpsig_sha256`).
  - **Locked build (`--locked`):** Runs completely offline against local mirrored artifacts, verifying unsigned `.db` databases by locked SHA-256 and verifying every `.pkg.tar.zst` package by locked SHA-256 **and** PGP `.sig` against the locked `archlinux-keyring` with `TrustedOnly`.
- **Long-term archive storage:** Volatile scratch datasets (like `remi`'s pruned `/data/scratch`) are build caches only; production rebuildability requires mirroring locked artifacts to durable storage.
- **Kernel & OpenZFS (zero third-party binary repo lag):**
  - OpenZFS `2.4.5` (upstream `META` declares `Linux-Maximum: 7.3`, supports `dynamic_gang_header` + `block_cloning_endian`) is the **proposed baseline** for M3 qualification; actual pool-feature compatibility across **all enabled features capable of activation during ordinary writes** (verified across candidate, fallback, and rescue kernels *after candidate writes*) is the hard invariant (`I9`).
  - Rather than depending on third-party binary repos (`archzfs`), the isolated KVM builder compiles OpenZFS from a pinned, signature-verified upstream release tarball directly against locked `linux-lts-headers`, installs the resulting `zfs` userspace and kernel modules into `base`, builds the initrd, and boot-tests the exact tuple in KVM before promotion. Zero DKMS on production hosts.
- **Image finalization, `/etc` disposition & vendor baseline:**
  1. Bootstrap the locked closure inside the isolated builder (`pacman --root` against local verified mirror).
  2. Apply an explicit `/etc` disposition contract:
     - **Retained from finalized vendor `/etc`:** CA trust store (`/etc/ca-certificates/extracted` and `/etc/ssl` trust links), build-time `/etc/ld.so.cache` validated against `/usr`, and baseline system accounts merged cleanly with declared accounts.
     - **Materialized by `config`:** `/etc/machine-id` (explicitly populated before PID 1), `/etc/os-release -> ../usr/lib/os-release`, `nsswitch.conf`, `boot.json`, managed units/drop-ins/enablement links, and managed `/etc` configs.
     - **Stripped & rejected if residual:** `/etc/pacman.d/gnupg/` (local pacman trust keyring/private keys), `/var/cache/pacman/pkg`, generated SSH host private keys, random seeds, and undeclared vendor `/etc/systemd/system` links.
  3. Assert zero residual private keys, pacman gnupg trust material, or non-empty `/etc/machine-id` remain after finalization.
  4. Diff the **resulting boot filesystem**'s vendor systemd unit definitions, `.wants/`/`.requires/` enablement edges, masks, aliases, and reviewed mutations to existing units against versioned `vendor-units.lock.toml`. Any unreviewed addition or mutation fails compilation (never auto-blessed).
- **Account UID/GID isolation:** Arch's `shadow` (`SYS_UID_MAX = 999`) and `systemd-sysusers` dynamically allocate system IDs up to `999`. All host static service and CI accounts allocate in a non-overlapping reserved range (e.g., `2000–2999`; human `dev` at `1001:1001`), validated against the complete resulting `/etc/{passwd,group,shadow,gshadow}` database, with boot-time `systemd-sysusers` prevented from reassigning or clobbering declared identities.
- **Urgent CVE overrides (`[[patch]]`):** Declared in `seed.lock` with pinned upstream Arch `PKGBUILD` commit / source digest, patch file, and `remove_when` package version. The isolated builder runs `makepkg`, indexes the resulting `.pkg.tar.zst` into a local signed pacman repo (`repo-add`), and installs it via `pacman`. Shared system library patches produce a new `base` deployment.
- **Apps ABI verification (`I12`):** Every `apps` payload records `requires_base` (`base.abi_id`), includes `base.abi_id` in its build cache key, and is validated at build time for ELF architecture, dynamic interpreter, `DT_NEEDED` libraries, and symbol versions against the target `base` root. Incompatible payloads fail build/activation rather than boot-looping.

### Plane B: Typed Rust Modules + Pure TOML Host Manifests

- **Strict TOML manifests** (`#[serde(deny_unknown_fields)]`, versioned `schema = 1`, JSON Schema generated from Rust types) paired with a sidecar `SourceMap` so file/line spans survive decoding into every resource and diagnostic.
- **Static typed module registry:** Modules have distinct `Options` types and dispatch through a static registry of typed adapters (not `Vec<dyn Module>`), with `Send + Sync` bounds for parallel declaration. Purity is enforced by immutable `HostFacts`, zero ambient I/O inside `declare`, and automated declaration-order-independence tests.
- **Contribution + Linker model:** No module receives `&mut HostIr`. Each emits `Contribution { resources, provides, requires, policies }`.
  - Requirements declare explicit cardinality: `Cardinality::Singleton` (e.g., `TokenBroker`, `ToolRef::Git`) vs. `Cardinality::Collection` (e.g., `HealthProbe`, `BootBlocker`, `GateAction`, `FirewallRule`, `AgentTool`).
  - Resource IDs and output ordering are strictly canonical and independent of parallel completion order.
  - Single-owner resources reject duplicates with multi-span diagnostics naming both modules and source lines.
  - Overrides must name an existing resource ID and expected owner; missing targets fail compilation.
  - **No `mkForce`, no priority ladders, no implicit last-writer-wins, no lazy/recursive evaluation.**
- **Two-layer validation:**
  1. **Fast IR validation (10–100 ms):** Security assertions, fixed UID/GID uniqueness and non-overlap with vendor ranges, `sops` path containment, `/persist` coverage, effective positive finite `TimeoutStopSec`/`TimeoutAbortSec` and oneshot `TimeoutStartSec` bounds on managed activation participants, single `ToolRef::Git`, and **exact bijection** of canonical runner service IDs to `BootBlocker::RunnerWorker` entries.
  2. **Post-link effective-system validation:** Checks rendered units, drop-ins, aliases, masks, enablement links, and wrapper `PATH`s against the resulting boot filesystem and `vendor-units.lock.toml`. Rejects opaque files bypassing a policy owner.

---

## 5. Storage, Root Ownership Classes & Mount Topology

### Verified Backing Store (`I2`)

OpenZFS lacks Linux `fs-verity`. On ZFS-mirrored hosts:
- **Primary topology:** A mirrored ZFS volume (`rpool/local/seed-store`) formatted `ext4 -O verity` holds the `composefs-rs` object store and metadata images, preserving NVMe mirror redundancy without repartitioning existing disks.
- **Mandatory M3 stress test:** Benchmark and stress-test ZVOL + `ext4` writeback under memory pressure with `systemd-oomd` and the 8 GiB ARC cap. If ZVOL writeback stalls or double-caching degrades reliability, fresh installs may use a dedicated mirrored `mdraid1` `ext4 -O verity` partition instead.
- **Explicit integrity enforcement:** Verifiers assert `repo.require_verity()` (rejecting repositories with stripped verity metadata) **and** set `IntegrityPolicy::Explicit(VerityState::Enabled)` before calling `composefs::repository::Repository::mount_digest` with `verity=require`. Never silently downgrade verification.

### Four Root Ownership Classes

| Class | Contents | Owner / Activation |
|---|---|---|
| **1. Boot skeleton** | Real `/etc`, `/var`, `/run`, `/tmp`, `/opt`, merged-usr symlinks, mountpoints | `loam-init` on `rpool/local/root@blank` |
| **2. Boot-critical config** | `/etc/passwd`, `group`, `shadow`, `gshadow`, `nsswitch.conf`, `fstab`/`crypttab`, startup `systemd/system.conf`, early `udev`, loader config, retained CA trust + `ld.so.cache` (`/etc/os-release` stays standard relative symlink to `/usr/lib/os-release`). Hashed into `config.boot_critical_digest`. | **Trial boot** on any change |
| **3. Machine identity** | `/etc/machine-id` (populated before PID 1 so systemd first-boot preset semantics never fire unexpectedly), ZFS `host_id`, persistent SSH host keys | Established in `loam-init` from `/persist` before `switch_root` |
| **4. Live-managed config** | Opted-in service configs, units, drop-ins, `nftables.conf`, `sshd_config`, `sudoers`, `/etc/loam/*`, managed host configs | **Live** reconciliation when permitted |

### Boot Sequence & Topology

```text
NVMe A                           NVMe B
├─ p1 BIOS boot                  ├─ p1 BIOS boot
├─ p2 ESP (/boot)                ├─ p2 ESP (/boot-fallback)
└─ p3 ZFS ─────── mirror ────────┘ (rpool)
                   │
  ┌────────────────┼───────────────────────────────┐
  │                │                               │
local/root      local/seed-store                safe/* (sanoid + restic)
@blank (wiped)  ZVOL -> ext4 -O verity          ├─ persist (/persist)
  │                ├─ composefs metadata        ├─ home (/home)
  /                └─ verity backing objects    └─ data (/data)
local/{scratch,cache,sccache,...} (unsnapshotted volatile datasets)
reserved (20 GiB refreservation)
```

Initrd sequence (production):
1. Start hardware watchdog (e.g., `iTCO_wdt`), load NVMe + ZFS with ARC cap, import `rpool` by stable `host_id`.
2. Roll back only `rpool/local/root@blank`; construct boot skeleton.
3. Mount `/persist` and `seed-store` (`ext4 -O verity`), asserting `repo.require_verity()`.
4. Resolve `loam.boot=<boot_id>` via `/persist/var/lib/loam/deployments/authorized.json` (consuming single-use pending trial auth before boot when applicable), verify `seed.json` (`I11`), `policy_epoch`, `apps.requires_base`, and `state` contract.
5. Mount verified read-only `composefs` images (`base` at `/usr`, `apps` at `/opt/loam/apps/<digest>`, `config` at `/opt/loam/configs/<digest>`) with `IntegrityPolicy::Explicit(VerityState::Enabled)` and `verity=require`.
6. Materialize authenticated boot-critical `/etc` (retaining CA trust + `ld.so.cache`), establish `/etc/machine-id` and persistent binds, construct root-owned `/run/loam/current`, project managed configuration, and perform `switch_root` preserving `/run` and API filesystems.
7. Stage `sops` credentials before dependent services start; run boot settlement and health checks.

**Independent recovery entry:** GRUB retains a standalone recovery entry *outside* the shared `composefs` object store, carrying its own self-contained userspace, ZFS kernel modules, pool import/repair tools, emergency credential strategy, and documented recovery runbook.

---

## 6. Activation, Live Switching & Trial Boots

### Strict Classification

| Change Scope | Classification | Mechanism |
|---|---|---|
| Docs, CI workflows, tests only | `no-deploy` | Nothing deployed |
| Live-managed `/etc`, health checks, guarded firewall/SSH, unit/timer/slice tuning (`boot_critical_digest` unchanged) | **`live`** | `loam switch` transaction |
| Compatible `apps` update (`requires_base` matches running `base.abi_id`) | **`live`** | `loam switch` transaction + restart declared consumers |
| Runner service config changes | **`live` (`next-start`)** | Update definition; never kill active runner worker |
| `base` `/usr`, kernel, initrd, ZFS, `udev`, or any change to `config.boot_critical_digest` (UIDs/GIDs, groups, `/persist` mounts, ZFS datasets, boot-critical systemd settings) | **`trial-boot`** | Staged deployment + `loam boot` one-shot GRUB trial |
| `apps.requires_base` incompatible with running `base.abi_id` (without a matching `base` upgrade) | **`rejected`** | Refuse activation; rebuild `apps` or pair with matching `base` (`I12`) |
| Persistent state contract violates forward or rollback safety (`I7`) | **`migration-required`** | Blocked from automatic rollback; requires explicit migration procedure |

### Live Publication Semantics

> **Publication atomically selects a verified generation. Filesystem projection and service convergence are a bounded, recoverable transaction. Successful activation requires verification of the effective resulting configuration.**

1. **Systemd generator (M2+, in trusted `base`):** Because systemd (`>= 257`, Arch ships `263`) executes generators with `EXEC_DIR_IGNORE_ERRORS`, gives `/run/systemd/generator` lower priority than `/etc/systemd/system` and `/run/systemd/system`, and ignores `WantedBy=` during normal unit loading:
   - The generator resolves the target generation once, pins it, writes only to its supplied output dir, materializes explicit `.wants/` and `.requires/` symlinks, masks disabled vendor units via `/dev/null` at sufficient priority, and emits a generation-specific completion marker last.
   - Before publication, `loam switch` preflights the generator into a private directory.
   - After `systemctl daemon-reload`, `loam switch` verifies the completion marker, effective loaded unit properties, drop-ins, and dependency edges, and rejects competing higher-priority definitions or alias collisions.
   - For unit removals/reversions, quiesce activation sources first (sockets, timers, paths), stop consumers, reconcile definitions, reload, verify, then start the target set (handling `Persistent=true` timers explicitly).
2. **Manifest-tracked `/etc` reconciler (M2+):** Single ref flip switches existing symlinks; additions and removals require multiple filesystem ops. Retain both previous and candidate manifests independent of `/run/loam/current`, exclude `.loam-managed-etc` from its own checksum list, preflight ownership (refusing to clobber unmanaged files), journal transitions, and reconcile idempotently in either direction.

### Dead-Man's-Switch Protocol (`loam switch` / `loam confirm`)

```text
Prepared -> Armed -> Published -> Reconciling -> PendingConfirmation -> Confirmed
                                                                           │
(abort / timeout / failure / lost session) ──> Fencing ──> Reverting ──> PreviousConfirmed
                                                  │ (fence failure)
                                                  └──> Reboot Escalation
```

1. Verify and mount all three candidate products (`base` match, verified `apps`, verified `config`), check `state` contract (`I7`), and pin GC roots outside the activation window.
2. Acquire exclusive bounded flock; refuse overlapping pending switches.
3. Durably record transaction ID, **kernel boot session UUID** (`kernel_boot_id` via `sd_id128_get_boot` / `/proc/sys/kernel/random/boot_id`, distinct from the deployment `boot_id`), monotonic deadline, previous confirmed Seed ref, candidate Seed ref, and recovery plan (`fsync` + atomic rename).
4. **Arm `loam-revert.timer`** (with small `AccuracySec=1s`) **before publication**. Recovery unit names, aliases, drop-ins, timer, and executable paths are reserved in trusted `base` and rejected from candidate ownership.
5. Run reconciliation in a protected transient service bounded to 75% of the confirmation window (450s of default 600s).
6. Publish `/run/loam/current` (pointing to the root-owned materialized generation binding both `apps` and `config`), reconcile `/etc`, reload and verify generator output, and execute the unit action plan preserving `held` (`Job.GetBefore`) and selective user-manager reload discipline.
7. `loam confirm --tx <tx-id>` validates transaction ID, `kernel_boot_id`, and monotonic deadline **under the same lock as revert**, durably commits the **complete Seed reference** (`apps` + `config`) under the active deployment `boot_id` in `authorized.json` *before* disarming `loam-revert.timer`. A stale timer firing post-commit observes the committed state and exits harmlessly.
8. On failure, timeout, or `--abort`, trusted `base` recovery **first fences the activation writer** (terminating the transient activation unit and confirming its cgroup is empty) before replaying reconciliation toward `PreviousConfirmed`. If fencing fails or revert hangs past its deadline, recovery **escalates directly to reboot** into `PreviousConfirmed` (explicitly noting that a functioning PID 1 continues feeding the hardware watchdog even while an individual transaction hangs, so reboot escalation is enforced by the independent revert/escalation timer, not solely `iTCO_wdt`). Boot initrd **always ignores unconfirmed live generations**.
9. **Scoped unit timeout rules (`I5`):**
   - Every **managed activation participant** (any unit owned or restarted by `loam switch`) must declare positive finite `TimeoutStopSec`/`TimeoutAbortSec` and, for `restart-on-change` oneshots, explicit finite `TimeoutStartSec` (regardless of `RemainAfterExit=yes`, since `Type=oneshot` defaults to infinite start timeout).
   - Enabled **vendor oneshots** lacking explicit startup timeouts (e.g., Arch's `ldconfig.service`, `systemd-user-sessions.service`) are classified `never-restart-live` (or given reviewed compiler-generated timeout drop-ins) so they cannot stall live reconciliation.

### GRUB Trial Boots (`loam boot`)

- Preserves legacy BIOS + UEFI dual-ESP GRUB (`grubenv` mirrored to `/boot` and `/boot-fallback`), `panic=10`, initrd `OnFailure=reboot.target`, explicit hardware watchdog binding, manual triggering, `BootBlocker` busy checks, and `pstore` crash reporting.
- GRUB entries select a complete deployment `boot_id` (`loam.boot=<boot_id>`). Each confirmed `boot_id` maintains its own confirmed Seed ref (`apps` + `config`) in `authorized.json` so fallback restores a compatible pair.
- Arming a trial writes a durable single-use pending trial authorization `{ boot_id, seed_sha256, trial_id }` into `authorized.json` alongside GRUB's one-shot `next_entry`. `loam-init` consumes the pending trial before attempting boot; only successful settlement promotes `(boot_id, seed_sha256)` to confirmed and advances the GRUB default. Interruption before settlement is explicitly tested in M3 to verify clean fallback to the previous confirmed `boot_id`.
- Dual-ESP divergence or partial `grubenv` update failure is explicitly detected, logged, and tested in M3 (defaulting safely to the confirmed entry).
- Boot settlement requires candidate `boot_id` match, verified mounts, expected `host_id`, active watchdog, network reachability, and critical health checks within an independent settlement deadline even if `multi-user.target` never arrives.

---

## 7. Secrets, State Contracts, GC & Cloning

### Secrets & Trust Boundaries (`I8`)

- Encrypted `secrets/*.yaml` stay in the machine repo; age identity derives from the persistent SSH Ed25519 host key.
- Decryption writes exclusively to a root-owned generation-scoped `tmpfs` directory under `/run/loam/secrets/<gen>/` (mode `0700`, excluded from swap/core dumps where supported), validated before publication, wired via `LoadCredential=`, retained through the rollback window, and scrubbed once superseded.
- **Explicit trust scope:** `I8` governs the deployment system's own data flows, Seeds, caches, logs, and credential staging. Authorized service executables receiving `LoadCredential=` legitimately read plaintext in memory and remain within the service trust boundary. Similarly, "zero disk-management capability" applies strictly to the unprivileged compiler and restricted activation interfaces — arbitrary signed root services execute real code and are governed by code review and unit confinement, not static resource tables alone.

### Persistent State Contracts (`I7`)

Every persisted directory declares `storage`, `owner`, fixed `uid`/`gid`, `mode`, `backup`, and explicit schema version sets (`reads`, `may_write`):

```text
Forward safety:   existing_schema ∈ candidate.reads
Rollback safety:  candidate.may_write ⊆ previous.reads   (for every retained automatic fallback)
```

- Violations classify as `migration-required` and block automatic rollback.
- **Deployment revert never rolls back `/persist`.**
- Disk partitioning (`disk.toml`) is a separate installer artifact; `build`, `switch`, and `promote` have no interface to repartition disks or destroy ZFS datasets.

### Garbage Collection Pin Roots

Store GC must pin all of: confirmed deployments, pending transactions, authorized fallbacks, active kernel mounts, live forks, and in-progress builds. Builder checkpoints carry an explicit separate retention policy.

### Forking & Cloning (`I10`)

- `loam fork` creates a cheap reference to immutable products with **empty mutable state by default**.
- `loam clone <src> <dst> --new-identity` inherits `base`, `apps`, modules, and policies while requiring fresh `machine-id`, `host_id`, SSH host keys, `sops` recipient, and hardware/network config, structurally refusing to copy runner registrations, browser profiles, Tailscale identity, ledger signing keys, or pending approvals.

---

## 8. System Map, Forbidden Duplications & Invariants

### Subsystems

| # | Subsystem | Owns alone | Never owns |
|---|---|---|---|
| L1 | **Compiler & Linker** | TOML decode + `SourceMap`, static typed module registry, 5-phase Linker, multi-span diagnostics, static & post-link validation, deterministic config EROFS rendering, classifier | Live host mutation, `pacman` execution, secret decryption, disk partitioning |
| L2 | **Builders & Verified Store** | Disposable KVM Arch builder, OpenZFS source-to-module builder, `apps` staging + ABI check, local locked archive mirror, `composefs-rs` EROFS creation & `ext4 -O verity` object store + GC | Host policy decisions, custom package solver |
| L3 | **Activation & Boot** (`loam-init`, `loam switch`, `loam boot`) | Dead-man's-switch state machine, writer fencing, systemd generator, journaled `/etc` reconciler, `Job.GetBefore` reconciliation, GRUB trial boot & settlement | Compiling TOML, running `pacman`, repartitioning disks |
| L4 | **Verification Harness** | Tier 1 (IR/linker), Tier 2 (verified mounts inside KVM appliance), Tier 3 (cold-boot/tamper/fault-injection/disk KVM guests) | Production pool imports or real host secrets |

### Forbidden to Duplicate

| Primitive | Single Owner | Must Never Appear Elsewhere |
|---|---|---|
| Durable atomic writes & bounded locks | Shared process-safety module (`fsync` + rename + bounded flock) | Ad-hoc temp renames or unbounded sleep-retry loops |
| `BootBlocker` inventory | Linker (`Capability::BootBlocker`) | Parallel service-name scraping in `loam boot` or shell scripts |
| Runtime content integrity | `composefs-rs` + kernel `fs-verity` | Parallel custom per-file CAS inside `base`/`apps`/`config` |
| PR provenance & audit ledger | Standalone `Conary` | Secondary ledger tables or custom attestation formats |

### Invariants

| ID | Invariant | Owner | Enforced by |
|---|---|---|---|
| **I1** | **Host-provenance independence & deterministic rendering.** Host git SHAs/timestamps live only in `evidence` and never enter `base`, `apps`, `config`, or `state` digests; identical inputs render bit-for-bit identical `config`. | L1/L2 | Tier 1 determinism + provenance-independence tests |
| **I2** | **Verified three-product integrity.** Store asserts `repo.require_verity()`; all three products (`base`, `apps`, `config`) mount read-only with `IntegrityPolicy::Explicit(VerityState::Enabled)`, `composefs::repository::Repository::mount_digest`, and `verity=require`; tampering fails loudly across all three. | L2/L3 | Tier 2 + Tier 3 tamper suite (`E7`) |
| **I3** | **Reviewed vendor unit baseline.** All vendor units, enablement edges, masks, aliases, and reviewed mutations in the resulting boot filesystem match `vendor-units.lock.toml`; unexpected vendor enablement fails compilation. | L1/L2 | Builder classification + post-link validation + negative fixture |
| **I4** | **Single-owner & symbolic linking.** No duplicate single-owner resources, no `&mut HostIr`, no `mkForce`, explicit requirement cardinalities, and exact runner-to-`BootBlocker` bijection. | L1 | Layered Tier 1 negative suite (decoder, IR, linker injection) |
| **I5** | **Bounded recovery decision, fencing & escalation.** Managed activation participants declare finite stop/abort/oneshot-start bounds (vendor infinite oneshots excluded from live restart or drop-in-bounded); recovery fences active writers and escalates fence/revert failures directly to reboot. | L1/L3 | Tier 1 static pass + M2 KVM fault-injection suite |
| **I6** | **Reversible by construction.** Revert timer (`AccuracySec=1s`) armed before publication; confirm commits full Seed (`apps`+`config`) under deployment `boot_id` in `authorized.json` with tx ID, `kernel_boot_id`, and monotonic deadline before disarm; boot ignores unconfirmed live gens and consumes pending trial auth single-use before boot. | L3 | M2 crash/abort/timeout/killed-activation + M3 interrupted-trial KVM tests |
| **I7** | **State contract & rollback safety.** Non-overlapping fixed UIDs/GIDs, forward (`existing ∈ candidate.reads`) and rollback (`candidate.may_write ⊆ previous.reads`) checks across retained fallbacks; revert never rolls back `/persist`. | L1/L3 | Tier 1 contract checks + M2/M3 schema-migration negative tests |
| **I8** | **Scoped secret containment.** Plaintext secrets stay in generation-scoped `/run` tmpfs (`LoadCredential=`), never entering Seeds, caches, builder checkpoints, logs, or test fixtures. | L1/L3 | Tier 1/2/3 artifact & log containment checks |
| **I9** | **Pool feature safety across enabled features.** Candidate, fallback, and rescue kernels all support every enabled ZFS pool feature capable of activation during ordinary writes; automatic pool upgrades are forbidden; fallback/rescue import is tested **after candidate writes**. | L2/L3 | M3 KVM post-write fallback & rescue pool-import tests |
| **I10** | **Clean clone isolation.** `fork` defaults to empty state; `clone --new-identity` refuses to copy machine keys, tokens, browser profiles, or runner registrations. | L1 | Clone-hygiene negative suite |
| **I11** | **Authenticated deployment closure.** Canonical RFC 8785 Ed25519 signature verified against embedded initrd trust anchor, independent host/target expectations, `loam.boot`/`loam.seed` binding, and authorized rollback/`policy_epoch` state. | L1/L3 | Tier 3 digest/signature/key/host/replay negative tests (`E7`) |
| **I12** | **Product compatibility & generation coherence.** `apps.requires_base` matches `base.abi_id`, ELF/symbol ABI validation passes, and `AppRef` paths stay confined inside the verified app root; incompatible payloads are rejected rather than boot-looped. | L1/L2/L3 | Tier 1/2 ABI-mismatch & path-escape negative tests |

---

## 9. Non-Goals (Locked Day 1)

1. One target initially (`x86_64-linux-gnu`, Arch Linux rolling with `linux-lts`, GRUB BIOS/UEFI hybrid). No multi-distro abstraction layer.
2. No custom package dependency solver, binary package format, or scriptlet interpreter.
3. No Turing-complete configuration language, lazy evaluator, or recursive module fixpoint.
4. No arbitrary post-activation shell hooks; every live effect is a typed, bounded, recoverable operation.
5. No live replacement of `/usr`, `glibc`, PID 1, kernel, OpenZFS modules, or boot-critical `/etc`.
6. No mutable `pacman` transactions on a running host.
7. No implicit cloning or rollback of `/persist`, `/home`, `/data`, or machine identity.
8. No trusted deployment from unreviewed agent builds or untrusted CI caches.
9. No custom per-file CAS/integrity format duplicating `composefs-rs` + `fs-verity`.
10. No reimplementation of Conary's provenance ledger.
11. No promise of bit-for-bit reproducible source builds until empirically demonstrated.
12. No bare-metal production cutover until independent out-of-band recovery is rehearsed end-to-end.

---

## 10. Milestone Ladder

| Milestone | Estimate | Objective | Hard Gate |
|---|---|---|---|
| **M1** | 1–2 week risk-first spike timebox | Minimal proof via disposable KVM builder/verifier: pinned Arch `linux-lts` base, 3 verified `composefs` products, RFC 8785 Ed25519 signed Seed, offline stock `rustup`, 1 real Rust app, 6-runner bijection, 30-unique-edit warm config benchmark, 9-case integrity/signature/replay suite | All M1 exit criteria (`E1`–`E8`) green (or clean stop-and-report after Steps 1–2); observable kill-switch criteria not tripped |
| **M2** | 3–5 weeks | Full `loam switch` state machine, writer fencing, systemd generator, journaled `/etc` reconciler, `Job.GetBefore` held-job reconciliation, user-manager continuity, `loam.boot` + `authorized.json` resolution, and fault-injection suite in KVM | Fault injection cannot leave unconfirmed gen as boot default; ordinary live activation < 5s |
| **M3** | 3–6 weeks | Two-disk `disk.toml` installer in KVM: `rpool` mirror, builder-compiled OpenZFS 2.4.5+ (proposed baseline) against `linux-lts-headers`, `@blank`, verity ZVOL memory-pressure stress test, dual ESPs + divergence tests, BIOS+UEFI GRUB trial boot + interrupted-trial fallback + independent rescue | Candidate, fallback, and rescue all import pool **after candidate writes**; degraded-mirror & corrupted-store recovery pass |
| **M4** | 6–12 weeks | Full host module parity, `fork`/`clone --new-identity`, shadow host with synthetic state, restore drill, separate physical hardware qualification | Full parity & verified restore before drafting bare-metal cutover plan |
