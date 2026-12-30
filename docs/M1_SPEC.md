# Loam — Milestone 1 Specification

Concrete engineering specification for **M1: Prove Signed Verified Storage, Native FHS Execution, and 3-Product Iteration Speed**.

- **Timebox:** 1–2 focused weeks as a **risk-first spike timebox** (do not dilute integrity or boot tests to force all eight criteria into two weeks from a standing start; stop and report honestly if Steps 1–2 consume the window).
- **Target environment:** Developed on `remi` (`x86_64-linux-gnu`) inside a designated scratch workspace (`/data/scratch/loam-m1/`).
- **Hard safety boundary:** M1 may create and delete ordinary files strictly within `/data/scratch/loam-m1/`. M1 **must never** run ZFS administration commands (`zfs`/`zpool`), open host block devices, perform host mounts or `sudo`, mutate files outside `/data/scratch/loam-m1/`, or read real `secrets/*.yaml`.

---

## 1. M1 Scope & Deliberate Cuts

M1 is the smallest genuine end-to-end proof of the architecture. Live switching, general reconciliation, and disk installation stay in M2/M3 so M1 proves the hardest primitives first without diluting integrity or boot verification.

| Deliverable | Disposition |
|---|---|
| Pinned Arch Linux (`linux-lts` 6.18) bootstrap via Arch Linux Archive & offline mirror | **In M1** |
| Disposable KVM builder + Tier 2 verifier appliance (`ext4 -O verity` disk) | **In M1** |
| Three independently verified `composefs-rs` EROFS products (`base`, `apps`, `config`) | **In M1** |
| Canonical RFC 8785 Ed25519 signed Seed + fixed initrd trust anchor + read-only manifest delivery | **In M1** |
| Offline stock upstream `rustup` compilation & native execution check (`E1`) | **In M1** |
| Minimal typed Rust compiler, 6-runner `BootBlocker` bijection, layered negative suite | **In M1** |
| One real first-party Rust daemon (`m1-probe-svc`) via symbolic confined `AppRef` | **In M1** |
| Statistically measured 30-unique-edit warm config & app-only edit benchmarks (`E2`, `E3`) | **In M1** |
| Exact Seed cold boot in separate Tier 3 KVM guest + 9-case integrity/signature/replay suite (`E7`, `E8`) | **In M1** |
| Full `systemd` generator (`loam-gen`) & general `/etc` reconciler (`loam-etc`) | **Deferred to M2** *(M1 `loam-init` directly materializes the single `m1-probe.service` unit + `.wants/` link + explicit M1 `/etc` projection)* |
| Live `loam switch` activation, writer fencing, revert timer, `Job.GetBefore` held-job reconciliation, `authorized.json` boot resolution | **Deferred to M2** |
| Full effective-unit & complete security policy matrix | **Expanded in M2** |
| Two-disk ZFS installer, builder-compiled OpenZFS 2.4.5+ modules, GRUB trial boots | **Deferred to M3** |
| Incremental Arch CoW builder checkpoints | **Post-M1** *(M1 reconstructs from locked local pacman package cache)* |
| Local `fork` command & branch store | **Post-M1** *(3-product reuse is already proven by `E2`/`E3`)* |
| Full human `explain` / `why-rebuild` UX | **Reduced in M1** to structured JSON build-reason output on `plan`/`build` |

### Execution Order (Risk-First)

1. **Spike 0 (First!):** Prove the locked Arch `linux-lts` `6.18.71-2` guest kernel + `composefs = "=0.10.1"` mounts a verified EROFS object store on `ext4 -O verity` via `composefs::repository::Repository::mount_digest` with `repo.require_verity()` and `IntegrityPolicy::Explicit(VerityState::Enabled)` (native `>= 6.15` mount path, zero `pre-6.15` feature) and rejects substituted/corrupted objects.
2. **Step 2:** Prove signed 3-image cold boot (`base` + `apps` + `config`) in a separate Tier 3 KVM guest + offline `rustup` (`E1`).
3. **Step 3:** Implement the minimal 5-phase compiler, 6-runner bijection, confined `AppRef` resolution, and `m1-probe-svc`.
4. **Step 4:** Run the `E2` (30-unique-edit warm p95) and `E3` (app-only cache reuse + ABI negative) measurements.
5. **Step 5:** Execute the complete layered negative & integrity/signature/replay tamper suites (`E5`–`E8`).

*If Steps 1–2 consume the entire 2-week timebox, stop and report the verified-storage & boot spike honestly — never weaken `E7` or `E8` to hit the calendar.*

---

## 2. Privilege Boundary, Builder Appliance & Signed Seed Delivery

On `remi`, unprivileged `dev` has R/W access to `/dev/kvm` and an empty effective capability set, so host loopback mounts and host `FS_IOC_ENABLE_VERITY` calls are unavailable without `sudo`. M1 uses **zero host `sudo` and zero host mount helpers** via a disposable KVM builder & Tier 2 verifier appliance:

```text
remi (unprivileged `dev`, under `heavy --`)
  │
  ├─ loam CLI + compiler + Ed25519 private signing key (host-only!)
  ├─ invocation counters (pacman / cargo / builder RPC)
  ├─ read-only pinned inputs (local Arch Archive mirror, offline rustup mirror, workspace src)
  ├─ disposable builder QCOW2 overlay (pinned signed Arch Linux cloud image)
  ├─ raw disk file: /data/scratch/loam-m1/seed-store.ext4
  └─ tiny read-only manifest disk: /data/scratch/loam-m1/seed-manifest.img
          │  (virtio-serial bounded RPC + read-only 9p/virtiofs inputs)
          ▼
  Warm KVM Builder & Tier 2 Appliance (root inside guest only)
    ├─ mkfs.ext4 -O verity /dev/vdb  (one-time init of seed-store.ext4)
    ├─ pacman --root from pinned local mirror -> base rootfs + explicit /etc finalization
    ├─ isolated Cargo build of m1-probe-svc against target Arch base + ABI check
    ├─ composefs =0.10.1 ingestion (base, apps, config) -> returns fsverity-sha256 digests
    ├─ Tier 2 verified mounts (`repo.require_verity()` + `Explicit(Enabled)`) in private mntns
    └─ clean sync + unmount + detach/quiesce before Tier 3
          │
          ▼  (host verifies returned digests, signs canonical seed.json, writes seed.json
              [+ optional auth-policy fixture for replay tests] into read-only seed-manifest.img,
              and launches separate Tier 3 guest with read-only seed-store.ext4 + seed-manifest.img)
  Separate Tier 3 Cold-Boot Guest (exact locked Arch linux-lts kernel + fixed verifier initrd)
    ├─ /dev/vda: read-only seed-store.ext4 (never mounted R/W concurrently with builder!)
    ├─ /dev/vdb: read-only seed-manifest.img (delivers signed seed.json + optional replay policy)
    ├─ trusted launcher verifies kernel/initrd hashes pre-launch & passes `loam.seed=<seed_sha256>`
    └─ cold boot -> check digest -> verify signature/host/target/epoch -> mount 3 verified products
       -> switch_root -> E1 / E7 / E8
```

- **Key & expectation isolation:** The Ed25519 private signing key is generated once per scratch workspace and stays strictly on the host. The fixed verifier initrd (`loam-init`) embeds the Ed25519 **public key** plus the independent trusted `host` (`m1-lab`) and `target` (`x86_64-linux-gnu`) expectations (so `seed.json` cannot supply its own expected host/target).
- **Signed Seed digest definition:** `loam.seed=<seed_sha256>` is the SHA-256 of the exact canonical serialized **signed** `seed.json` bytes delivered on `/dev/vdb`.
- **No concurrent R/W mount:** Tier 3 runs only after the builder appliance cleanly syncs and detaches (or exposes a quiesced read-only disk copy of) `seed-store.ext4`.

---

## 3. Workspace Layout

Single Rust workspace (committed `Cargo.lock`, `composefs = "=0.10.1"`, zero plugin ABI):

```text
loam/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── docs/
│   ├── CANON.md
│   └── M1_SPEC.md
├── crates/
│   ├── loam/                   # Host CLI + compiler + builder/VM orchestrator
│   │   └── src/
│   │       ├── main.rs         # fetch-lock | check | plan | build | test (--json on all commands)
│   │       ├── diag.rs         # Multi-span typed diagnostics (file, span, owner, code)
│   │       ├── schema.rs       # Versioned TOML host + SourceMap + seed.lock + seed.json (RFC 8785)
│   │       ├── ir.rs           # Resource, Capability, Requirement (Singleton|Collection), Policy, AppRef
│   │       ├── registry.rs     # Static registry of typed module adapters (Send + Sync)
│   │       ├── modules/
│   │       │   ├── base_policy.rs  # Stop/abort/oneshot bounds, security assertions, ToolRef::Git
│   │       │   ├── runners.rs      # 6 remi runner declarations -> BootBlocker::RunnerWorker + NeverRestartLive
│   │       │   ├── boot_inv.rs     # Consumes BootBlocker -> boot.json + exact canonical ID bijection check
│   │       │   ├── health.rs       # Consumes HealthProbe -> /etc/loam/health.d/*
│   │       │   └── app_service.rs  # Declares m1-probe.service using symbolic confined AppRef
│   │       ├── linker.rs       # 5-phase pipeline: Decode -> Declare -> Resolve -> Link -> Validate
│   │       ├── render.rs       # Deterministic normalized config tree (epoch-0 mtime, sorted entries)
│   │       ├── sign.rs         # RFC 8785 JCS + domain-separated Ed25519 sign/verify
│   │       ├── classify.rs     # Diff two Seeds -> no-deploy | live | trial-boot | rejected | migration-required
│   │       ├── cache.rs        # Product cache keys (compiler/tooling/target/base.abi_id/inputs/source-tree digest)
│   │       └── appliance.rs    # Virtio-serial KVM builder + Tier 2/3 launcher & tamper mutator
│   ├── loam-init/              # Static/self-contained initrd verifier, module loader & 3-product mounter
│   ├── loam-agent/             # Guest-side virtio-serial agent inside KVM builder appliance
│   └── m1-probe-svc/           # First-party Rust CLI + local Unix-socket daemon (proves apps product)
├── fixtures/
│   ├── m1-host.toml            # Canonical M1 host manifest (non-overlapping UIDs + real 6 remi runner IDs, inert)
│   ├── seed.lock               # Complete locked Arch Archive repos + package closure + offline rustup + app inputs
│   ├── vendor-units.lock.toml  # Reviewed baseline of Arch systemd vendor units, edges & mutations
│   └── negatives/              # Layered negative fixtures (decoder, IR, linker, rendered-FS, tamper)
└── tests/
```

---

## 4. Concrete M1 Schemas

### 4.1 `fixtures/m1-host.toml`

Omits OpenSSH and network daemons from the executable guest (SSH/firewall/login-user rules are tested in Tier 1 synthetic IR fixtures; guest reporting uses virtio-serial + local Unix socket). Allocates all static service/CI accounts in `2000–2999` (strictly outside Arch `shadow`'s `SYS_UID_MAX = 999` and `systemd-sysusers`'s dynamic allocation ceiling), with `remi`'s actual 6 canonical runner service IDs kept inert:

```toml
schema = 1

[host]
name = "m1-lab"
target = "x86_64-linux-gnu"
timezone = "UTC"
machine_id = "0123456789abcdef0123456789abcdef"

[base]
distribution = "arch"
kernel_package = "linux-lts"
vendor_units_baseline = "vendor-units.lock.toml"
packages = [
  "base",
  "linux-lts",
  "systemd",
  "git",
  "gcc",
  "glibc",
  "pkgconf",
  "ca-certificates",
]

[deploy]
confirm_seconds = 600

[accounts.groups]
dev = 1001
actions-ci = 2001
lok-ci = 2002
miracraft-ci = 2003
career-ci = 2004

[accounts.users]
dev = { uid = 1001, gid = 1001, home = "/home/dev", shell = "/bin/bash", login = true }
actions-ci = { uid = 2001, gid = 2001, home = "/var/lib/actions-ci", system = true }
lok-ci = { uid = 2002, gid = 2002, home = "/var/lib/lok-ci", system = true }
miracraft-ci = { uid = 2003, gid = 2003, home = "/var/lib/miracraft-ci", system = true }
career-ci = { uid = 2004, gid = 2004, home = "/var/lib/career-ci", system = true }

[apps.m1-probe]
source = "workspace:m1-probe-svc"
binary = "bin/m1-probe-svc"

[modules.app_service]
enabled = true
app = "m1-probe"
socket = "/run/m1-probe/probe.sock"
message = "hello-from-m1-v1"
stop_timeout = "15s"

[[runner]]
name = "host-actions-runner"
user = "actions-ci"
repository = "FieldmouseWorks/remi"
inert = true

[[runner]]
name = "lok-actions-runner"
user = "lok-ci"
repository = "TusanHomichi/LoK-web"
inert = true

[[runner]]
name = "lok-actions-runner-2"
user = "lok-ci"
repository = "TusanHomichi/LoK-web"
inert = true

[[runner]]
name = "lok-actions-runner-light"
user = "lok-ci"
repository = "TusanHomichi/LoK-web"
inert = true

[[runner]]
name = "miracraft-actions-runner"
user = "miracraft-ci"
repository = "TusanHomichi/MiraCraft"
inert = true

[[runner]]
name = "career-actions-runner"
user = "career-ci"
repository = "TusanHomichi/career"
inert = true
```

### 4.2 `fixtures/seed.lock`

Complete offline-buildable lock covering signed builder image provenance, Arch Linux Archive repos (noting unsigned `.db` handling with `TrustedOnly` package PGP verification), exact sorted package closure, offline `rustup` mirror + channel `.toml.sha256` sidecars, and app build inputs:

```toml
format = 1
target = "x86_64-linux-gnu"

[builder]
appliance_image_url = "https://geo.mirror.pkgbuild.com/images/v20261215.640028/Arch-Linux-x86_64-basic-20261215.640028.qcow2"
appliance_image_sha256 = "<pinned sha256>"
appliance_image_sig_sha256 = "<pinned .sig sha256>"
appliance_signing_key_fpr = "<pinned Arch release image PGP fingerprint>"
composefs_rs_version = "0.10.1"
compiler_version = "<loam version>"

[arch_archive]
snapshot_date = "2026-12-28"
base_url = "https://archive.archlinux.org/repos/2026/12/28"
keyring_version = "<pinned archlinux-keyring pkgver-pkgrel>"
keyring_sha256 = "<sha256>"
keyring_pgpsig_sha256 = "<sha256>"
trusted_master_keys_sha256 = "<sha256 of pinned Arch master-key bundle>"
pacman_siglevel = "TrustedOnly DatabaseOptional"

[[repo]]
name = "core"
arch = "x86_64"
db_sha256 = "<sha256 of unsigned core.db>"

[[repo]]
name = "extra"
arch = "x86_64"
db_sha256 = "<sha256 of unsigned extra.db>"

# Complete sorted package closure (truncated illustration; every resolved .pkg.tar.zst listed)
[[package]]
repo = "core"
name = "linux-lts"
arch = "x86_64"
version = "6.18.71-2"
filename = "linux-lts-6.18.71-2-x86_64.pkg.tar.zst"
sha256 = "<sha256>"
pgpsig_sha256 = "<sha256 of .sig>"

[rustup_offline_fixture]
rustup_init_sha256 = "<sha256>"
channel_toml_sha256 = "<sha256>"
channel_toml_sidecar_sha256 = "<sha256 of .toml.sha256>"
toolchain = "<pinned stable version>"
# Plus pinned sha256s for rustc, cargo, rust-std minimal-profile tarballs
# and zero-dependency offline test crate + offline Cargo config

[apps.m1-probe]
cargo_lock_sha256 = "<sha256>"
rustc_version = "<pinned version>"
```

*Cache key rule:* App build cache key hashes builder identity, target, **`base.abi_id`**, `Cargo.lock`, `rustc_version`, normalized build environment, **and** the canonical source-tree digest of `crates/m1-probe-svc/` so source or base-ABI edits always invalidate the app cache even when `Cargo.lock` is unchanged.

### 4.3 Canonical Signed Seed (`seed.json`)

Serialized per RFC 8785 (JCS); signed over `b"loam/manifest/v1\0" || jcs(manifest_without_signature)`. `seed_sha256` is the SHA-256 of the exact canonical serialized **signed** `seed.json` bytes:

```json
{
  "format": 1,
  "target": "x86_64-linux-gnu",
  "host": "m1-lab",
  "policy_epoch": 1,
  "products": {
    "base": {
      "erofs_verity_digest": "fsverity-sha256:...",
      "image_format": "composefs-erofs-v1",
      "kernel_sha256": "sha256:...",
      "initrd_sha256": "sha256:...",
      "abi_id": "sha256:..."
    },
    "apps": {
      "erofs_verity_digest": "fsverity-sha256:...",
      "image_format": "composefs-erofs-v1",
      "requires_base": "sha256:...",
      "entries": {
        "m1-probe": {
          "rel_root": "m1-probe",
          "binary": "m1-probe/bin/m1-probe-svc"
        }
      }
    },
    "config": {
      "erofs_verity_digest": "fsverity-sha256:...",
      "image_format": "composefs-erofs-v1",
      "boot_critical_digest": "sha256:..."
    },
    "state": {
      "digest": "sha256:..."
    }
  },
  "evidence": {
    "host_git_rev": "optional-provenance-only",
    "lock_sha256": "sha256:...",
    "built_at": "2026-12-29T00:00:00Z"
  },
  "signature": {
    "alg": "ed25519",
    "key_id": "m1-workspace-key-1",
    "sig": "<base64>"
  }
}
```

---

## 5. Technical Mechanics for M1

### 5.1 Kernel, Modules, `composefs-rs` & Initrd (`loam-init`)

- Verified directly from `.config` extracted from pinned `linux-lts-headers-6.18.71-2-x86_64.pkg.tar.zst`:
  - **Built-in (`=y`):** `EXT4_FS`, `FS_VERITY`, `VIRTIO_BLK`, `VIRTIO_PCI`, `VIRTIO_CONSOLE`.
  - **Loadable modules (`=m`):** `EROFS_FS` (with `EROFS_FS_BACKED_BY_FILE=y`) and `OVERLAY_FS`.
- Because `6.18 >= 6.15`, pin `composefs = "=0.10.1"` using its native mount path (no `pre-6.15` feature required).
- **Initrd packer:** Resolves `modules.builtin` vs. `modules.dep` from the **finalized Arch installation** (where Arch's post-transaction `depmod` hook generates `modules.dep`, never demanding `.ko` files for built-ins), packs compressed `.ko.zst` modules for `erofs` and `overlay` plus their dependency closure, and bundles static/self-contained `loam-init` (loading `erofs` and `overlay` via zstd decompression + `init_module` syscall or bundled `kmod`, and executing `switch_root` via `util-linux` `switch_root` or native `MS_MOVE` + `chroot` + `execve("/sbin/init")` preserving `/proc`, `/sys`, `/dev`, `/run`).
- Cold-boot sequence inside `loam-init`:
  1. Mount `/proc`, `/sys`, `/dev`, `/run`, and a writable rootfs tmpfs skeleton (`/etc`, `/var`, `/tmp`, `/opt`, merged-usr symlinks). Load `erofs` and `overlay` modules.
  2. Parse `loam.seed=<seed_sha256>` from `/proc/cmdline`.
  3. Mount `/dev/vdb` (read-only `seed-manifest.img`) and `/dev/vda` (read-only `seed-store.ext4`).
  4. Read `seed.json` from `/dev/vdb`:
     - Verify `sha256(seed.json) == loam.seed` (digest check).
     - Verify canonical RFC 8785 Ed25519 signature against embedded public key (signature check).
     - Verify `seed.host` and `seed.target` against embedded independent expectations (`m1-lab`, `x86_64-linux-gnu`).
     - If an optional `auth-policy.json` is present on `/dev/vdb`, verify `seed.policy_epoch >= min_policy_epoch` and authorized rollback membership (replay check).
     - Verify `apps.requires_base == base.abi_id`.
  5. Open the `composefs` repository on `/dev/vda`, assert `repo.require_verity()`, set `IntegrityPolicy::Explicit(VerityState::Enabled)`, and mount all three products via `composefs::repository::Repository::mount_digest` (read-only, no writable upper, `verity=require`):
     - `base` -> `/sysroot/usr`
     - `apps` -> `/sysroot/opt/loam/apps/<apps-verity-digest>`
     - `config` -> `/sysroot/opt/loam/configs/<config-verity-digest>`
  6. Materialize authenticated boot-critical `/etc` per §5.3 (retaining CA trust + `/etc/ld.so.cache`, writing merged `/etc/{passwd,group,shadow,gshadow}`, `nsswitch.conf`, `/etc/os-release -> ../usr/lib/os-release`, and explicit `/etc/machine-id`), resolve confined `AppRef("m1-probe", "bin/m1-probe-svc")` to its verified absolute path, write `m1-probe.service` + `.wants/` link + `boot.json` + M1 health probe, construct root-owned `/run/loam/current`, and execute `switch_root /sysroot /sbin/init`.

### 5.2 Deterministic Config Rendering & Symbolic `AppRef`

- `app_service` emits a unit template referencing `AppRef("m1-probe", "bin/m1-probe-svc")` — never an `/opt/loam/apps/<digest>` literal — so changing `m1-probe-svc` leaves `config.erofs_verity_digest` **bit-for-bit unchanged**.
- `AppRef` validation rejects absolute paths, `..`, and symlinks escaping the verified `apps` mount root.
- All rendered files in `config` have normalized deterministic metadata: canonical sorted paths, explicit POSIX modes, `uid=0`/`gid=0`, epoch-0 timestamps (`1970-01-01T00:00:00Z`), and deterministic symlink targets.

### 5.3 Arch Finalization, Explicit `/etc` Projection & Vendor Unit Baseline

- Bootstrap installs the locked package closure via `pacman --root` against the local verified mirror (`TrustedOnly DatabaseOptional`, verifying unsigned `.db` databases by locked SHA-256 and every `.pkg.tar.zst` by locked SHA-256 + `.sig` via locked `archlinux-keyring`).
- Explicit `/etc` disposition contract:
  - **Retained from finalized `base` vendor `/etc`:** `/etc/ca-certificates/extracted` + `/etc/ssl` trust links, build-time `/etc/ld.so.cache` validated against `/usr`, and vendor system accounts (verified non-overlapping with `2000–2999` + `1001`).
  - **Materialized by `config`:** `/etc/machine-id` (explicitly set before PID 1), `/etc/os-release -> ../usr/lib/os-release`, `nsswitch.conf`, `boot.json`, `m1-probe.service` + enablement link, M1 health probe, and mask preventing boot-time `systemd-sysusers` from modifying declared identities.
  - **Stripped & rejected if residual:** `/etc/pacman.d/gnupg/`, `/var/cache/pacman/pkg`, generated SSH host private keys, random seeds, and undeclared vendor `/etc/systemd/system` links.
- Post-link check diffs the **resulting boot filesystem**'s vendor unit definitions, `.wants/`/`.requires/` edges, masks, aliases, and reviewed mutations against `fixtures/vendor-units.lock.toml`. Any unreviewed unit or mutation fails the build.

### 5.4 M1 CLI Surface (`--json` on Every Subcommand)

```bash
loam fetch-lock fixtures/seed.lock --cache /data/scratch/loam-m1/cache
loam check      fixtures/m1-host.toml [--json]
loam plan       fixtures/m1-host.toml [--against <seed.json>] [--json]
loam build      fixtures/m1-host.toml --lock fixtures/seed.lock --locked [--out <dir>] [--json]
loam test       fixtures/m1-host.toml --tier compiler|userspace|boot [--json]
```

`plan --json` and `build --json` emit structured build reasons naming the exact invalidated inputs, reused products, and classification (`no-deploy` | `live` | `trial-boot` | `rejected` | `migration-required`).

---

## 6. Executable Exit Criteria (`E1`–`E8`)

Every criterion must be automated, reproducible offline after `fetch-lock`, and every negative test must be proven to fail on the exact defect it targets.

| # | Criterion | Exact Verification & Assertions |
|---|---|---|
| **E1** | **Offline native FHS `rustup` works unmodified.** | Inside the Tier 3 KVM guest with networking disabled and read-only local `rustup` mirror (`RUSTUP_DIST_SERVER=file:///...`, including pinned channel `.toml.sha256` sidecars, minimal-profile archives, and scratch-local `RUSTUP_HOME`/`CARGO_HOME`/`TMPDIR`), unprivileged `dev` (self-update disabled) installs stock `rustup`, compiles a zero-dependency native Cargo binary offline, executes it, and verifies via `readelf`/`ldd` zero `/nix/store` paths, zero `nix-ld`, zero host linker wrappers, and standard `/lib64/ld-linux-x86-64.so.2`. |
| **E2** | **Statistically rigorous 30-unique-edit warm config benchmark (< 2s p95).** | Prebuilt `loam` CLI, warm KVM builder appliance, populated locked cache. Run **30 unique per-run edits** (`m1-bench-<run_id>-01` .. `m1-bench-<run_id>-30` in `[modules.app_service].message`), asserting **30 distinct `config.erofs_verity_digest`s**, **measured config-render count == 30**, and **measured verified-ingestion count == 30** (preventing prior benchmark runs from populating cache hits). Each iteration is timed from edit submission through compilation, EROFS rendering/ingestion into verified store, signing `seed.json`, verified Tier 2 mount, and narrow probe completion. Assert: zero `pacman` and zero `cargo` invocations (instrumented on both host and guest), identical `base` and `apps` digests, `live` classification, structured reason citing `[modules.app_service].message`, and **warm nearest-rank p95 (`sorted[ceil(0.95*30)-1]`) < 2.0 s** (report median, p95, and cold start separately). Fail if verified publication is skipped. |
| **E3** | **App-only edit skips `pacman` AND reuses `config`.** | Edit `crates/m1-probe-svc/src/main.rs` (without changing `Cargo.lock` or `m1-host.toml`). Assert: `cargo` rebuilds `m1-probe-svc`, zero `pacman` invocations, `base.erofs_verity_digest` **and** `config.erofs_verity_digest` remain bit-for-bit identical, `apps.erofs_verity_digest` changes, ABI check passes, and `plan` classifies `live` with exact consumer restart `m1-probe.service`. Also verify ABI-mismatch and `AppRef` path-escape negative cases are rejected. |
| **E4** | **Provenance independence & deterministic rendering (`I1`).** | Independently verify: (a) changing `evidence.host_git_rev` / `built_at` / unrelated doc files leaves all `products.*` digests bit-for-bit identical; (b) rebuilding `config` from clean scratch produces the exact same `config.erofs_verity_digest`. |
| **E5** | **6-runner `BootBlocker` bijection (`I4`).** | Positive: `fixtures/m1-host.toml` compiles and renders `boot.json` containing the exact canonical set of 6 `remi` runner service IDs. Negative (injected at Linker level, not merely TOML count): (a) runner missing its `BootBlocker`, (b) duplicate `BootBlocker` for one runner, and (c) orphaned `BootBlocker` naming a non-existent runner — each fails with a specific multi-span diagnostic code. |
| **E6** | **Layered negative policy suite.** | Distinct negative tests by layer: **Decoder** (unknown TOML field, wrong schema version); **IR** (unbounded `TimeoutStopSec` on managed participant, `restart-on-change` oneshot without finite `TimeoutStartSec` or > 60s, undeclared open TCP port, plaintext password, UID/GID duplicate or overlap with Arch vendor range `<= 999`, persistent schema/ownership change -> `migration-required`); **Linker** (duplicate single-owner unit, missing override target, second `ToolRef::Git`, unresolved singleton `Requirement`); **Builder/Post-link** (unlisted enabled vendor unit or unreviewed vendor unit mutation, residual `/etc/machine-id`, `/etc/pacman.d/gnupg`, or SSH host key after finalization). |
| **E7** | **9-case verified integrity, signature & replay tamper suite (`I2`, `I11`).** | Using an external non-inlined backing object (larger than composefs inline threshold) with cold reads inside Tier 3 KVM (distinguishing verified rejection from unrelated guest crashes), assert failure across `base`, `apps`, and `config` on: **(1) Digest mismatch:** mutate `seed.json` while keeping original `loam.seed` digest on cmdline -> digest rejection before signature verify; **(2) Invalid signature:** mutate `seed.json` AND supply the mutated manifest's matching `loam.seed` digest on cmdline with old invalid signature -> Ed25519 signature rejection; **(3) Untrusted key / binding mismatch:** valid signature from untrusted key OR mismatched `host`/`target` -> trust-anchor/binding rejection; **(4) Retired-Seed replay:** validly signed Seed with `policy_epoch < min_policy_epoch` (or outside authorized rollback set on `/dev/vdb` policy fixture) -> replay rejection; **(5) Substituted EROFS image:** replace `images/<expected-digest-hex>` directly with a differently digested, verity-enabled EROFS inode while preserving the original signed expectation in `seed.json` -> `mount_digest` image digest rejection; **(6) Replaced external object (verity inode):** swap backing object with another verity-enabled inode -> OverlayFS rejects access; **(7) Replaced external object (plain inode):** swap backing object with non-verity inode -> `verity=require` failure; **(8) Offline byte corruption:** corrupt backing-data bytes on disposable disk copy -> cold read fails with `EIO`; **(9) Metadata downgrade defense:** replace `meta.json` with an identical plain (non-verity) inode (since ext4's verity flag cannot be cleared in place) -> `repo.require_verity()` fails fast, AND verify separately that a plain `meta.json` paired with a plain non-verity image inode under `IntegrityPolicy::Explicit(VerityState::Enabled)` still rejects the image with zero silent downgrade. |
| **E8** | **Exact signed Seed cold boot in Tier 3 KVM.** | Separate Tier 3 KVM guest (launched under `heavy --`, verified kernel/initrd hashes, read-only detached `seed-store.ext4` on `/dev/vda`, read-only `seed-manifest.img` on `/dev/vdb`, zero real secrets, zero host `rpool` touch) boots the exact signed `seed.json`, verifies `base`/`apps`/`config` mounts, runs `m1-probe.service` from `/opt/loam/apps/<digest>/m1-probe/bin/m1-probe-svc`, confirms local Unix-socket response matches `[modules.app_service].message`, confirms `boot.json` lists all 6 canonical runner blockers, confirms retained CA trust & `/etc/ld.so.cache` + account DB integrity, and passes the M1 health probe. |

---

## 7. Observable M1 Kill-Switch

Stop after M1 and hold an explicit go/no-go engineering review before starting M2 if any of the following observable conditions occur:

1. **Module-language creep:** Expressing the M1 modules and negative policy suite cannot be completed without introducing a general-purpose scripting runtime, recursive fixpoint evaluator, or priority-based override mechanism (`mkForce`).
2. **Package-semantics creep:** Materializing the locked Arch closure and enforcing `vendor-units.lock.toml` requires writing custom `alpm`/hook interpreters or emulating upstream package transactions instead of running `pacman` + finalization + baseline diff.
3. **Insufficient edit-loop speedup:** After reasonable profiling, `E2` warm nearest-rank p95 over 30 unique config edits cannot stay below **2.0 seconds** (or warm `config`-only rebuild still triggers `pacman` or `cargo`).
4. **Verified-storage incompatibility:** Spike 0 / `E7` fails to achieve reliable `repo.require_verity()` + `IntegrityPolicy::Explicit(VerityState::Enabled)` mounts and all 9 tamper rejections on the locked Arch `linux-lts` kernel without unmaintained kernel patches.
5. **Timebox overrun on fundamentals:** Steps 1–2 (verified storage + signed 3-image cold boot) exceed the full 2-week risk-first spike timebox before the compiler layer begins.
