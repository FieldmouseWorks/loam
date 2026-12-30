# loam

A declarative, FHS-native host-seed compiler and deployment system for Linux
machines (`x86_64-linux-gnu`), built in Rust.

`loam` aims to let one repository describe an entire Linux host. The design
combines static checks across modules, wipe-on-boot roots, live deployments
with automatic rollback, GRUB trial boots, and reproducible VM rehearsals.
Standard Linux binaries should run unmodified.

## Core model

Every host build emits a canonical, RFC 8785 Ed25519-signed **Seed** binding
three independently verified `composefs` EROFS images on an `ext4 -O verity`
backing store:

- **`base`** — pinned Arch Linux rolling FHS `/usr` + `linux-lts` kernel +
  initrd + builder-compiled OpenZFS modules, promoted via GRUB trial boot.
- **`apps`** — versioned immutable payloads mounted read-only under
  `/opt/loam/apps/<fsverity-digest>/`, updated live when ABI-compatible with
  `base`.
- **`config`** — rendered `/etc`, systemd units, and static policy outputs
  compiled from strict TOML manifests and pure Rust modules (`Contribution` +
  5-phase Linker), referencing apps via symbolic `AppRef`s so app edits reuse
  both `base` and `config` bit-for-bit.

`loam` is completely standalone: it owns its compiler, verified storage, and
activation/boot safety net (`loam switch` / `loam confirm` / `loam boot`).
Higher-level toolkits such as [burrow](https://github.com/FieldmouseWorks/burrow)
and [Conary](https://github.com/FieldmouseWorks/Conary) deploy on top as
ordinary `apps` and modules with zero circular dependency.

## Status

Currently entering **Milestone 1** (risk-first spike): proving verified
`composefs` + `ext4 -O verity` storage on Arch `linux-lts`, signed 3-image cold
boot, offline stock `rustup`, 6-runner `BootBlocker` bijection, and sub-2-second
warm config edits inside disposable KVM guests.

## Workspace

| Crate | Role |
|---|---|
| [`crates/loam`](crates/loam) | Host CLI (`fetch-lock`, `check`, `plan`, `build`, `test`), compiler, linker, signing, and KVM orchestrator |
| [`crates/loam-init`](crates/loam-init) | Self-contained initrd Seed verifier, module loader, and 3-product verified mounter |
| [`crates/loam-agent`](crates/loam-agent) | Guest-side virtio-serial agent for the disposable KVM builder & Tier 2 verifier appliance |
| [`crates/m1-probe-svc`](crates/m1-probe-svc) | First-party Rust Unix-socket daemon exercising the `apps` product and `AppRef` resolution |

## Docs

- [docs/CANON.md](docs/CANON.md) — architecture specification, trust chain, invariants (`I1`–`I12`), and locked non-goals
- [docs/M1_SPEC.md](docs/M1_SPEC.md) — Milestone 1 engineering specification, schemas, and executable exit criteria (`E1`–`E8`)

## Building and checking

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

The guest builds of `loam-init` and `loam-agent` use Cargo's default linker
for `x86_64-unknown-linux-gnu`. If your compiler adds host library paths,
set `LOAM_GUEST_LINKER` to a C compiler driver that omits them. The initrd
packer checks for the guest loader `/lib64/ld-linux-x86-64.so.2` and rejects
embedded RPATH and RUNPATH entries.

## License

MIT. See [LICENSE](LICENSE).
