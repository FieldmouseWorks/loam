# AGENTS.md

`loam` is a declarative, FHS-native host-seed compiler and deployment system for
Linux machines (`FieldmouseWorks/loam`, MIT).

- [README.md](README.md) — project overview, scope, and workspace layout
- [docs/CANON.md](docs/CANON.md) — architecture specification, product model, trust chain, invariants (`I1`–`I12`), and non-goals
- [docs/M1_SPEC.md](docs/M1_SPEC.md) — Milestone 1 risk-first spike specification and executable exit criteria (`E1`–`E8`)

<!-- house:rules v1 begin. Copied from FieldmouseWorks/burrow house/rules.md, verbatim. Change it there, not here. -->
## House rules

Repo-specific sections add to these and win where they are more specific.

- Fix root causes, not symptoms: avoid shims, silent fallbacks, or untracked half-migrations, and delete replaced paths in the same change.
- Extend existing shared code and docs instead of duplicating them; link to a fact's single home rather than restating it.
- Prefer making mistakes impossible in code, types, tests, or checks over adding more prose rules.
- Report only checks you actually ran and their results; keep local and CI results separate. New checks should be proven to fail on the bug they target.
- Keep going on authorized work without re-asking for what was already asked.
- Never commit secrets, tokens, personal data, or anything listed under this file's `Private` section.
- Use `Closes #N` only when an issue is fully done; otherwise `Refs #N`.
- Keep code files modular (1,000 non-test lines backstop, enforced by CI's `house/file-size` check unless waived in `file-size-allow`).

### Commits

Use `area: plain sentence` (lowercase after the colon, no trailing period, no `feat:`/`fix:`). PR titles use the same format. Keep the machine's git identity so commits stay verified.
<!-- house:rules end -->

## Building and testing

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Wrap KVM and heavy builder runs in `heavy -- <cmd>`.

## Safety boundary (M1–M3)

- Development and test artifacts live strictly inside the designated scratch workspace (`/data/scratch/loam-m1/`).
- Never run ZFS administration commands (`zfs`/`zpool`), open host block devices, perform host mounts or `sudo`, mutate files outside the workspace/scratch dir, or read real host secrets.
- Never weaken `composefs` verification (`repo.require_verity()` + `IntegrityPolicy::Explicit(VerityState::Enabled)`), signature verification, or negative tests to get green.

## Private

- Never commit private Ed25519 signing keys, host secrets, tokens, or personal data.

<!-- house:prs v1 begin. Copied from FieldmouseWorks/burrow house/prs.md, verbatim. Change it there, not here. -->
## Pull requests

- One task, one PR: finish the task and open one ready-for-review PR (never draft, no stacks). Rule or workflow changes land in their own PR first.
- Answer every review finding, push fixes or explain why not, resolve all threads, and merge once CI is green.
<!-- house:prs end -->

## Code Review Rules

<!-- house:review v1 begin. Copied from FieldmouseWorks/burrow house/review.md, verbatim. Change it there, not here. -->
For reviewers, the review bot included. Flag as P1:

- a change that makes a check pass without fixing the thing it checks
- tests or checks weakened, skipped or deleted to get green
- secrets, tokens or personal data in the diff or the logs it adds
- behavior changed beyond what the PR says it does
<!-- house:review end -->

### loam's own risks

Also flag as P1:

- any weakening of `I1`–`I12` in [docs/CANON.md](docs/CANON.md)
- host provenance (git SHA, timestamps) leaking into `base`, `apps`, `config`, or `state` digests
- silent fallback from `VerityState::Enabled` or missing `repo.require_verity()` checks
- mutable host package transactions or unreviewed vendor systemd enablement
- `AppRef` path traversal or escaping the verified `apps` root
