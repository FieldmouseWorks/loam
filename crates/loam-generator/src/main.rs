//! `loam-generator` — systemd system generator (`M2_SPEC.md` §5.2).
//!
//! Invoked by PID 1 as `loam-generator <normal-dir> [<early-dir> <late-dir>]`,
//! or by `loam-switch` Stage A private preflight with
//! `LOAM_GEN_TARGET=/run/loam/generations/<seed_sha256>`.
//!
//! Resolves `AppRef`s against the verified `apps` mount, enforces all §4.2
//! unit/namespace/edge/continuity rules, emits all managed units, edges,
//! aliases, and vendor masks strictly into `<normal-dir>`, and atomically
//! writes `.loam-generator-complete.json` LAST.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use loam_core::durable::{
    open_parent_dir_under, read_confined_file_checked, write_atomic_durable_under,
};
use loam_core::jcs::to_jcs_bytes;
use loam_core::seed::{TrustExpectation, sha256_hex, verify_seed};
use loam_core::units_manifest::{
    GENERATOR_MARKER_FILENAME, GENERATOR_MARKER_SCHEMA, GeneratorCompletionMarker, UnitsManifest,
    render_resolved_units,
};
use loam_core::vendor_units::{VENDOR_UNITS_INDEX_USR_REL, VendorUnitsIndex};
use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat, readlinkat, symlinkat};

const GENERATIONS_ROOT: &str = "/run/loam/generations";
const CURRENT_LINK: &str = "/run/loam/current";
const TRUST_DIR: &str = "/run/loam/trust";

struct GeneratorConfig {
    generation_dir: PathBuf,
    normal_dir: PathBuf,
    trust_dir: PathBuf,
    vendor_index_root: PathBuf,
    vendor_index_rel: PathBuf,
    require_root_owned: bool,
    enforce_canonical_opt_mounts: bool,
}

fn main() -> ExitCode {
    if let Err(err) = run_cli() {
        eprintln!("loam-generator: {err:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_cli() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    ensure!(
        args.len() >= 2 && args.len() <= 4,
        "usage: loam-generator <normal-dir> [<early-dir> <late-dir>]"
    );
    let normal_dir = PathBuf::from(&args[1]);
    ensure!(
        normal_dir.is_absolute(),
        "normal-dir '{}' must be an absolute path",
        normal_dir.display()
    );

    let target_raw = match env::var_os("LOAM_GEN_TARGET") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(CURRENT_LINK),
    };
    let generation_dir = fs::canonicalize(&target_raw).with_context(|| {
        format!(
            "canonicalizing target generation '{}'",
            target_raw.display()
        )
    })?;
    let gens_root = fs::canonicalize(GENERATIONS_ROOT)
        .with_context(|| format!("canonicalizing '{GENERATIONS_ROOT}'"))?;
    ensure!(
        generation_dir.parent() == Some(gens_root.as_path()),
        "target generation '{}' must be a direct child of '{}'",
        generation_dir.display(),
        gens_root.display()
    );

    let cfg = GeneratorConfig {
        generation_dir,
        normal_dir,
        trust_dir: PathBuf::from(TRUST_DIR),
        vendor_index_root: PathBuf::from("/usr"),
        vendor_index_rel: PathBuf::from(VENDOR_UNITS_INDEX_USR_REL),
        require_root_owned: true,
        enforce_canonical_opt_mounts: true,
    };
    run_generator(&cfg)
}

fn run_generator(cfg: &GeneratorConfig) -> Result<()> {
    let gen_fd = pin_generation_dir(cfg)?;
    let (seed, seed_sha256) = read_and_verify_generation_seed(cfg)?;

    let apps_hex = strip_verity_hex(&seed.products.apps.erofs_verity_digest, "apps")?;
    let config_hex = strip_verity_hex(&seed.products.config.erofs_verity_digest, "config")?;

    let (apps_root, config_root) = resolve_generation_product_roots(
        gen_fd.as_fd(),
        &cfg.generation_dir,
        apps_hex,
        config_hex,
        cfg.enforce_canonical_opt_mounts,
    )?;

    let units_bytes = read_confined_file_checked(
        &config_root,
        Path::new("units-manifest.json"),
        cfg.require_root_owned,
        false,
    )?
    .context("missing units-manifest.json in verified config root")?;
    let units_manifest: UnitsManifest =
        serde_json::from_slice(&units_bytes).context("parsing units-manifest.json")?;

    let vendor_bytes = read_confined_file_checked(
        &cfg.vendor_index_root,
        &cfg.vendor_index_rel,
        cfg.require_root_owned,
        false,
    )?
    .context("missing vendor-units-names.json")?;
    let vendor_index: VendorUnitsIndex =
        serde_json::from_slice(&vendor_bytes).context("parsing vendor-units-names.json")?;
    vendor_index.validate()?;

    let runtime_apps_prefix = format!("/opt/loam/apps/{apps_hex}");
    let rendered = render_resolved_units(
        &units_manifest,
        &seed.products.apps.entries,
        &apps_root,
        &runtime_apps_prefix,
        &vendor_index,
    )?;

    write_rendered_tree_and_marker(
        cfg,
        &seed_sha256,
        &seed.products.config.erofs_verity_digest,
        &seed.products.apps.erofs_verity_digest,
        rendered,
    )
}

fn pin_generation_dir(cfg: &GeneratorConfig) -> Result<rustix::fd::OwnedFd> {
    let gen_fd = openat(
        CWD,
        &cfg.generation_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("pinning generation dir '{}'", cfg.generation_dir.display()))?;
    let gen_st = fstat(gen_fd.as_fd()).context("fstat generation dir")?;
    ensure!(
        FileType::from_raw_mode(gen_st.st_mode) == FileType::Directory,
        "generation path '{}' is not a directory",
        cfg.generation_dir.display()
    );
    if cfg.require_root_owned {
        ensure!(
            gen_st.st_uid == 0 && (gen_st.st_mode & 0o022) == 0,
            "generation dir '{}' must be root-owned and non-group/world-writable",
            cfg.generation_dir.display()
        );
    }
    Ok(gen_fd)
}

fn read_and_verify_generation_seed(
    cfg: &GeneratorConfig,
) -> Result<(loam_core::seed::SeedManifest, String)> {
    let seed_bytes = read_confined_file_checked(
        &cfg.generation_dir,
        Path::new("seed.json"),
        cfg.require_root_owned,
        false,
    )?
    .context("missing seed.json in generation dir")?;
    let seed_sha256 = sha256_hex(&seed_bytes);
    ensure!(
        cfg.generation_dir.file_name() == Some(OsStr::new(&seed_sha256)),
        "generation dir '{}' basename does not match verified seed sha256 '{seed_sha256}'",
        cfg.generation_dir.display()
    );

    let pk_bytes = read_confined_file_checked(
        &cfg.trust_dir,
        Path::new("pubkey.ed25519"),
        cfg.require_root_owned,
        false,
    )?
    .context("missing trusted pubkey.ed25519")?;
    let pubkey: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("trusted pubkey.ed25519 must be exactly 32 bytes"))?;
    let expect_bytes = read_confined_file_checked(
        &cfg.trust_dir,
        Path::new("expect.json"),
        cfg.require_root_owned,
        false,
    )?
    .context("missing trusted expect.json")?;
    let expectation: TrustExpectation =
        serde_json::from_slice(&expect_bytes).context("parsing trusted expect.json")?;

    let seed = verify_seed(&seed_bytes, &seed_sha256, &pubkey, &expectation, None)
        .map_err(|e| anyhow::anyhow!("seed verification failed: {e}"))?;
    Ok((seed, seed_sha256))
}

fn write_rendered_tree_and_marker(
    cfg: &GeneratorConfig,
    seed_sha256: &str,
    config_verity_digest: &str,
    apps_verity_digest: &str,
    rendered: loam_core::units_manifest::RenderedGeneratorTree,
) -> Result<()> {
    let normal_fd = openat(
        CWD,
        &cfg.normal_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("pinning normal_dir '{}'", cfg.normal_dir.display()))?;
    let norm_st = fstat(normal_fd.as_fd()).context("fstat normal_dir")?;
    ensure!(
        FileType::from_raw_mode(norm_st.st_mode) == FileType::Directory,
        "normal_dir '{}' is not a real directory",
        cfg.normal_dir.display()
    );

    for (rel, content) in &rendered.files {
        write_atomic_durable_under(&cfg.normal_dir, Path::new(rel), content.as_bytes(), 0o644)
            .with_context(|| format!("writing generated unit '{rel}'"))?;
    }
    for (rel, target) in &rendered.symlinks {
        let (parent_fd, leaf) = open_parent_dir_under(&cfg.normal_dir, Path::new(rel), true, 0o755)
            .with_context(|| format!("preparing parent dir for symlink '{rel}'"))?;
        symlinkat(target.as_str(), parent_fd.as_fd(), leaf.as_str())
            .with_context(|| format!("creating generated symlink '{rel}' -> '{target}'"))?;
    }

    if should_fault_omit_marker(cfg) {
        return Ok(());
    }

    let marker = GeneratorCompletionMarker {
        schema: GENERATOR_MARKER_SCHEMA,
        generation_dir: cfg.generation_dir.display().to_string(),
        seed_sha256: seed_sha256.to_string(),
        config_verity_digest: config_verity_digest.to_string(),
        apps_verity_digest: apps_verity_digest.to_string(),
        files: rendered.file_sha256_map(),
        symlinks: rendered.symlinks,
    };
    let marker_bytes = to_jcs_bytes(&marker).context("serializing generator completion marker")?;
    write_atomic_durable_under(
        &cfg.normal_dir,
        Path::new(GENERATOR_MARKER_FILENAME),
        &marker_bytes,
        0o644,
    )
    .context("writing .loam-generator-complete.json")
}

/// Test-only M2-E7c partial-generator fault hook: strictly gated on read-only
/// `/run/loam/trust/boot-context.json` authenticating `trusted_initrd_probe`
/// AND root-owned `/run/loam/fault-inject.json` setting
/// `partial_generator_omit_marker: true`. Never fires on production boots.
fn should_fault_omit_marker(cfg: &GeneratorConfig) -> bool {
    if !cfg.require_root_owned {
        return false;
    }
    let Ok(Some(ctx_bytes)) =
        read_confined_file_checked(&cfg.trust_dir, Path::new("boot-context.json"), true, false)
    else {
        return false;
    };
    let Ok(ctx) = serde_json::from_slice::<loam_core::manifests::BootContext>(&ctx_bytes) else {
        return false;
    };
    if ctx.trusted_initrd_probe.is_none() {
        return false;
    }
    let Ok(Some(fault_bytes)) = read_confined_file_checked(
        Path::new("/run/loam"),
        Path::new("fault-inject.json"),
        true,
        false,
    ) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&fault_bytes) else {
        return false;
    };
    val.get("partial_generator_omit_marker")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
}

fn strip_verity_hex<'a>(digest: &'a str, kind: &str) -> Result<&'a str> {
    let hex = digest
        .strip_prefix("fsverity-sha256:")
        .with_context(|| format!("{kind} digest '{digest}' missing fsverity-sha256: prefix"))?;
    ensure!(
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid {kind} verity hex '{hex}'"
    );
    Ok(hex)
}

fn resolve_generation_product_roots(
    gen_fd: std::os::fd::BorrowedFd<'_>,
    gen_dir: &Path,
    apps_hex: &str,
    config_hex: &str,
    enforce_canonical_opt_mounts: bool,
) -> Result<(PathBuf, PathBuf)> {
    if enforce_canonical_opt_mounts {
        let expected_apps = format!("/opt/loam/apps/{apps_hex}");
        let expected_config = format!("/opt/loam/configs/{config_hex}");

        let apps_link = readlinkat(gen_fd, "apps", Vec::new())
            .context("readlink generation/apps")?
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF8 generation/apps symlink"))?;
        ensure!(
            apps_link == expected_apps,
            "generation apps symlink '{apps_link}' != expected '{expected_apps}'"
        );
        let config_link = readlinkat(gen_fd, "config", Vec::new())
            .context("readlink generation/config")?
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF8 generation/config symlink"))?;
        ensure!(
            config_link == expected_config,
            "generation config symlink '{config_link}' != expected '{expected_config}'"
        );

        let canon_apps = fs::canonicalize(&expected_apps)
            .with_context(|| format!("canonicalizing '{expected_apps}'"))?;
        ensure!(
            canon_apps == Path::new(&expected_apps),
            "apps mount '{}' resolved unexpectedly to '{}'",
            expected_apps,
            canon_apps.display()
        );
        let canon_config = fs::canonicalize(&expected_config)
            .with_context(|| format!("canonicalizing '{expected_config}'"))?;
        ensure!(
            canon_config == Path::new(&expected_config),
            "config mount '{}' resolved unexpectedly to '{}'",
            expected_config,
            canon_config.display()
        );
        Ok((canon_apps, canon_config))
    } else {
        let apps_path = fs::canonicalize(gen_dir.join("apps"))
            .with_context(|| format!("canonicalizing '{}/apps'", gen_dir.display()))?;
        let config_path = fs::canonicalize(gen_dir.join("config"))
            .with_context(|| format!("canonicalizing '{}/config'", gen_dir.display()))?;
        if !apps_path.is_dir() || !config_path.is_dir() {
            bail!("generation apps/config roots must be directories");
        }
        Ok((apps_path, config_path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::symlink;

    use loam_core::app_ref::{AppEntry, AppRef};
    use loam_core::seed::{
        AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedProducts,
        StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
    };
    use loam_core::units_manifest::{
        ManagedRestartPolicy, ManagedServiceType, ManagedUnitEntry, ManagedUnitExec,
        ManagedUnitKind, UNITS_MANIFEST_SCHEMA,
    };
    use loam_core::vendor_units::{GeneratorAllowlist, VENDOR_UNITS_INDEX_SCHEMA};

    struct TestDir(PathBuf);
    impl std::ops::Deref for TestDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_test_dir(tag: &str) -> TestDir {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-generator-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = base.join(format!("gen-{tag}-{pid}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        TestDir(dir)
    }

    fn sign_test_seed(apps_hex: &str, cfg_hex: &str) -> ([u8; 32], Vec<u8>, String) {
        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let entries = BTreeMap::from([(
            "m1-probe".to_string(),
            AppEntry {
                rel_root: "m1-probe".to_string(),
                binary: "m1-probe/bin/m1-probe-svc".to_string(),
            },
        )]);
        let unsigned = UnsignedSeedManifest {
            format: 1,
            target: "x86_64-linux-gnu".to_string(),
            host: "test-host".to_string(),
            policy_epoch: 1,
            products: SeedProducts {
                base: BaseProduct {
                    image_format: EROFS_IMAGE_FORMAT.to_string(),
                    erofs_verity_digest: format!("fsverity-sha256:{}", "b".repeat(64)),
                    kernel_sha256: format!("sha256:{}", "1".repeat(64)),
                    initrd_sha256: format!("sha256:{}", "2".repeat(64)),
                    abi_id: format!("sha256:{}", "9".repeat(64)),
                    microcode_sha256: None,
                    cmdline_policy: None,
                },
                apps: AppsProduct {
                    image_format: EROFS_IMAGE_FORMAT.to_string(),
                    erofs_verity_digest: format!("fsverity-sha256:{apps_hex}"),
                    requires_base: format!("sha256:{}", "9".repeat(64)),
                    entries,
                },
                config: ConfigProduct {
                    image_format: EROFS_IMAGE_FORMAT.to_string(),
                    erofs_verity_digest: format!("fsverity-sha256:{cfg_hex}"),
                    boot_critical_digest: format!("sha256:{}", "3".repeat(64)),
                },
                state: StateProduct {
                    digest: format!("sha256:{}", "4".repeat(64)),
                },
            },
            evidence: SeedEvidence {
                host_git_rev: Some("deadbeef".to_string()),
                built_at: "2026-12-29T00:00:00Z".to_string(),
                lock_sha256: format!("sha256:{}", "5".repeat(64)),
            },
        };
        let (_signed, seed_bytes, seed_sha) = sign_seed(unsigned, &sk, "test-key").unwrap();
        (pk, seed_bytes, seed_sha)
    }

    fn setup_fixture(
        root: &Path,
        units: Vec<ManagedUnitEntry>,
        masks: Vec<String>,
        create_escape_symlink: bool,
    ) -> GeneratorConfig {
        let apps_hex = "a".repeat(64);
        let cfg_hex = "c".repeat(64);
        let (pk, seed_bytes, seed_sha) = sign_test_seed(&apps_hex, &cfg_hex);

        let trust_dir = root.join("trust");
        fs::create_dir_all(&trust_dir).unwrap();
        fs::write(trust_dir.join("pubkey.ed25519"), pk).unwrap();
        fs::write(
            trust_dir.join("expect.json"),
            to_jcs_bytes(&TrustExpectation {
                host: "test-host".to_string(),
                target: "x86_64-linux-gnu".to_string(),
            })
            .unwrap(),
        )
        .unwrap();

        let apps_dir = root.join("opt/apps").join(&apps_hex);
        fs::create_dir_all(apps_dir.join("m1-probe/bin")).unwrap();
        if create_escape_symlink {
            fs::write(root.join("outside-bin"), b"escaped").unwrap();
            symlink(
                root.join("outside-bin"),
                apps_dir.join("m1-probe/bin/m1-probe-svc"),
            )
            .unwrap();
        } else {
            fs::write(apps_dir.join("m1-probe/bin/m1-probe-svc"), b"elf").unwrap();
        }

        let cfg_dir = root.join("opt/configs").join(&cfg_hex);
        fs::create_dir_all(&cfg_dir).unwrap();
        let manifest = UnitsManifest {
            schema: UNITS_MANIFEST_SCHEMA,
            units,
            masks,
        };
        fs::write(
            cfg_dir.join("units-manifest.json"),
            to_jcs_bytes(&manifest).unwrap(),
        )
        .unwrap();

        let gen_dir = root.join("generations").join(&seed_sha);
        fs::create_dir_all(&gen_dir).unwrap();
        fs::write(gen_dir.join("seed.json"), &seed_bytes).unwrap();
        symlink(&apps_dir, gen_dir.join("apps")).unwrap();
        symlink(&cfg_dir, gen_dir.join("config")).unwrap();

        let usr_dir = root.join("usr");
        fs::create_dir_all(usr_dir.join("share/loam")).unwrap();
        let vendor = VendorUnitsIndex {
            schema: VENDOR_UNITS_INDEX_SCHEMA,
            vendor_unit_names: BTreeSet::from([
                "auditd.service".to_string(),
                "local-fs.target".to_string(),
                "multi-user.target".to_string(),
                "systemd-sysusers.service".to_string(),
            ]),
            allowed_vendor_edges: BTreeSet::from([
                "local-fs.target".to_string(),
                "multi-user.target".to_string(),
            ]),
            vendor_aliases: BTreeMap::new(),
            generator_allowlist: GeneratorAllowlist::default(),
        };
        fs::write(
            usr_dir.join(VENDOR_UNITS_INDEX_USR_REL),
            to_jcs_bytes(&vendor).unwrap(),
        )
        .unwrap();

        let normal_dir = root.join("normal");
        fs::create_dir_all(&normal_dir).unwrap();

        GeneratorConfig {
            generation_dir: gen_dir,
            normal_dir,
            trust_dir,
            vendor_index_root: usr_dir,
            vendor_index_rel: PathBuf::from(VENDOR_UNITS_INDEX_USR_REL),
            require_root_owned: false,
            enforce_canonical_opt_mounts: false,
        }
    }

    fn probe_unit() -> ManagedUnitEntry {
        ManagedUnitEntry {
            name: "m1-probe.service".to_string(),
            kind: ManagedUnitKind::Service,
            description: "Loam M1 Probe Service".to_string(),
            service_type: Some(ManagedServiceType::Simple),
            restart_policy: ManagedRestartPolicy::RestartOnChange,
            inert: false,
            exec: Some(ManagedUnitExec::AppRef {
                app_ref: AppRef {
                    app: "m1-probe".to_string(),
                    rel_path: "bin/m1-probe-svc".to_string(),
                },
                args: vec![
                    "--socket".to_string(),
                    "/run/m1-probe/probe.sock".to_string(),
                    "--message".to_string(),
                    "hello world".to_string(),
                ],
            }),
            exec_stop: None,
            user: None,
            runtime_directory: Some("m1-probe".to_string()),
            environment: BTreeMap::new(),
            timeout_stop_secs: Some(15),
            timeout_abort_secs: Some(5),
            timeout_start_secs: None,
            remain_after_exit: false,
            wanted_by: vec!["multi-user.target".to_string()],
            required_by: Vec::new(),
            after: vec!["local-fs.target".to_string()],
            before: Vec::new(),
            wants: Vec::new(),
            requires: Vec::new(),
            requisite: Vec::new(),
            part_of: Vec::new(),
            binds_to: Vec::new(),
            conflicts: Vec::new(),
            socket_listen_stream: None,
            timer_on_calendar: None,
            timer_on_active_sec: None,
            timer_persistent: false,
            timer_accuracy_sec: None,
            path_exists: None,
            activation_sources: Vec::new(),
            aliases: Vec::new(),
        }
    }

    #[test]
    fn generates_verified_units_symlinks_masks_and_completion_marker() {
        let root = make_test_dir("happy");
        let cfg = setup_fixture(
            &root,
            vec![probe_unit()],
            vec!["systemd-sysusers.service".to_string()],
            false,
        );
        run_generator(&cfg).expect("generator should succeed");

        let unit_text = fs::read_to_string(cfg.normal_dir.join("m1-probe.service")).unwrap();
        assert!(unit_text.contains(&format!(
            "ExecStart=\"/opt/loam/apps/{}/m1-probe/bin/m1-probe-svc\"",
            "a".repeat(64)
        )));
        assert!(unit_text.contains("TimeoutStopSec=15s\n"));
        assert!(unit_text.contains("TimeoutAbortSec=5s\n"));
        assert_eq!(
            fs::read_link(
                cfg.normal_dir
                    .join("multi-user.target.wants/m1-probe.service")
            )
            .unwrap(),
            PathBuf::from("../m1-probe.service")
        );
        assert_eq!(
            fs::read_link(cfg.normal_dir.join("systemd-sysusers.service")).unwrap(),
            PathBuf::from("/dev/null")
        );

        let marker_bytes = fs::read(cfg.normal_dir.join(GENERATOR_MARKER_FILENAME)).unwrap();
        let marker: GeneratorCompletionMarker = serde_json::from_slice(&marker_bytes).unwrap();
        assert_eq!(marker.schema, GENERATOR_MARKER_SCHEMA);
        assert_eq!(marker.files.len(), 1);
        assert_eq!(
            marker.files.get("m1-probe.service").unwrap(),
            &sha256_hex(unit_text.as_bytes())
        );
    }

    #[test]
    fn rejects_reserved_unit_indirect_vendor_edge_and_appref_escape() {
        // 1. Reserved recovery unit name.
        let r1 = make_test_dir("reserved");
        let mut bad_res = probe_unit();
        bad_res.name = "loam-revert@evil.service".to_string();
        let cfg1 = setup_fixture(&r1, vec![bad_res], Vec::new(), false);
        assert!(run_generator(&cfg1).is_err());
        assert!(!cfg1.normal_dir.join(GENERATOR_MARKER_FILENAME).exists());

        // 2. Indirect unreviewed vendor service enablement (Wants=auditd.service).
        let r2 = make_test_dir("vendor-edge");
        let mut bad_edge = probe_unit();
        bad_edge.wants = vec!["auditd.service".to_string()];
        let cfg2 = setup_fixture(&r2, vec![bad_edge], Vec::new(), false);
        assert!(run_generator(&cfg2).is_err());
        assert!(!cfg2.normal_dir.join(GENERATOR_MARKER_FILENAME).exists());

        // 3. AppRef symlink escape outside verified apps root.
        let r3 = make_test_dir("escape");
        let cfg3 = setup_fixture(&r3, vec![probe_unit()], Vec::new(), true);
        assert!(run_generator(&cfg3).is_err());
        assert!(!cfg3.normal_dir.join(GENERATOR_MARKER_FILENAME).exists());
    }
}
