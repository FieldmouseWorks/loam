use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};

/// Validates any systemd unit name (`.service`, `.socket`, `.timer`, `.path`,
/// `.target`, `.mount`, `.automount`, `.slice`, `.scope`, `.swap`, including
/// template/instance `@` syntax, rejecting traversal, whitespace, and control
/// or specifier characters).
pub fn validate_systemd_unit_name(name: &str) -> Result<()> {
    const VALID_SUFFIXES: &[&str] = &[
        ".service",
        ".socket",
        ".timer",
        ".path",
        ".target",
        ".mount",
        ".automount",
        ".slice",
        ".scope",
        ".swap",
    ];
    let suffix = VALID_SUFFIXES
        .iter()
        .find(|s| name.ends_with(*s))
        .with_context(|| format!("unit name '{name}' has unsupported systemd unit suffix"))?;
    let stem = &name[..name.len() - suffix.len()];
    ensure!(!stem.is_empty(), "unit name '{name}' has empty stem");
    ensure!(
        !name.starts_with('.') && !name.starts_with('-') && !name.starts_with('@'),
        "unit name '{name}' has invalid leading character"
    );
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':'))
            && !name.contains(".."),
        "invalid characters in unit name '{name}'"
    );
    ensure!(
        name.bytes().filter(|&b| b == b'@').count() <= 1,
        "unit name '{name}' cannot contain multiple '@'"
    );
    Ok(())
}

/// Validates a managed systemd service unit name (strict `[A-Za-z0-9._-]+.service`).
pub fn validate_unit_name(name: &str) -> Result<()> {
    ensure!(
        name.ends_with(".service") && name.len() > ".service".len(),
        "unit name '{name}' must end with .service"
    );
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && !name.contains(".."),
        "invalid characters in unit name '{name}'"
    );
    Ok(())
}

/// Validates a managed runtime Unix socket path strictly inside the managed
/// `/run/m1-probe/` runtime directory (single filename, no traversal or shell/unit
/// metacharacters).
pub fn validate_runtime_socket(socket: &str) -> Result<()> {
    let fname = socket
        .strip_prefix("/run/m1-probe/")
        .with_context(|| format!("socket '{socket}' must live directly inside /run/m1-probe/"))?;
    ensure!(
        !fname.is_empty() && !fname.contains('/') && fname != "." && fname != "..",
        "socket '{socket}' must be a single filename directly inside /run/m1-probe/"
    );
    ensure!(
        !socket.bytes().any(|b| b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'"' | b'\'' | b'\\' | b'$' | b'%')),
        "unsafe characters in socket path '{socket}'"
    );
    Ok(())
}

/// Validates a finite positive stop timeout (`<1..=300>s`), rejecting
/// whitespace, newlines, `infinity`, or arbitrary directives.
pub fn validate_finite_stop_timeout(timeout: &str) -> Result<u64> {
    let digits = timeout
        .strip_suffix('s')
        .with_context(|| format!("stop_timeout '{timeout}' must be finite seconds (e.g. '15s')"))?;
    ensure!(
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
        "invalid stop_timeout '{timeout}'"
    );
    let secs: u64 = digits.parse().context("parsing stop_timeout seconds")?;
    ensure!(
        (1..=300).contains(&secs),
        "stop_timeout {secs}s out of bounded range 1..=300s"
    );
    Ok(secs)
}

/// Rejects NUL and ASCII control characters (including newlines) in service
/// message values so they can never inject unit directives or break protocols.
pub fn validate_service_message(msg: &str) -> Result<()> {
    ensure!(
        !msg.bytes().any(|b| b.is_ascii_control()),
        "service message must not contain ASCII control characters or newlines"
    );
    Ok(())
}

/// Quotes a single argument for systemd `ExecStart=` per `systemd.syntax(7)`:
/// wraps in double quotes, escapes `\` and `"`, doubles `$` (`$$`) to prevent
/// environment variable expansion, and doubles `%` (`%%`) to prevent specifier
/// expansion. Rejects ASCII control characters.
pub fn systemd_quote_exec_arg(arg: &str) -> Result<String> {
    ensure!(
        !arg.bytes().any(|b| b.is_ascii_control()),
        "systemd ExecStart argument must not contain control characters"
    );
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("$$"),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

const FORBIDDEN_RUNTIME_DIR_ROOTS: &[&str] = &[
    "loam",
    "systemd",
    "dbus",
    "udev",
    "lock",
    "log",
    "user",
    "credentials",
];

const FORBIDDEN_RUN_SOCKET_ROOTS: &[&str] =
    &["loam", "systemd", "dbus", "udev", "user", "credentials"];

/// Returns the expected D-Bus loaded `ExecStart.argv` element corresponding to
/// `systemd_quote_exec_arg(arg)`: systemd resolves `%%` specifiers at unit-load
/// time, while preserving `$$` environment-variable escapes in exported argv
/// (`dbus-execute.c`) and expanding them only at execution time (`S14`).
pub fn systemd_expected_loaded_exec_arg(arg: &str) -> String {
    arg.replace('$', "$$")
}

/// Validates and canonicalizes a single-line systemd `OnCalendar=` expression
/// into the exact normalized string exported by systemd 263 over D-Bus
/// `TimersCalendar` (`S6`, `S13`). Supports all standard `systemd.time(7)`
/// named shorthands (`minutely`, `hourly`, `daily`, `weekly`, `monthly`,
/// `quarterly`, `semiannually`, `semi-annually`, `yearly`, `annually`) and
/// explicit `[<DAYS> ]<YYYY>-<MM>-<DD> <HH>:<MM>[:<SS>][ UTC]` specs.
pub fn canonicalize_systemd_on_calendar(expr: &str) -> Result<String> {
    ensure!(
        !expr.is_empty() && expr.len() <= 256 && expr == expr.trim(),
        "OnCalendar expression '{expr}' must be non-empty, <=256 bytes, without leading/trailing whitespace"
    );
    ensure!(
        !expr.ends_with('\\') && !expr.bytes().any(|b| b.is_ascii_control()),
        "OnCalendar expression '{expr}' contains control characters or line continuation"
    );
    if let Some(shorthand) = match expr.to_ascii_lowercase().as_str() {
        "minutely" => Some("*-*-* *:*:00"),
        "hourly" => Some("*-*-* *:00:00"),
        "daily" => Some("*-*-* 00:00:00"),
        "weekly" => Some("Mon *-*-* 00:00:00"),
        "monthly" => Some("*-*-01 00:00:00"),
        "quarterly" => Some("*-01,04,07,10-01 00:00:00"),
        "semiannually" | "semi-annually" => Some("*-01,07-01 00:00:00"),
        "yearly" | "annually" => Some("*-01-01 00:00:00"),
        _ => None,
    } {
        return Ok(shorthand.to_string());
    }

    let tokens: Vec<&str> = expr.split(' ').collect();
    ensure!(
        !tokens.iter().any(|t| t.is_empty()),
        "OnCalendar expression '{expr}' contains consecutive spaces"
    );
    let (has_utc, core) = match tokens.last().copied() {
        Some("UTC") => (true, &tokens[..tokens.len() - 1]),
        _ => (false, &tokens[..]),
    };
    let (days_opt, date_tok, time_tok) = match core {
        [d, t] => (None, *d, *t),
        [w, d, t] => (canonicalize_calendar_weekdays(w)?, *d, *t),
        _ => bail!(
            "unsupported OnCalendar expression '{expr}': expected shorthand or '[<DAYS> ]<YYYY>-<MM>-<DD> <HH>:<MM>[:<SS>][ UTC]'"
        ),
    };
    let date_norm = canonicalize_calendar_date(date_tok)?;
    let time_norm = canonicalize_calendar_time(time_tok)?;
    let mut out = String::new();
    if let Some(days) = days_opt {
        out.push_str(&days);
        out.push(' ');
    }
    out.push_str(&date_norm);
    out.push(' ');
    out.push_str(&time_norm);
    if has_utc {
        out.push_str(" UTC");
    }
    Ok(out)
}

pub fn validate_systemd_on_calendar(expr: &str) -> Result<()> {
    canonicalize_systemd_on_calendar(expr).map(|_| ())
}

fn canonicalize_calendar_weekdays(spec: &str) -> Result<Option<String>> {
    const NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let mut mask = [false; 7];
    let mut any = false;
    for item in spec.split(',') {
        ensure!(!item.is_empty(), "empty weekday token in '{spec}'");
        if let Some((a, b)) = item.split_once("..") {
            let start = parse_weekday_idx(a)?;
            let end = parse_weekday_idx(b)?;
            ensure!(
                start <= end,
                "descending weekday range '{item}' in '{spec}'"
            );
            for slot in &mut mask[start..=end] {
                *slot = true;
            }
        } else {
            mask[parse_weekday_idx(item)?] = true;
        }
        any = true;
    }
    ensure!(any, "empty weekday spec");
    // Systemd 263 omits an all-week Mon..Sun weekday filter completely.
    if mask.iter().all(|&b| b) {
        return Ok(None);
    }
    // Format contiguous runs of >=3 days as `Start..End`, matching systemd 263 `calendar_spec_to_string`.
    let mut parts = Vec::new();
    let mut i = 0usize;
    while i < 7 {
        if !mask[i] {
            i += 1;
            continue;
        }
        let start = i;
        while i + 1 < 7 && mask[i + 1] {
            i += 1;
        }
        if i >= start + 2 {
            parts.push(format!("{}..{}", NAMES[start], NAMES[i]));
        } else {
            for name in &NAMES[start..=i] {
                parts.push((*name).to_string());
            }
        }
        i += 1;
    }
    Ok(Some(parts.join(",")))
}

fn parse_weekday_idx(s: &str) -> Result<usize> {
    match s.to_ascii_lowercase().as_str() {
        "mon" | "monday" => Ok(0),
        "tue" | "tuesday" => Ok(1),
        "wed" | "wednesday" => Ok(2),
        "thu" | "thursday" => Ok(3),
        "fri" | "friday" => Ok(4),
        "sat" | "saturday" => Ok(5),
        "sun" | "sunday" => Ok(6),
        _ => bail!("invalid weekday '{s}' in OnCalendar"),
    }
}

fn canonicalize_calendar_date(date: &str) -> Result<String> {
    let parts: Vec<&str> = date.split('-').collect();
    ensure!(
        parts.len() == 3,
        "OnCalendar date '{date}' must have <year>-<month>-<day>"
    );
    let y = canonicalize_cal_field(parts[0], 1970, 9999, 4, false)?;
    let m = canonicalize_cal_field(parts[1], 1, 12, 2, false)?;
    let d = canonicalize_cal_field(parts[2], 1, 31, 2, false)?;
    Ok(format!("{y}-{m}-{d}"))
}

fn canonicalize_calendar_time(time: &str) -> Result<String> {
    let parts: Vec<&str> = time.split(':').collect();
    ensure!(
        parts.len() == 2 || parts.len() == 3,
        "OnCalendar time '{time}' must have <HH>:<MM>[:<SS>]"
    );
    let h = canonicalize_cal_field(parts[0], 0, 23, 2, false)?;
    let m = canonicalize_cal_field(parts[1], 0, 59, 2, false)?;
    let s = if parts.len() == 3 {
        canonicalize_cal_field(parts[2], 0, 59, 2, true)?
    } else {
        "00".to_string()
    };
    Ok(format!("{h}:{m}:{s}"))
}

fn canonicalize_cal_field(
    field: &str,
    min: u32,
    max: u32,
    width: usize,
    is_second_field: bool,
) -> Result<String> {
    if field == "*" {
        return Ok("*".to_string());
    }
    let parts: Vec<&str> = field.split(',').collect();
    // Single range or stepped item (e.g. `00..06`, `00/15`, `00..30/5`).
    // Matches pinned Arch systemd 263-1 `calendar_spec_normalize` (`S2`):
    // - `va..vb` is preserved verbatim (never collapsed to `*`)
    // - `va..vb/1` drops `/1` to `va..vb`
    // - `va..vb/step` (step > 1) clamps the upper bound to the last matched
    //   step `va + ((vb - va) / step) * step`, collapsing to `va` if equal
    // - `v/step` collapses ONLY seconds `00/1` to `*`, preserving all other fields.
    if parts.len() == 1 && (parts[0].contains("..") || parts[0].contains('/')) {
        let part = parts[0];
        let (base, step_opt) = match part.split_once('/') {
            Some((b, st)) => {
                ensure!(
                    !st.is_empty() && st.bytes().all(|c| c.is_ascii_digit()),
                    "invalid step '{st}' in '{field}'"
                );
                let step: u32 = st.parse().context("parsing calendar step")?;
                ensure!(step > 0, "zero step in '{field}'");
                (b, Some(step))
            }
            None => (part, None),
        };
        if let Some((a, b)) = base.split_once("..") {
            let va = parse_cal_num(a, min, max)?;
            let vb = parse_cal_num(b, min, max)?;
            ensure!(va < vb, "calendar range '{base}' must satisfy start < end");
            return Ok(match step_opt {
                Some(st) if st > 1 => {
                    let end = va + ((vb - va) / st) * st;
                    if end == va {
                        format!("{va:0width$}")
                    } else {
                        format!("{va:0width$}..{end:0width$}/{st}")
                    }
                }
                _ => format!("{va:0width$}..{vb:0width$}"),
            });
        }
        let v = parse_cal_num(base, min, max)?;
        if let Some(st) = step_opt {
            ensure!(
                v.checked_add(st).is_some_and(|next| next <= max),
                "calendar step '{st}' from {v} exceeds field maximum {max} in '{field}'"
            );
            if is_second_field && v == 0 && st == 1 {
                return Ok("*".to_string());
            }
            return Ok(format!("{v:0width$}/{st}"));
        }
        return Ok(format!("{v:0width$}"));
    }

    // Comma-separated numeric values: deduplicate and sort ascending to match
    // systemd 263 `calendar_spec_to_string` (`S13`), rejecting mixed range/step
    // lists whose coalescing semantics could diverge.
    let mut vals = BTreeSet::new();
    for part in parts {
        ensure!(
            !part.is_empty() && !part.contains("..") && !part.contains('/'),
            "unsupported comma-list calendar element '{part}' in '{field}'"
        );
        vals.insert(parse_cal_num(part, min, max)?);
    }
    let formatted: Vec<String> = vals.into_iter().map(|v| format!("{v:0width$}")).collect();
    Ok(formatted.join(","))
}

fn parse_cal_num(s: &str, min: u32, max: u32) -> Result<u32> {
    ensure!(
        !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()),
        "invalid calendar number '{s}'"
    );
    let v: u32 = s.parse().context("parsing calendar number")?;
    ensure!(
        (min..=max).contains(&v),
        "calendar value {v} out of range {min}..={max}"
    );
    Ok(v)
}

/// Validates and parses a finite positive systemd monotonic timespan for
/// `OnActiveSec=` into microseconds (`S6`, `S13`). Accepts space-separated
/// positive `<N>(us|ms|s|m|h|d|w)` terms, rejecting newlines, continuations,
/// specifiers, zero durations, and overflow.
pub fn parse_systemd_timespan_usec(expr: &str) -> Result<u64> {
    ensure!(
        !expr.is_empty() && expr.len() <= 128 && expr == expr.trim(),
        "OnActiveSec timespan '{expr}' must be non-empty, <=128 bytes, without leading/trailing whitespace"
    );
    ensure!(
        !expr.ends_with('\\') && !expr.bytes().any(|b| b.is_ascii_control()),
        "OnActiveSec timespan '{expr}' contains control characters or line continuation"
    );
    let mut total_usec: u64 = 0;
    let mut terms = 0usize;
    for token in expr.split(' ') {
        ensure!(
            !token.is_empty(),
            "OnActiveSec timespan '{expr}' contains consecutive spaces"
        );
        let split_at = token
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .with_context(|| format!("OnActiveSec token '{token}' missing unit suffix"))?;
        ensure!(
            split_at > 0,
            "OnActiveSec token '{token}' missing leading integer"
        );
        let value: u64 = token[..split_at]
            .parse()
            .with_context(|| format!("invalid OnActiveSec integer in '{token}'"))?;
        let mult: u64 = match &token[split_at..] {
            "us" => 1,
            "ms" => 1_000,
            "s" => 1_000_000,
            "m" => 60 * 1_000_000,
            "h" => 3_600 * 1_000_000,
            "d" => 86_400 * 1_000_000,
            "w" => 7 * 86_400 * 1_000_000,
            other => bail!("unsupported OnActiveSec unit suffix '{other}' in '{expr}'"),
        };
        let part = value
            .checked_mul(mult)
            .context("OnActiveSec timespan overflow")?;
        total_usec = total_usec
            .checked_add(part)
            .context("OnActiveSec total timespan overflow")?;
        terms += 1;
    }
    ensure!(
        terms > 0 && total_usec > 0,
        "OnActiveSec timespan '{expr}' must be positive"
    );
    Ok(total_usec)
}

/// Validates strict `RuntimeDirectory=` grammar (`M2_SPEC.md` §4.2, `R3-10`):
/// single relative token `^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)?$`,
/// rejecting whitespace, `:`, `%`, `$`, leading `/`, `.`, `..`, and reserved
/// top-level roots (`loam`, `systemd`, `dbus`, `udev`, `lock`, `log`, `user`,
/// `credentials`).
pub fn validate_strict_runtime_directory(dir: &str) -> Result<()> {
    ensure!(
        !dir.is_empty() && !dir.starts_with('/') && !dir.ends_with('/'),
        "RuntimeDirectory '{dir}' must be a non-empty relative path"
    );
    ensure!(
        !dir.contains(|c: char| c.is_ascii_whitespace() || c == ':' || c == '%' || c == '$'),
        "RuntimeDirectory '{dir}' contains forbidden separator/specifier characters"
    );
    let parts: Vec<&str> = dir.split('/').collect();
    ensure!(
        parts.len() == 1 || parts.len() == 2,
        "RuntimeDirectory '{dir}' must have 1 or 2 path segments"
    );
    for seg in &parts {
        ensure!(
            is_valid_runtime_dir_segment(seg),
            "RuntimeDirectory segment '{seg}' in '{dir}' violates ^[a-z0-9][a-z0-9._-]*$"
        );
    }
    ensure!(
        !FORBIDDEN_RUNTIME_DIR_ROOTS.contains(&parts[0]),
        "RuntimeDirectory '{dir}' targets reserved runtime namespace '{}'",
        parts[0]
    );
    Ok(())
}

fn is_valid_runtime_dir_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty() || seg == "." || seg == ".." {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates strict `ListenStream=` / `PathExists=` / runtime socket grammar
/// (`M2_SPEC.md` §4.2, `R3-10`): canonical absolute path matching
/// `^/run/[a-z0-9][a-z0-9._-]*(/[a-z0-9A-Za-z._-]+)+$`, rejecting `/var/run*`,
/// `..`, `.`, `//`, `%`, `$`, whitespace, and reserved `/run` namespaces.
pub fn validate_strict_runtime_socket_or_path(path: &str) -> Result<()> {
    ensure!(
        !path.contains(|c: char| c.is_ascii_whitespace()
            || c.is_ascii_control()
            || c == '%'
            || c == '$'),
        "runtime path '{path}' contains forbidden whitespace, control, or specifier characters"
    );
    let Some(rest) = path.strip_prefix("/run/") else {
        bail!(
            "runtime socket/path '{path}' must reside strictly under /run/<namespace>/<name> (never /var/run)"
        );
    };
    ensure!(
        !rest.contains("//") && !rest.ends_with('/'),
        "runtime path '{path}' must be normalized without '//' or trailing '/'"
    );
    let parts: Vec<&str> = rest.split('/').collect();
    ensure!(
        parts.len() >= 2,
        "runtime path '{path}' must include a managed subdirectory under /run/<ns>/<file>"
    );
    ensure!(
        is_valid_runtime_dir_segment(parts[0]),
        "runtime path '{path}' top-level dir '{}' violates ^[a-z0-9][a-z0-9._-]*$",
        parts[0]
    );
    ensure!(
        !FORBIDDEN_RUN_SOCKET_ROOTS.contains(&parts[0]),
        "runtime path '{path}' targets reserved /run/{} namespace",
        parts[0]
    );
    for seg in &parts[1..] {
        ensure!(
            !seg.is_empty()
                && *seg != "."
                && *seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            "runtime path '{path}' has invalid segment '{seg}'"
        );
    }
    Ok(())
}

/// Validates a live-managed `/etc` relative path (`etc_rel_path`, without
/// leading `/etc/`) per `CANON.md` §5 and `M2_SPEC.md` §4.2 & §5.1 (`S4`, `R3-10`).
pub fn validate_live_etc_rel_path(rel: &str) -> Result<()> {
    ensure!(
        !rel.is_empty() && !rel.starts_with('/') && !rel.ends_with('/') && !rel.contains("//"),
        "live /etc relative path '{rel}' must be a normalized non-empty relative path"
    );
    let segments: Vec<&str> = rel.split('/').collect();
    for seg in &segments {
        ensure!(
            !seg.is_empty()
                && *seg != "."
                && *seg != ".."
                && !seg.contains('\0')
                && !seg.chars().any(|c| c.is_ascii_control()),
            "unsafe segment '{seg}' in live /etc path '{rel}'"
        );
    }
    let first = segments[0];
    if matches!(
        first,
        ".loam-etc-trash"
            | "passwd"
            | "group"
            | "shadow"
            | "gshadow"
            | "subuid"
            | "subgid"
            | "nsswitch.conf"
            | "fstab"
            | "crypttab"
            | "machine-id"
            | "ld.so.cache"
            | "ld.so.conf"
            | "ld.so.conf.d"
            | "ld.so.preload"
            | "udev"
            | "modprobe.d"
            | "modules-load.d"
            | "sysctl.conf"
            | "sysctl.d"
            | "tmpfiles.d"
            | "sysusers.d"
            | "binfmt.d"
            | "pam.d"
            | "security"
            | "ssl"
            | "ca-certificates"
            | "hostname"
            | "os-release"
            | "localtime"
            | "adjtime"
    ) {
        bail!("live /etc path '{rel}' targets boot-critical or reserved path '{first}'");
    }
    if first == "systemd" {
        ensure!(
            segments.len() == 3 && segments[1] == "user.conf.d" && segments[2].ends_with(".conf"),
            "live /etc/systemd path '{rel}' is prohibited (only /etc/systemd/user.conf.d/*.conf is allowed in M2)"
        );
    }
    Ok(())
}

/// Quotes a `KEY=VALUE` assignment for systemd `Environment=` per
/// `systemd.exec(5)`: wraps in double quotes, escapes `\` and `"`, doubles `%`
/// (`%%`) to prevent specifier expansion, and rejects ASCII control characters.
pub fn systemd_quote_env_assignment(key: &str, value: &str) -> Result<String> {
    ensure!(
        !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
        "invalid systemd Environment key '{key}'"
    );
    ensure!(
        !value.bytes().any(|b| b.is_ascii_control()),
        "systemd Environment value for '{key}' must not contain control characters"
    );
    let mut out = String::with_capacity(key.len() + value.len() + 4);
    out.push('"');
    out.push_str(key);
    out.push('=');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// Resolves the topological load order of kernel modules from finalized
/// `modules.dep` and `modules.builtin`, skipping any module already built in.
/// Returns relative paths under `usr/lib/modules/<rel>/` (e.g.
/// `kernel/fs/netfs/netfs.ko.zst`) in dependency-first load order.
pub fn resolve_modules_dep_order(
    modules_dep: &str,
    modules_builtin: &str,
    requested_names: &[&str],
) -> Result<Vec<String>> {
    let builtins: BTreeSet<String> = modules_builtin
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(module_canonical_name)
        .collect();

    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    let mut deps_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in modules_dep.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((mod_path, deps_str)) = trimmed.split_once(':') else {
            bail!("malformed modules.dep line: '{trimmed}'");
        };
        let mod_path = mod_path.trim().to_string();
        let deps: Vec<String> = deps_str
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        let name = module_canonical_name(&mod_path);
        by_name.insert(name, mod_path.clone());
        deps_map.insert(mod_path, deps);
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();

    for req in requested_names {
        let canon = req.replace('-', "_");
        if builtins.contains(&canon) {
            continue;
        }
        let mod_path = by_name
            .get(&canon)
            .with_context(|| {
                format!("requested module '{req}' not found in modules.dep or modules.builtin")
            })?
            .clone();
        visit_module(
            &mod_path,
            &deps_map,
            &mut visiting,
            &mut visited,
            &mut order,
        )?;
    }

    Ok(order)
}

fn visit_module(
    mod_path: &str,
    deps_map: &BTreeMap<String, Vec<String>>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    order: &mut Vec<String>,
) -> Result<()> {
    if visited.contains(mod_path) {
        return Ok(());
    }
    ensure!(
        visiting.insert(mod_path.to_string()),
        "cycle detected in modules.dep involving '{mod_path}'"
    );
    if let Some(deps) = deps_map.get(mod_path) {
        for dep in deps {
            ensure!(
                deps_map.contains_key(dep),
                "dependency '{dep}' of '{mod_path}' missing from modules.dep"
            );
            visit_module(dep, deps_map, visiting, visited, order)?;
        }
    }
    visiting.remove(mod_path);
    visited.insert(mod_path.to_string());
    order.push(mod_path.to_string());
    Ok(())
}

fn module_canonical_name(path: &str) -> String {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let stripped = fname
        .strip_suffix(".ko.zst")
        .or_else(|| fname.strip_suffix(".ko.xz"))
        .or_else(|| fname.strip_suffix(".ko.gz"))
        .or_else(|| fname.strip_suffix(".ko"))
        .unwrap_or(fname);
    stripped.replace('-', "_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_systemd_exec_args_and_rejects_control_chars_and_bad_directives() {
        assert_eq!(
            systemd_quote_exec_arg("hello world \"100%\" $HOME \\x").unwrap(),
            "\"hello world \\\"100%%\\\" $$HOME \\\\x\""
        );
        assert_eq!(
            systemd_expected_loaded_exec_arg("price=$100%"),
            "price=$$100%"
        );
        assert_eq!(parse_systemd_timespan_usec("1m 30s").unwrap(), 90_000_000);
        assert_eq!(parse_systemd_timespan_usec("500ms").unwrap(), 500_000);
        assert!(parse_systemd_timespan_usec("1s\nExecStart=/bin/sh").is_err());
        assert!(parse_systemd_timespan_usec("1s \\").is_err());
        assert_eq!(
            canonicalize_systemd_on_calendar("daily").unwrap(),
            "*-*-* 00:00:00"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("weekly").unwrap(),
            "Mon *-*-* 00:00:00"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("Fri,Mon *-*-* 08:00").unwrap(),
            "Mon,Fri *-*-* 08:00:00"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* *:0/15:00").unwrap(),
            "*-*-* *:00/15:00"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("Mon..Fri *-*-* 08:00:00 UTC").unwrap(),
            "Mon..Fri *-*-* 08:00:00 UTC"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("Mon..Sun *-*-* 00:00").unwrap(),
            "*-*-* 00:00:00"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* 9,3,9:0").unwrap(),
            "*-*-* 03,09:00:00"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* *:*:00/1").unwrap(),
            "*-*-* *:*:*"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* *:*:00/2").unwrap(),
            "*-*-* *:*:00/2"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* *:00/1:00").unwrap(),
            "*-*-* *:00/1:00"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* *:*:00..59").unwrap(),
            "*-*-* *:*:00..59"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* *:*:00..59/1").unwrap(),
            "*-*-* *:*:00..59"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* *:*:00..59/2").unwrap(),
            "*-*-* *:*:00..58/2"
        );
        assert_eq!(
            canonicalize_systemd_on_calendar("*-*-* *:00..01/5:00").unwrap(),
            "*-*-* *:00:00"
        );
        assert!(canonicalize_systemd_on_calendar("*-*-* *:*:00/60").is_err());
        assert!(canonicalize_systemd_on_calendar("*-*-* 01..03,05:00:00").is_err());
        assert!(validate_systemd_on_calendar("*-*-* 02:00:00").is_ok());
        assert!(validate_systemd_on_calendar("daily\n[Service]").is_err());
        assert!(validate_systemd_on_calendar("daily \\").is_err());
        assert!(systemd_quote_exec_arg("line1\nExecStartPost=/bin/evil").is_err());
        assert!(validate_service_message("hello with spaces & quotes!").is_ok());
        assert!(validate_service_message("bad\ninjection").is_err());
        assert!(validate_runtime_socket("/run/m1-probe/probe.sock").is_ok());
        assert!(validate_runtime_socket("/run/m1-probe/../escape.sock").is_err());
        assert!(validate_runtime_socket("/run/m1-probe/sub/probe.sock").is_err());
        assert!(validate_runtime_socket("/run/systemd/notify").is_err());
        assert!(validate_runtime_socket("/tmp/outside.sock").is_err());
        assert!(validate_runtime_socket("/run/m1-probe/has space.sock").is_err());
        assert_eq!(validate_finite_stop_timeout("15s").unwrap(), 15);
        assert!(validate_finite_stop_timeout("infinity").is_err());
        assert!(validate_finite_stop_timeout("15s\nUser=root").is_err());
        assert!(validate_unit_name("m1-probe.service").is_ok());
        assert!(validate_unit_name("../evil.service").is_err());
    }

    #[test]
    fn calendar_non_range_step_enforces_systemd_263_remaining_range() {
        for (expr, want) in [
            ("*-*-* *:*:00/59", "*-*-* *:*:00/59"),
            ("*-*-* *:*:01/58", "*-*-* *:*:01/58"),
            ("*-*-* *:*:30/29", "*-*-* *:*:30/29"),
            ("*-*-* *:*:58/1", "*-*-* *:*:58/1"),
            ("*-*-* 22/1:00:00", "*-*-* 22/1:00:00"),
            ("*-01/11-* 00:00:00", "*-01/11-* 00:00:00"),
            ("*-*-01/30 00:00:00", "*-*-01/30 00:00:00"),
            ("*-*-30/1 00:00:00", "*-*-30/1 00:00:00"),
            ("2026/100-01-01 00:00:00", "2026/100-01-01 00:00:00"),
        ] {
            assert_eq!(canonicalize_systemd_on_calendar(expr).unwrap(), want);
        }
        for bad in [
            "*-*-* *:*:00/60",
            "*-*-* *:*:01/59",
            "*-*-* *:*:30/30",
            "*-*-* *:*:58/2",
            "*-*-* *:*:59/1",
            "*-*-* *:59/2:00",
            "*-*-* 23/1:00:00",
            "*-01/12-* 00:00:00",
            "*-12/1-* 00:00:00",
            "*-*-01/31 00:00:00",
            "*-*-31/1 00:00:00",
            "9999/1-01-01 00:00:00",
        ] {
            assert!(
                canonicalize_systemd_on_calendar(bad).is_err(),
                "expected pinned systemd 263-1 rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn resolves_modules_dep_topological_order_and_skips_builtins() {
        let dep = "\
kernel/fs/netfs/netfs.ko.zst:
kernel/fs/erofs/erofs.ko.zst: kernel/fs/netfs/netfs.ko.zst
kernel/fs/overlayfs/overlay.ko.zst:
kernel/net/9p/9pnet.ko.zst:
kernel/net/9p/9pnet_virtio.ko.zst: kernel/net/9p/9pnet.ko.zst
kernel/fs/9p/9p.ko.zst: kernel/fs/netfs/netfs.ko.zst kernel/net/9p/9pnet.ko.zst
";
        let builtins = "kernel/fs/ext4/ext4.ko\nkernel/drivers/block/virtio_blk.ko\n";
        let order = resolve_modules_dep_order(
            dep,
            builtins,
            &["ext4", "erofs", "overlay", "9p", "9pnet-virtio"],
        )
        .unwrap();
        assert_eq!(
            order,
            vec![
                "kernel/fs/netfs/netfs.ko.zst",
                "kernel/fs/erofs/erofs.ko.zst",
                "kernel/fs/overlayfs/overlay.ko.zst",
                "kernel/net/9p/9pnet.ko.zst",
                "kernel/fs/9p/9p.ko.zst",
                "kernel/net/9p/9pnet_virtio.ko.zst",
            ]
        );
        assert!(resolve_modules_dep_order(dep, builtins, &["missing_mod"]).is_err());
    }
}
