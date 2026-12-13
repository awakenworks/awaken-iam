//! Project automation and mechanical guardrail enforcement.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Debug, Clone)]
struct Package {
    name: String,
    deps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Violation {
    guardrail: &'static str,
    message: String,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("guardrail-lints") => {
            run_guardrail_lints(args.iter().any(|a| a == "--self-check"))
        }
        Some("check-migrations") => run_check_migrations_audit(),
        Some("help" | "--help" | "-h") => {
            print_help();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("xtask: unknown command `{other}`\n");
            print_help();
            ExitCode::FAILURE
        }
    }
}

fn print_help() {
    println!(
        "xtask — Awaken IAM automation\n\n\
         USAGE:\n    \
         cargo run -p xtask -- <command>\n\n\
         COMMANDS:\n    \
         guardrail-lints              run every guardrail over the workspace\n    \
         guardrail-lints --self-check verify the enforcers against synthetic input\n    \
         check-migrations --audit     audit migration bundles for portable DDL compliance\n    \
         help                         print this message"
    );
}

/// Run the migration DDL audit by invoking the dedicated cargo test.
///
/// The actual rule-checking lives in `migration::tests::check_migrations_audit_passes`
/// (in `awaken-iam-server`) so the audit runs against the real runtime bundles, not
/// a text approximation. This command is the named entry point for the pre-push hook
/// and for developers who want to run just the audit.
fn run_check_migrations_audit() -> ExitCode {
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = Command::new(&cargo)
        .args([
            "test",
            "--package",
            "awaken-iam-server",
            "--lib",
            "--",
            "migration::tests::check_migrations_audit_passes",
            "--nocapture",
        ])
        .status();
    match status {
        Ok(s) if s.success() => {
            println!("check-migrations --audit: ok");
            ExitCode::SUCCESS
        }
        Ok(_) => {
            eprintln!("check-migrations --audit: audit test failed");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("check-migrations --audit: cannot spawn cargo: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_guardrail_lints(self_check: bool) -> ExitCode {
    if self_check {
        return match self_check_enforcers() {
            Ok(()) => {
                println!("guardrail self-check: ok");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("guardrail self-check FAILED: {message}");
                ExitCode::FAILURE
            }
        };
    }

    let packages = match load_workspace_packages() {
        Ok(packages) => packages,
        Err(message) => {
            eprintln!("xtask: could not read workspace metadata: {message}");
            return ExitCode::FAILURE;
        }
    };

    let workspace_root = workspace_root();

    let mut violations = Vec::new();
    violations.extend(check_contract_boundary(&packages));
    violations.extend(check_core_server_boundary(&packages));
    violations.extend(check_client_server_boundary(&packages));
    violations.extend(check_no_product_runtime_deps(&packages));
    match check_neutrality_guard(&workspace_root) {
        Ok(found) => violations.extend(found),
        Err(message) => {
            eprintln!("xtask: G6a neutrality scan failed: {message}");
            return ExitCode::FAILURE;
        }
    }
    match check_org_privacy_table_coverage(&workspace_root) {
        Ok(found) => violations.extend(found),
        Err(message) => {
            eprintln!("xtask: G6b privacy-table scan failed: {message}");
            return ExitCode::FAILURE;
        }
    }

    if violations.is_empty() {
        println!("guardrail-lints: ok ({} packages checked)", packages.len());
        ExitCode::SUCCESS
    } else {
        for v in &violations {
            eprintln!("[{}] {}", v.guardrail, v.message);
        }
        eprintln!("\nguardrail-lints: {} violation(s)", violations.len());
        ExitCode::FAILURE
    }
}

fn check_contract_boundary(packages: &[Package]) -> Vec<Violation> {
    find_forbidden_deps(
        packages,
        "G1",
        "awaken-iam-contract",
        &["awaken-iam-core", "awaken-iam-client", "awaken-iam-server"],
    )
}

fn check_core_server_boundary(packages: &[Package]) -> Vec<Violation> {
    find_forbidden_deps(packages, "G2", "awaken-iam-core", &["awaken-iam-server"])
}

fn check_client_server_boundary(packages: &[Package]) -> Vec<Violation> {
    find_forbidden_deps(packages, "G3", "awaken-iam-client", &["awaken-iam-server"])
}

fn check_no_product_runtime_deps(packages: &[Package]) -> Vec<Violation> {
    let forbidden_prefixes = ["oversight-", "awaken-next-", "oversight-pack-hub-"];
    packages
        .iter()
        .filter(|pkg| pkg.name.starts_with("awaken-iam"))
        .flat_map(|pkg| {
            pkg.deps
                .iter()
                .filter(|dep| {
                    forbidden_prefixes
                        .iter()
                        .any(|prefix| dep.starts_with(prefix))
                })
                .map(move |dep| Violation {
                    guardrail: "G4",
                    message: format!(
                        "IAM crate `{}` must not depend on product runtime crate `{}`",
                        pkg.name, dep
                    ),
                })
        })
        .collect()
}

fn find_forbidden_deps(
    packages: &[Package],
    guardrail: &'static str,
    subject: &str,
    forbidden: &[&str],
) -> Vec<Violation> {
    packages
        .iter()
        .filter(|pkg| pkg.name == subject)
        .flat_map(|pkg| {
            pkg.deps
                .iter()
                .filter(|dep| forbidden.contains(&dep.as_str()))
                .map(move |dep| Violation {
                    guardrail,
                    message: format!("crate `{}` must not depend on `{}`", pkg.name, dep),
                })
        })
        .collect()
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask crate lives under workspace root")
        .to_path_buf()
}

/// Product-specific tokens forbidden inside neutral IAM production source (G6a, ADR-0033).
const FORBIDDEN_PRODUCT_TOKENS: &[&str] =
    &["oversight.", "claude_code.", "awaken-data::", "gov_ods"];

/// Neutral production crates scanned by G6a.
const NEUTRAL_CRATE_SRC_DIRS: &[&str] = &[
    "crates/awaken-iam-contract/src",
    "crates/awaken-iam-core/src",
    "crates/awaken-iam-server/src",
    "crates/awaken-iam-client/src",
];

/// Frozen file set allowed under `crates/awaken-iam-preset/src` (ADR-0033).
const FROZEN_PRESET_FILES: &[&str] = &["consumers.rs", "lib.rs", "role_catalog.rs"];

/// Tables with an `org_id` column in `store/bundles.rs` that are intentionally
/// not deleted directly by name in `store/sql/privacy.rs` (G6b, ADR-0033).
const ORG_PRIVACY_TABLE_ALLOWLIST: &[&str] = &[
    // Migration rebuild staging tables renamed to canonical tables in the same migration.
    "orgs_erasure_upgrade",
    "product_space_bindings_v2",
    "directory_fence_v2",
    // ADR-0016 canonical ownership/tombstone/idempotency coordinates retained on erasure
    // (payloads are redacted via resource_projection_streams and replay is denied by
    // terminal admission).
    "resource_projection_keys",
    "resource_projection_grant_owners",
    "resource_projection_edge_owners",
    "resource_projection_tombstones",
];

fn check_neutrality_guard(workspace_root: &Path) -> Result<Vec<Violation>, String> {
    let mut violations = Vec::new();
    for rel_dir in NEUTRAL_CRATE_SRC_DIRS {
        let dir = workspace_root.join(rel_dir);
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files)?;
        files.sort();
        for file in files {
            let file_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if file_name == "tests.rs" || file_name.ends_with("_tests.rs") {
                continue;
            }
            let source = fs::read_to_string(&file)
                .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            let label = file
                .strip_prefix(workspace_root)
                .unwrap_or(&file)
                .display()
                .to_string();
            violations.extend(check_neutrality_source(&label, &source));
        }
    }
    violations.extend(check_frozen_preset_files(
        &workspace_root.join("crates/awaken-iam-preset/src"),
    )?);
    Ok(violations)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn check_neutrality_source(path_label: &str, source: &str) -> Vec<Violation> {
    let mut violations = Vec::new();
    let mut pending_cfg_test = false;
    let mut cfg_test_brace_depth: usize = 0;
    let mut in_cfg_test_block = false;

    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();

        if in_cfg_test_block {
            cfg_test_brace_depth = update_brace_depth(cfg_test_brace_depth, trimmed);
            if cfg_test_brace_depth == 0 {
                in_cfg_test_block = false;
            }
            continue;
        }

        if pending_cfg_test {
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            pending_cfg_test = false;
            let open_depth = update_brace_depth(0, trimmed);
            if open_depth > 0 {
                in_cfg_test_block = true;
                cfg_test_brace_depth = open_depth;
            }
            continue;
        }

        if trimmed == "#[cfg(test)]" {
            pending_cfg_test = true;
            continue;
        }

        if trimmed.starts_with("//") {
            continue;
        }

        for token in FORBIDDEN_PRODUCT_TOKENS {
            if trimmed.contains(token) {
                violations.push(Violation {
                    guardrail: "G6a",
                    message: format!(
                        "{}:{}: neutral IAM production source must not hardcode product token `{}`",
                        path_label,
                        idx + 1,
                        token
                    ),
                });
            }
        }
    }
    violations
}

fn update_brace_depth(mut depth: usize, line: &str) -> usize {
    for ch in line.chars() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

fn check_frozen_preset_files(preset_src_dir: &Path) -> Result<Vec<Violation>, String> {
    let allowed: BTreeSet<&str> = FROZEN_PRESET_FILES.iter().copied().collect();
    let mut violations = Vec::new();
    let entries = fs::read_dir(preset_src_dir)
        .map_err(|e| format!("cannot list {}: {e}", preset_src_dir.display()))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("cannot read entry in {}: {e}", preset_src_dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        found.push(name);
    }
    found.sort();
    for name in found {
        if !allowed.contains(name.as_str()) {
            violations.push(Violation {
                guardrail: "G6a",
                message: format!(
                    "crates/awaken-iam-preset/src/{name}: awaken-iam-preset is frozen under ADR-0033; no new preset files may be added"
                ),
            });
        }
    }
    Ok(violations)
}

fn check_org_privacy_table_coverage(workspace_root: &Path) -> Result<Vec<Violation>, String> {
    let bundles_path = workspace_root.join("crates/awaken-iam-server/src/store/bundles.rs");
    let privacy_path = workspace_root.join("crates/awaken-iam-server/src/store/sql/privacy.rs");
    let bundles = fs::read_to_string(&bundles_path)
        .map_err(|e| format!("cannot read {}: {e}", bundles_path.display()))?;
    let privacy = fs::read_to_string(&privacy_path)
        .map_err(|e| format!("cannot read {}: {e}", privacy_path.display()))?;
    Ok(check_org_privacy_coverage_sources(&bundles, &privacy))
}

fn check_org_privacy_coverage_sources(
    bundles_source: &str,
    privacy_source: &str,
) -> Vec<Violation> {
    let allowlist: BTreeSet<&str> = ORG_PRIVACY_TABLE_ALLOWLIST.iter().copied().collect();
    let mut violations = Vec::new();
    for table in extract_org_id_tables(bundles_source) {
        let covered_in_privacy = privacy_source.contains(&format!("\"{table}\""));
        if !covered_in_privacy && !allowlist.contains(table.as_str()) {
            violations.push(Violation {
                guardrail: "G6b",
                message: format!(
                    "org_id table `{table}` declared in store/bundles.rs is not referenced in store/sql/privacy.rs or allowlisted in xtask"
                ),
            });
        }
    }
    violations
}

fn extract_org_id_tables(bundles_source: &str) -> Vec<String> {
    let prod = bundles_source
        .split("#[cfg(test)]")
        .next()
        .unwrap_or(bundles_source);
    let marker = "CREATE TABLE {prefix}_";
    let mut tables = BTreeSet::new();
    let mut offset = 0;

    while let Some(pos) = prod[offset..].find(marker) {
        let name_start = offset + pos + marker.len();
        let rest = &prod[name_start..];
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
            .count();
        let table_name = &rest[..name_len];
        let after_name = &rest[name_len..];
        if let Some(open_rel) = after_name.find('(') {
            let body_start = open_rel + 1;
            let mut depth = 1usize;
            let mut body_end = None;
            for (i, ch) in after_name[body_start..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            body_end = Some(body_start + i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(end) = body_end {
                let body = &after_name[body_start..end];
                if contains_identifier(body, "org_id") && !table_name.is_empty() {
                    tables.insert(table_name.to_owned());
                }
                offset = name_start + name_len + end + 1;
                continue;
            }
        }
        offset = name_start + name_len;
    }

    tables.into_iter().collect()
}

fn contains_identifier(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(needle) {
        let start = offset + pos;
        let end = start + needle.len();
        let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        offset = end;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn load_workspace_packages() -> Result<Vec<Package>, String> {
    let output = Command::new(env::var("CARGO").as_deref().unwrap_or("cargo"))
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
        .map_err(|e| format!("failed to spawn cargo: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    parse_packages(&json)
}

fn parse_packages(json: &serde_json::Value) -> Result<Vec<Package>, String> {
    let packages = json
        .get("packages")
        .and_then(|p| p.as_array())
        .ok_or("metadata has no `packages` array")?;
    Ok(packages
        .iter()
        .filter_map(|pkg| {
            let name = pkg.get("name")?.as_str()?.to_owned();
            let deps = pkg
                .get("dependencies")?
                .as_array()?
                .iter()
                .filter_map(|d| Some(d.get("name")?.as_str()?.to_owned()))
                .collect();
            Some(Package { name, deps })
        })
        .collect())
}

fn self_check_enforcers() -> Result<(), String> {
    let clean = vec![
        Package {
            name: "awaken-iam-contract".into(),
            deps: vec!["serde".into()],
        },
        Package {
            name: "awaken-iam-core".into(),
            deps: vec!["awaken-iam-contract".into()],
        },
        Package {
            name: "awaken-iam-client".into(),
            deps: vec!["awaken-iam-contract".into()],
        },
    ];
    if !check_contract_boundary(&clean).is_empty()
        || !check_core_server_boundary(&clean).is_empty()
        || !check_client_server_boundary(&clean).is_empty()
        || !check_no_product_runtime_deps(&clean).is_empty()
    {
        return Err("guardrails flagged a clean workspace".into());
    }

    let dirty_contract = vec![Package {
        name: "awaken-iam-contract".into(),
        deps: vec!["awaken-iam-server".into()],
    }];
    if check_contract_boundary(&dirty_contract).len() != 1 {
        return Err("G1 did not catch contract -> server dependency".into());
    }

    let dirty_core = vec![Package {
        name: "awaken-iam-core".into(),
        deps: vec!["awaken-iam-server".into()],
    }];
    if check_core_server_boundary(&dirty_core).len() != 1 {
        return Err("G2 did not catch core -> server dependency".into());
    }

    let dirty_client = vec![Package {
        name: "awaken-iam-client".into(),
        deps: vec!["awaken-iam-server".into()],
    }];
    if check_client_server_boundary(&dirty_client).len() != 1 {
        return Err("G3 did not catch client -> server dependency".into());
    }

    let dirty_runtime = vec![Package {
        name: "awaken-iam-core".into(),
        deps: vec!["oversight-server".into()],
    }];
    if check_no_product_runtime_deps(&dirty_runtime).len() != 1 {
        return Err("G4 did not catch IAM -> product runtime dependency".into());
    }

    let clean_source = r#"
//! Example doc comment mentioning oversight.approval.grant is allowed.
pub fn neutral() -> &'static str { "resource.read" }
#[cfg(test)]
mod tests {
    const TEST_ONLY: &str = "oversight.approval.grant";
}
"#;
    if !check_neutrality_source("clean.rs", clean_source).is_empty() {
        return Err("G6a flagged doc comments or #[cfg(test)] code".into());
    }
    let dirty_source = "pub const BAD: &str = \"oversight.issue.create\";\n";
    if check_neutrality_source("dirty.rs", dirty_source).len() != 1 {
        return Err("G6a did not catch hardcoded product token in production source".into());
    }

    let sample_bundles = r#"
const SQL: &str = "CREATE TABLE {prefix}_covered_items (id TEXT PRIMARY KEY, org_id TEXT NOT NULL);\n\
CREATE TABLE {prefix}_uncovered_items (id TEXT PRIMARY KEY, org_id TEXT NOT NULL);\n\
CREATE TABLE {prefix}_global_items (id TEXT PRIMARY KEY, label TEXT NOT NULL);";
"#;
    let sample_privacy = r#"self.table("covered_items")"#;
    let g6b = check_org_privacy_coverage_sources(sample_bundles, sample_privacy);
    if g6b.len() != 1 || !g6b[0].message.contains("uncovered_items") {
        return Err(format!("G6b did not catch uncovered org_id table: {g6b:?}"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforcer_self_check_passes() {
        self_check_enforcers().unwrap();
    }

    #[test]
    fn parse_packages_reads_names_and_deps() {
        let json = serde_json::json!({
            "packages": [
                { "name": "a", "dependencies": [ { "name": "b" } ] }
            ]
        });
        let pkgs = parse_packages(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "a");
        assert_eq!(pkgs[0].deps, vec!["b".to_string()]);
    }
}
