//! Test-quality pre-commit hints (AG-TEST-001, `guard-rules.md` §7,
//! `quality-gate` SKILL.md §2/§14, `correctness-assurance`).
//!
//! Norm: "mockだけでboundary contractを再現したtestをreal integration test
//! と偽らない" (`quality-gate` §2) — integration / E2E / contract tests must
//! exercise real boundaries, assert their outcomes, and never swallow
//! failures. AG-TEST-001 reports advisory warning hints (never blocking,
//! exit stays 0, not waiver-eligible: registry column `N/A (warning)`) for:
//!
//! - mock-heavy composition: `vi.mock(` / `jest.mock(` / `sinon.stub(`
//!   present with no real boundary-call evidence
//! - assertion-less test blocks
//! - empty `catch {}` swallowing failures
//!
//! Documented narrow readings of the registry wording:
//!
//! - Scope: tracked files whose basename or any directory segment contains
//!   `integration`, `e2e`, or `contract` (case-insensitive) **and** whose
//!   extension is a source/test extension (`.ts`, `.tsx`, `.js`, `.jsx`,
//!   `.mts`, `.cts`, `.mjs`, `.cjs`, `.py`, `.rb`, `.go`, `.rs`, `.java`,
//!   `.kt`, `.php`, `.cs`). This keeps prose docs (e.g. an
//!   `integration-guide.md`) out of scope.
//! - "Real boundary-call evidence" is a fixed allowlist of network / DB /
//!   client call tokens (`fetch(`, `axios`, `reqwest`, `httpx`, `requests.`,
//!   `psql`, `mysql`, `postgres`, `sqlite`, `redis`, `sqlx`, `diesel`,
//!   `pool.query`, `db.`, `query(`, `connect(`). The hint is heuristic by
//!   design: it is a warning, not a failure.
//! - Assertion-less detection is window-based: from a test-block
//!   declaration to the next declaration (or EOF), with no assertion
//!   token. JS/TS declarations are `it(` / `test(` with a string literal
//!   first argument; Rust declarations are `#[test]` functions. Rust
//!   bodies may satisfy the check via `assert*`, `expect(`, `panic!`,
//!   `should_panic`, `.unwrap()`, or a `Result` return/error propagation.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// Source/test extensions in AG-TEST-001 scope.
const CODE_EXTENSIONS: &[&str] = &[
    ".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs", ".py", ".rb", ".go", ".rs",
    ".java", ".kt", ".php", ".cs",
];

static MOCK_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:vi|jest)\s*\.\s*mock\s*\(|\bsinon\s*\.\s*stub\s*\(").unwrap()
});

/// Fixed allowlist of real boundary-call evidence tokens (see module doc).
const BOUNDARY_EVIDENCE: &[&str] = &[
    "fetch(",
    "axios",
    "reqwest",
    "httpx",
    "requests.",
    "psql",
    "mysql",
    "postgres",
    "sqlite",
    "redis",
    "sqlx",
    "diesel",
    "pool.query",
    "db.",
    "query(",
    "connect(",
];

/// JS test declarations start the (trimmed) line: `it(`/`test(` mid-line
/// is a method call (`expect(re).test('...')`) or fixture text, not a
/// declaration (guard#155).
static JS_TEST_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^(?:it|test)\s*\(\s*["'`]"#).unwrap());

static RUST_TEST_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#\[\s*test\s*\]").unwrap());

/// The test's own title (first quoted string of a JS declaration) — not
/// assertion evidence: `it('should load', () => {})` must stay flagged.
/// The closing quote matches the opening one and `\`-escapes are
/// honored, so a title like `"user's settings should load"` is stripped
/// whole instead of stopping at the apostrophe (round-2 thread 10).
static JS_TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`"#).unwrap()
});

/// The test's own function name (`fn test_assertion`) — not assertion
/// evidence: an empty body named after an assertion token must stay
/// flagged.
static RUST_FN_NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfn\s+\w+").unwrap());

/// Assertion tokens that satisfy the assertion-less check.
const JS_ASSERTIONS: &[&str] = &[
    "expect(",
    "assert",
    "should",
    "toBe",
    "toEqual",
    "toMatch",
    "verify(",
    "toMatchSnapshot",
    "t.is",
    "t.deepEqual",
];

/// Project-local expect helpers (`expectCase(`, `expectRouteOutcome(`)
/// are assertion evidence just like `expect(` itself (guard#155).
static JS_EXPECT_HELPER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bexpect(?:[A-Z]\w*)?\s*\(").unwrap());

/// Assertion tokens that satisfy the assertion-less check in Rust test
/// bodies.
const RUST_ASSERTIONS: &[&str] = &[
    "assert",
    "expect(",
    "panic!",
    "should_panic",
    "-> Result",
    "Result<",
    ".unwrap()",
    "unwrap_or",
];

static EMPTY_CATCH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}").unwrap());

/// AG-TEST-001: advisory warning hints for integration / e2e / contract
/// test files. Warnings never fail the run (exit stays 0).
pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations: Vec<AgViolation> = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        if !in_scope(&entry.path) {
            continue;
        }
        let text = match read_index_text(snapshot, cwd, &entry.path) {
            None => continue,
            Some(Err(_)) => continue,
            Some(Ok(t)) => t,
        };
        if MOCK_DECLARATION.is_match(&text) && !BOUNDARY_EVIDENCE.iter().any(|t| text.contains(t)) {
            violations.push(AgViolation::warning(
                AgRuleId::AgTest001,
                &entry.path,
                "integration/E2E test composes mocks without real boundary-call evidence; do not present mock-only tests as real integration coverage",
            ));
        }
        for line in assertionless_blocks(&text) {
            violations.push(
                AgViolation::warning(
                    AgRuleId::AgTest001,
                    &entry.path,
                    "test block contains no assertion; a test that cannot fail proves nothing",
                )
                .at_line(line),
            );
        }
        for m in EMPTY_CATCH.find_iter(&text) {
            let line = text[..m.start()].bytes().filter(|b| *b == b'\n').count() as u32 + 1;
            violations.push(
                AgViolation::warning(
                    AgRuleId::AgTest001,
                    &entry.path,
                    "empty `catch {}` swallows the failure; handle or propagate the error",
                )
                .at_line(line),
            );
        }
    }
    violations
}

/// AG-TEST-001 scope: name matching `*integration*` / `*e2e*` /
/// `*contract*` (basename or directory segment, case-insensitive) on a
/// source/test file.
pub(super) fn in_scope(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase();
    if !CODE_EXTENSIONS.iter().any(|e| lowered.ends_with(e)) {
        return false;
    }
    lowered
        .split('/')
        .any(|seg| seg.contains("integration") || seg.contains("e2e") || seg.contains("contract"))
}

/// 1-based declaration lines of test blocks with no assertion token in
/// their window (declaration to the next declaration, or EOF).
fn assertionless_blocks(text: &str) -> Vec<u32> {
    let lines: Vec<&str> = text.lines().collect();
    let mut declarations: Vec<(usize, bool)> = Vec::new(); // (line index, is_rust)
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        if RUST_TEST_DECLARATION.is_match(line) {
            declarations.push((i, true));
        } else if !trimmed.starts_with('#') && JS_TEST_DECLARATION.is_match(trimmed) {
            declarations.push((i, false));
        }
    }
    let mut hits: Vec<u32> = Vec::new();
    for (n, (i, is_rust)) in declarations.iter().enumerate() {
        let end = declarations
            .get(n + 1)
            .map(|(e, _)| *e)
            .unwrap_or(lines.len());
        let mut window = lines[*i..end].join("\n");
        // The test's own title / function name sits at the head of the
        // window and is not assertion evidence: `it('should load', ...)`
        // and `fn test_assertion() {}` must still be flagged when the body
        // has no assertion.
        let blank = if *is_rust {
            RUST_FN_NAME_RE.find(&window).map(|m| m.range())
        } else {
            JS_TITLE_RE.find(&window).map(|m| m.range())
        };
        if let Some(range) = blank {
            window.replace_range(range, "");
        }
        let tokens: &[&str] = if *is_rust {
            RUST_ASSERTIONS
        } else {
            JS_ASSERTIONS
        };
        let asserted = tokens.iter().any(|t| window.contains(t))
            || (!*is_rust && JS_EXPECT_HELPER.is_match(&window));
        if !asserted {
            hits.push(*i as u32 + 1);
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_title_is_stripped_through_matching_quote() {
        // The title's apostrophe must not truncate the strip: the leftover
        // `should load` is not assertion evidence.
        let js = "it(\"user's settings should load\", () => {});\nit('loads', () => {\n  expect(1).toBe(1);\n});\n";
        assert_eq!(assertionless_blocks(js), vec![1]);
        // An escaped quote of the same kind inside the title is skipped.
        let esc = "it(\"say \\\"should\\\" now\", () => {});\n";
        assert_eq!(assertionless_blocks(esc), vec![1]);
        // A backtick title containing other quote kinds is stripped whole.
        let bt = "it(`says \"should\"`, () => {});\n";
        assert_eq!(assertionless_blocks(bt), vec![1]);
        // A real body assertion after a quoted title still counts.
        let body = "it(\"user's settings should load\", () => {\n  expect(x).toBe(1);\n});\n";
        assert!(assertionless_blocks(body).is_empty());
    }

    #[test]
    fn scope_matches_naming_on_basename_and_directory() {
        for p in [
            "tests/integration/api.spec.ts",
            "src/e2e/login.e2e.ts",
            "tests/contract/schema.test.ts",
            "test/INTEGRATION_flow.py",
            "services/E2E/check.go",
        ] {
            assert!(in_scope(p), "{p} should be in scope");
        }
    }

    #[test]
    fn scope_excludes_other_names_and_prose() {
        for p in [
            "tests/unit/api.spec.ts",
            "docs/integration-guide.md",
            "src/contract.rs.tmp",
            "e2e-screenshot.png",
        ] {
            assert!(!in_scope(p), "{p} should not be in scope");
        }
    }

    #[test]
    fn assertionless_js_block_is_flagged() {
        let text = "it('loads the page', async () => {\n  const r = await load();\n  log(r);\n});\n\nit('asserts', () => {\n  expect(1).toBe(1);\n});\n";
        assert_eq!(assertionless_blocks(text), vec![1]);
    }

    #[test]
    fn midline_calls_and_fixture_strings_are_not_declarations() {
        // `.test('...')` method calls inside an assertion must not split
        // the enclosing test's assertion window (guard#155).
        let js = "it('matches icons', () => {\n  expect(re.test('public/icons/one.png')).toBe(true);\n  expect(re.test('public/icons/two.png')).toBe(false);\n});\n";
        assert!(assertionless_blocks(js).is_empty());
        // Fixture strings containing test-shaped text are data, not
        // declarations.
        let fixture = "test('rejects comment-only case', () => {\n  const files = { 'x.test.ts': \"it('case-b', …)\" };\n  assert.deepEqual(check(files), []);\n});\n";
        assert!(assertionless_blocks(fixture).is_empty());
        // A genuinely assertion-less block is still flagged.
        let empty = "test('does nothing', () => {\n  const x = 1;\n});\n";
        assert_eq!(assertionless_blocks(empty), vec![1]);
        // Project-local expect helpers count as assertion evidence.
        let helper = "it('public-home', async () => expectCase('public-home', '/'));\nfor (const r of routes) {\n  it(`anon ${r}`, async () => {\n    expectRouteOutcome(res, r);\n  });\n}\n";
        assert!(assertionless_blocks(helper).is_empty());
        // `expectation(`-style non-assertion names do not count.
        let nonassert = "it('computes', () => {\n  const expectation(x);\n});\n";
        assert_eq!(assertionless_blocks(nonassert), vec![1]);
    }

    #[test]
    fn assertionless_rust_block_is_flagged() {
        let text = "#[test]\nfn quiet_case() {\n  let x = 1;\n  log(x);\n}\n\n#[test]\nfn with_assert() {\n  assert_eq!(1, 1);\n}\n";
        assert_eq!(assertionless_blocks(text), vec![1]);
    }

    #[test]
    fn empty_catch_is_detected_with_line() {
        let text = "try {\n  run();\n} catch (e) {}\ntry {\n  run();\n} catch {\n}\n";
        let mut violations = Vec::new();
        for m in EMPTY_CATCH.find_iter(text) {
            let line = text[..m.start()].bytes().filter(|b| *b == b'\n').count() as u32 + 1;
            violations.push(line);
        }
        assert_eq!(violations, vec![3, 6]);
    }

    #[test]
    fn non_empty_catch_is_not_flagged() {
        assert!(!EMPTY_CATCH.is_match("} catch (e) {\n  log(e);\n}"));
    }

    #[test]
    fn title_and_fn_name_are_not_assertion_evidence() {
        // The JS title contains `should`; the block body has no assertion.
        let js = "it('should load', () => {});\nit('loads', () => {\n  expect(1).toBe(1);\n});\n";
        assert_eq!(assertionless_blocks(js), vec![1]);
        // The Rust fn name contains `assert`; the block body has no
        // assertion.
        let rust = "#[test]\nfn test_assertion() {}\n\n#[test]\nfn with_assert() {\n  assert_eq!(1, 1);\n}\n";
        assert_eq!(assertionless_blocks(rust), vec![1]);
    }
}
