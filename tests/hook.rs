//! Hook / CLI contract tests (issue #12).
//!
//! Uses the real `guard` binary against real temporary Git repositories.
//! Global git config is isolated via `GIT_CONFIG_GLOBAL`; the guard config
//! dir via `GUARD_CONFIG_DIR`, so tests never touch the developer's actual
//! hook installation.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn guard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_guard")
}

struct Env {
    root: PathBuf,
    config_dir: PathBuf,
    git_config: PathBuf,
}

impl Env {
    fn new() -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("guard-hook-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let config_dir = base.join("config");
        let git_config = base.join("gitconfig");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(&git_config, "").unwrap();
        Self {
            root: base,
            config_dir,
            git_config,
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(guard_bin());
        cmd.env("GUARD_CONFIG_DIR", &self.config_dir)
            .env("GIT_CONFIG_GLOBAL", &self.git_config)
            .env("GIT_CONFIG_NOSYSTEM", "1");
        cmd
    }

    fn git_config_get(&self, key: &str) -> Option<String> {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", &self.git_config)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "--global", "--get", key])
            .output()
            .unwrap();
        if out.status.success() {
            Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            None
        }
    }

    fn git_config_set(&self, key: &str, value: &str) {
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", &self.git_config)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "--global", key, value])
            .status()
            .unwrap();
        assert!(status.success());
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed in {}", dir.display());
}

/// A git repo with the guard user config isolated.
struct Repo {
    root: PathBuf,
}

impl Repo {
    fn new(env: &Env) -> Self {
        let root = env.root.join("repo");
        fs::create_dir_all(&root).unwrap();
        git(&root, &["init", "-q"]);
        git(&root, &["config", "user.email", "test@example.com"]);
        git(&root, &["config", "user.name", "test"]);
        Self { root }
    }

    fn stage(&self, path: &str, content: &str) {
        let p = self.root.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        git(&self.root, &["add", "--", path]);
    }
}

/// Write a rule into the config dir's default `rules/` root.
fn write_rule(env: &Env, name: &str, json: &str) {
    let rules = env.config_dir.join("rules");
    fs::create_dir_all(rules.join(name).parent().unwrap()).unwrap();
    fs::write(rules.join(name), json).unwrap();
}

fn token_rule(map: &str) -> String {
    format!(
        r#"{{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {{"include": ["**"]}},
  "checks": [{{"engine": "builtin", "checker": "path.token", "granularity": "file-local", "config": {{"map": {map}, "match": "any-segment"}}}}],
  "examples": {{"valid": [], "invalid": []}},
  "message": "{{path}}: denied token"
}}"#
    )
}

fn run_guard(env: &Env, args: &[&str], cwd: &Path) -> Output {
    env.command().args(args).current_dir(cwd).output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

#[test]
fn setup_is_idempotent_and_points_hooks_path() {
    let env = Env::new();
    let first = run_guard(&env, &["setup"], &env.root);
    assert!(first.status.success(), "{}", stderr(&first));
    let hooks = env.config_dir.join("hooks");
    let expected = std::fs::canonicalize(&hooks).unwrap();
    assert_eq!(
        env.git_config_get("core.hooksPath").as_deref(),
        Some(expected.to_string_lossy().as_ref())
    );
    assert!(hooks.join("pre-commit").exists());

    // Second run changes nothing and still succeeds.
    let second = run_guard(&env, &["setup"], &env.root);
    assert!(second.status.success(), "{}", stderr(&second));
    assert_eq!(
        env.git_config_get("core.hooksPath").as_deref(),
        Some(expected.to_string_lossy().as_ref())
    );
}

#[test]
fn setup_refuses_foreign_hooks_path() {
    let env = Env::new();
    env.git_config_set("core.hooksPath", "/opt/foreign-hooks");
    let out = run_guard(&env, &["setup"], &env.root);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("core.hooksPath"));
    // The foreign value must be preserved.
    assert_eq!(
        env.git_config_get("core.hooksPath").as_deref(),
        Some("/opt/foreign-hooks")
    );
}

#[test]
fn uninstall_restores_previous_state() {
    let env = Env::new();
    assert!(run_guard(&env, &["setup"], &env.root).status.success());
    let hooks = env.config_dir.join("hooks");
    assert!(hooks.join("pre-commit").exists());

    let out = run_guard(&env, &["setup", "--uninstall"], &env.root);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(env.git_config_get("core.hooksPath"), None);
    assert!(!hooks.join("pre-commit").exists());

    // Idempotent: uninstalling again is fine.
    assert!(
        run_guard(&env, &["setup", "--uninstall"], &env.root)
            .status
            .success()
    );
}

#[test]
fn uninstall_preserves_foreign_hooks_path() {
    let env = Env::new();
    assert!(run_guard(&env, &["setup"], &env.root).status.success());
    // Simulate the value being replaced by something foreign afterwards.
    env.git_config_set("core.hooksPath", "/opt/foreign-hooks");
    let out = run_guard(&env, &["setup", "--uninstall"], &env.root);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        env.git_config_get("core.hooksPath").as_deref(),
        Some("/opt/foreign-hooks")
    );
}

#[test]
fn doctor_reports_install_state() {
    let env = Env::new();
    let repo = Repo::new(&env);

    let before = run_guard(&env, &["doctor"], &repo.root);
    assert!(stdout(&before).contains("fail"), "{}", stdout(&before));

    assert!(run_guard(&env, &["setup"], &repo.root).status.success());
    write_rule(
        &env,
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    repo.stage("src/ok.ts", "x");

    let after = run_guard(&env, &["doctor"], &repo.root);
    let text = stdout(&after);
    assert!(text.contains("ok"), "{text}");
    assert!(!text.contains("fail ["), "{text}");
    assert!(text.contains("0 fail"), "{text}");
}

#[test]
fn check_uses_config_rules_without_flags() {
    let env = Env::new();
    let repo = Repo::new(&env);
    write_rule(
        &env,
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    repo.stage("src/configuration.ts", "x");

    // No --rules: resolves config dir rules.
    let out = run_guard(&env, &["check"], &repo.root);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("violation"), "{}", stdout(&out));

    // Advisory rules warn but do not fail.
    let advisory = token_rule(r#"{"configuration":"config"}"#).replace(
        "\"message\": \"{path}: denied token\"",
        "\"required\": false, \"message\": \"{path}: denied token\"",
    );
    write_rule(&env, "naming/adv.json", &advisory);
    let out = run_guard(&env, &["check"], &repo.root);
    // naming/x is still required and fails; advisory adds a warning line.
    assert!(
        stdout(&out).contains("warning[naming/adv]"),
        "{}",
        stdout(&out)
    );
    assert_eq!(out.status.code(), Some(1));

    // --all escalates advisory findings to failures.
    fs::remove_file(env.config_dir.join("rules/naming/x.json")).unwrap();
    let out = run_guard(&env, &["check", "--all"], &repo.root);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let out = run_guard(&env, &["check"], &repo.root);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).contains("warning"), "{}", stdout(&out));
}

/// Run the installed shim exactly as Git would (cwd = repo root).
#[cfg(unix)]
fn run_hook(env: &Env, repo: &Repo) -> Output {
    let hook = env.config_dir.join("hooks").join("pre-commit");
    let mut cmd = Command::new("sh");
    cmd.arg(&hook)
        .current_dir(&repo.root)
        .env("GUARD_CONFIG_DIR", &env.config_dir)
        .env("GIT_CONFIG_GLOBAL", &env.git_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GUARD_BIN", guard_bin());
    cmd.output().unwrap()
}

#[cfg(unix)]
fn hook_env_setup() -> (Env, Repo) {
    let env = Env::new();
    let repo = Repo::new(&env);
    assert!(run_guard(&env, &["setup"], &repo.root).status.success());
    write_rule(
        &env,
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    (env, repo)
}

#[test]
#[cfg(unix)]
fn hook_allows_clean_and_rejects_violation() {
    let (env, repo) = hook_env_setup();
    repo.stage("src/ok.ts", "x");
    let ok = run_hook(&env, &repo);
    assert!(ok.status.success(), "{}", stdout(&ok));

    repo.stage("src/configuration.ts", "x");
    let bad = run_hook(&env, &repo);
    assert_eq!(bad.status.code(), Some(1));
    assert!(stdout(&bad).contains("violation"), "{}", stdout(&bad));
}

#[test]
#[cfg(unix)]
fn hook_works_on_first_commit() {
    let (env, repo) = hook_env_setup();
    // No commits yet: HEAD is unborn, index still inspected.
    repo.stage("src/ok.ts", "x");
    assert!(run_hook(&env, &repo).status.success());
    repo.stage("src/configuration.ts", "x");
    assert_eq!(run_hook(&env, &repo).status.code(), Some(1));
}

#[test]
#[cfg(unix)]
fn hook_ignores_untracked_and_unstaged() {
    let (env, repo) = hook_env_setup();
    repo.stage("src/ok.ts", "x");
    // Untracked violating name: not in the index, not inspected.
    fs::create_dir_all(repo.root.join("src")).unwrap();
    fs::write(repo.root.join("src/configuration-untracked.ts"), "x").unwrap();
    assert!(run_hook(&env, &repo).status.success());

    // Staging it puts it in the index: now rejected.
    git(&repo.root, &["add", "--", "src/configuration-untracked.ts"]);
    assert_eq!(run_hook(&env, &repo).status.code(), Some(1));
}

#[test]
#[cfg(unix)]
fn hookchains_existing_local_hook() {
    let (env, repo) = hook_env_setup();
    // A pre-existing repo-local hook at the default location.
    let local = repo.root.join(".git/hooks/pre-commit");
    fs::write(&local, "#!/bin/sh\necho local-hook-ran >&2\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&local, fs::Permissions::from_mode(0o755)).unwrap();
    }

    repo.stage("src/ok.ts", "x");
    let out = run_hook(&env, &repo);
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("local-hook-ran"), "{}", stderr(&out));
}

#[test]
#[cfg(unix)]
fn hook_preserves_existing_hook_failure() {
    let (env, repo) = hook_env_setup();
    let local = repo.root.join(".git/hooks/pre-commit");
    fs::write(&local, "#!/bin/sh\nexit 3\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&local, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Clean index, failing local hook: commit must still fail with its code.
    repo.stage("src/ok.ts", "x");
    let out = run_hook(&env, &repo);
    assert_eq!(out.status.code(), Some(3));

    // Failing local hook + guard violation: local failure is not masked.
    repo.stage("src/configuration.ts", "x");
    let out = run_hook(&env, &repo);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
#[cfg(unix)]
fn hook_missing_binary_fails_closed() {
    let (env, repo) = hook_env_setup();
    repo.stage("src/ok.ts", "x");
    let hook = env.config_dir.join("hooks").join("pre-commit");
    let out = Command::new("/bin/sh")
        .arg(&hook)
        .current_dir(&repo.root)
        .env("GUARD_CONFIG_DIR", &env.config_dir)
        .env("GIT_CONFIG_GLOBAL", &env.git_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GUARD_BIN", "/nonexistent/guard")
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("guard"), "{}", stderr(&out));
}

#[test]
#[cfg(unix)]
fn repo_local_hooks_path_bypasses_guard_and_doctor_warns() {
    let (env, repo) = hook_env_setup();
    repo.stage("src/configuration.ts", "x");
    // Repo-local override (e.g. Husky): global hook is shadowed.
    git(&repo.root, &["config", "core.hooksPath", ".husky"]);

    let out = run_guard(&env, &["doctor"], &repo.root);
    let text = stdout(&out);
    assert!(text.contains("warn"), "{text}");
    assert!(text.contains("overrides"), "{text}");
}

#[test]
fn status_reports_state() {
    let env = Env::new();
    let repo = Repo::new(&env);
    write_rule(
        &env,
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    repo.stage("src/ok.ts", "x");
    let out = run_guard(&env, &["status"], &repo.root);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("rule root"), "{text}");
    assert!(text.contains("catalog: 1 rule(s)"), "{text}");
}
