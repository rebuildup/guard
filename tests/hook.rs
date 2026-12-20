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
        let repo = Self { root };
        // The always-on AG-* audit requires the ignore contracts
        // (AG-SEC-001 `.env`, AG-TMP-001 `.tmp/`); every fixture repo
        // declares them so tests exercise their own rules.
        repo.stage(".gitignore", ".env\n.tmp/\n");
        repo
    }

    fn stage(&self, path: &str, content: &str) {
        let p = self.root.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        git(&self.root, &["add", "--", path]);
    }

    /// Stage a root `.gitignore` that satisfies the always-on AG audit
    /// contracts: `.tmp/` for AG-TMP-001 (issue #119) and `.env` for
    /// AG-SEC-001 (issue #120). Tests asserting run success need this.
    fn stage_ag_baseline_gitignore(&self) {
        self.stage(".gitignore", ".tmp/\n.env\n");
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
    let configured = env.git_config_get("core.hooksPath").unwrap();
    assert_eq!(fs::canonicalize(&configured).unwrap(), expected);
    #[cfg(windows)]
    assert!(!configured.starts_with(r"\\?\"));
    assert!(hooks.join("pre-commit").exists());

    // Second run changes nothing and still succeeds.
    let second = run_guard(&env, &["setup"], &env.root);
    assert!(second.status.success(), "{}", stderr(&second));
    let configured = env.git_config_get("core.hooksPath").unwrap();
    assert_eq!(fs::canonicalize(&configured).unwrap(), expected);
    #[cfg(windows)]
    assert!(!configured.starts_with(r"\\?\"));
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
    repo.stage_ag_baseline_gitignore();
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

/// Locate a POSIX `sh` to execute the hook shims. On Windows hosted runners
/// this resolves Git for Windows' bundled `sh.exe`; returns `None` only when
/// no usable shell exists (tests then skip rather than fake coverage).
fn sh_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("GUARD_TEST_SH") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    // Search PATH for sh / sh.exe, returning an absolute path so tests can
    // spawn it even with a modified child PATH.
    let names: &[&str] = if cfg!(windows) {
        &["sh.exe", "sh", "bash.exe"]
    } else {
        &["sh", "bash"]
    };
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            for name in names {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    // Derive from the git executable: <root>/{cmd,bin}/git.exe ->
    // <root>/usr/bin/sh.exe (Git for Windows layout).
    let git = if cfg!(windows) {
        Command::new("where")
            .arg("git.exe")
            .output()
            .ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .map(|l| PathBuf::from(l.trim()))
            })
    } else {
        None
    }?;
    let root = git.parent()?.parent()?; // <root>/cmd or <root>/bin -> <root>
    for rel in [
        Path::new("usr").join("bin").join("sh.exe"),
        Path::new("bin").join("sh.exe"),
    ] {
        let p = root.join(rel);
        if p.exists() {
            return Some(p);
        }
    }
    // Well-known install location on GitHub-hosted Windows runners.
    let p = Path::new(r"C:\Program Files\Git\usr\bin\sh.exe");
    p.exists().then(|| p.to_path_buf())
}

/// Run the installed shim exactly as Git would (cwd = repo root).
fn run_hook(env: &Env, repo: &Repo, sh: &Path) -> Output {
    let hook = env.config_dir.join("hooks").join("pre-commit");
    let mut cmd = Command::new(sh);
    cmd.arg(&hook)
        .current_dir(&repo.root)
        .env("GUARD_CONFIG_DIR", &env.config_dir)
        .env("GIT_CONFIG_GLOBAL", &env.git_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        // MSYS2 sh cannot exec backslash paths; normalize for Windows.
        .env("GUARD_BIN", guard_bin().replace('\\', "/"));
    cmd.output().unwrap()
}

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
fn hook_allows_clean_and_rejects_violation() {
    let (env, repo) = hook_env_setup();
    repo.stage_ag_baseline_gitignore();
    let Some(sh) = sh_path() else {
        return;
    };
    repo.stage("src/ok.ts", "x");
    let ok = run_hook(&env, &repo, &sh);
    assert!(ok.status.success(), "{}", stdout(&ok));

    repo.stage("src/configuration.ts", "x");
    let bad = run_hook(&env, &repo, &sh);
    assert_eq!(bad.status.code(), Some(1));
    assert!(stdout(&bad).contains("violation"), "{}", stdout(&bad));
}

#[test]
fn hook_works_on_first_commit() {
    let (env, repo) = hook_env_setup();
    repo.stage_ag_baseline_gitignore();
    let Some(sh) = sh_path() else {
        return;
    };
    // No commits yet: HEAD is unborn, index still inspected.
    repo.stage("src/ok.ts", "x");
    assert!(run_hook(&env, &repo, &sh).status.success());
    repo.stage("src/configuration.ts", "x");
    assert_eq!(run_hook(&env, &repo, &sh).status.code(), Some(1));
}

#[test]
fn hook_ignores_untracked_and_unstaged() {
    let (env, repo) = hook_env_setup();
    repo.stage_ag_baseline_gitignore();
    let Some(sh) = sh_path() else {
        return;
    };
    repo.stage("src/ok.ts", "x");
    // Untracked violating name: not in the index, not inspected.
    fs::create_dir_all(repo.root.join("src")).unwrap();
    fs::write(repo.root.join("src/configuration-untracked.ts"), "x").unwrap();
    assert!(run_hook(&env, &repo, &sh).status.success());

    // Staging it puts it in the index: now rejected.
    git(&repo.root, &["add", "--", "src/configuration-untracked.ts"]);
    assert_eq!(run_hook(&env, &repo, &sh).status.code(), Some(1));
}

#[test]
fn hookchains_existing_local_hook() {
    let (env, repo) = hook_env_setup();
    repo.stage_ag_baseline_gitignore();
    let Some(sh) = sh_path() else {
        return;
    };
    // A pre-existing repo-local hook at the default location.
    let local = repo.root.join(".git/hooks/pre-commit");
    fs::write(&local, "#!/bin/sh\necho local-hook-ran >&2\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&local, fs::Permissions::from_mode(0o755)).unwrap();
    }

    repo.stage("src/ok.ts", "x");
    let out = run_hook(&env, &repo, &sh);
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("local-hook-ran"), "{}", stderr(&out));
}

#[test]
fn hook_preserves_existing_hook_failure() {
    let (env, repo) = hook_env_setup();
    let Some(sh) = sh_path() else {
        return;
    };
    let local = repo.root.join(".git/hooks/pre-commit");
    fs::write(&local, "#!/bin/sh\nexit 3\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&local, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Clean index, failing local hook: commit must still fail with its code.
    repo.stage("src/ok.ts", "x");
    let out = run_hook(&env, &repo, &sh);
    assert_eq!(out.status.code(), Some(3));

    // Failing local hook + guard violation: local failure is not masked.
    repo.stage("src/configuration.ts", "x");
    let out = run_hook(&env, &repo, &sh);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn hook_missing_binary_fails_closed() {
    let (env, repo) = hook_env_setup();
    let Some(sh) = sh_path() else {
        return;
    };
    repo.stage("src/ok.ts", "x");
    let hook = env.config_dir.join("hooks").join("pre-commit");
    let out = Command::new(&sh)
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

#[test]
fn setup_installs_shim_for_every_git_hook_name() {
    let env = Env::new();
    assert!(run_guard(&env, &["setup"], &env.root).status.success());
    let hooks = env.config_dir.join("hooks");
    for name in [
        "applypatch-msg",
        "pre-applypatch",
        "post-applypatch",
        "pre-commit",
        "pre-merge-commit",
        "prepare-commit-msg",
        "commit-msg",
        "post-commit",
        "pre-rebase",
        "post-checkout",
        "post-merge",
        "pre-push",
        "pre-auto-gc",
        "post-rewrite",
        "sendemail-validate",
        "fsmonitor-watchman",
        "p4-changelist",
        "p4-prepare-changelist",
        "p4-post-changelist",
        "p4-pre-submit",
        "post-index-change",
        "reference-transaction",
        "pre-receive",
        "update",
        "proc-receive",
        "post-receive",
        "post-update",
        "push-to-checkout",
    ] {
        assert!(hooks.join(name).exists(), "missing shim {name}");
    }
}

#[test]
fn non_enforcing_shim_chains_local_hook_without_running_guard() {
    let (env, repo) = hook_env_setup();
    let Some(sh) = sh_path() else {
        return;
    };
    // A repo-local commit-msg hook at the default location.
    let local = repo.root.join(".git/hooks/commit-msg");
    fs::write(
        &local,
        "#!/bin/sh\necho commit-msg-ran \"$1\" >&2\nexit 0\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&local, fs::Permissions::from_mode(0o755)).unwrap();
    }

    repo.stage("src/ok.ts", "x");
    let hook = env.config_dir.join("hooks").join("commit-msg");
    let out = Command::new(&sh)
        .arg(&hook)
        .arg("COMMIT_EDITMSG")
        .current_dir(&repo.root)
        .env("GUARD_CONFIG_DIR", &env.config_dir)
        .env("GIT_CONFIG_GLOBAL", &env.git_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        // Guard binary deliberately absent: non-pre-commit shims must not
        // invoke it, so a missing binary cannot break other hook types.
        .env("GUARD_BIN", "/nonexistent/guard")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("commit-msg-ran COMMIT_EDITMSG"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn non_enforcing_shim_propagates_local_hook_stdin() {
    let (env, repo) = hook_env_setup();
    let Some(sh) = sh_path() else {
        return;
    };
    // pre-push receives ref lines on stdin; the shim must not consume them.
    let local = repo.root.join(".git/hooks/pre-push");
    fs::write(&local, "#!/bin/sh\nhead -1 | grep -q refs/heads/main\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&local, fs::Permissions::from_mode(0o755)).unwrap();
    }

    repo.stage("src/ok.ts", "x");
    let hook = env.config_dir.join("hooks").join("pre-push");
    let mut child = Command::new(&sh)
        .arg(&hook)
        .arg("origin")
        .arg("git@example.com:repo.git")
        .current_dir(&repo.root)
        .env("GUARD_CONFIG_DIR", &env.config_dir)
        .env("GIT_CONFIG_GLOBAL", &env.git_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GUARD_BIN", "/nonexistent/guard")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"refs/heads/main abc123 refs/heads/main def456\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
}

fn write_config(env: &Env, json: &str) {
    fs::write(env.config_dir.join("config.json"), json).unwrap();
}

fn write_root_rule(root: &Path, name: &str, json: &str) {
    let dir = root.join(name).parent().unwrap().to_path_buf();
    fs::create_dir_all(&dir).unwrap();
    fs::write(root.join(name), json).unwrap();
}

#[test]
fn required_root_rejects_empty_common_catalog_despite_personal_rules() {
    let env = Env::new();
    let repo = Repo::new(&env);
    repo.stage_ag_baseline_gitignore();
    let common = env.config_dir.join("rules/common");
    let personal = env.config_dir.join("rules/personal");
    fs::create_dir_all(&common).unwrap();
    fs::create_dir_all(&personal).unwrap();
    // Personal rules exist; the common catalog is empty.
    write_root_rule(
        &personal,
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    write_config(
        &env,
        r#"{ "rules": ["rules/common", "rules/personal"], "required": ["rules/common"] }"#,
    );
    repo.stage("src/ok.ts", "x");

    let out = run_guard(&env, &["check"], &repo.root);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("required catalog"),
        "{}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("rules/common"), "{}", stderr(&out));

    // Restoring the common catalog makes the same commit pass.
    write_root_rule(
        &common,
        "naming/y.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    let out = run_guard(&env, &["check"], &repo.root);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn required_root_honors_min_rules_and_object_form() {
    let env = Env::new();
    let repo = Repo::new(&env);
    let common = env.config_dir.join("rules/common");
    fs::create_dir_all(&common).unwrap();
    write_root_rule(
        &common,
        "naming/y.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    write_config(
        &env,
        r#"{ "rules": ["rules/common"], "required": [{"path": "rules/common", "min_rules": 2}] }"#,
    );
    repo.stage("src/ok.ts", "x");
    let out = run_guard(&env, &["check"], &repo.root);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("expected at least 2"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn explicit_rules_flag_bypasses_required_roots() {
    let env = Env::new();
    let repo = Repo::new(&env);
    repo.stage_ag_baseline_gitignore();
    let common = env.config_dir.join("rules/common");
    fs::create_dir_all(&common).unwrap();
    write_config(
        &env,
        r#"{ "rules": ["rules/common"], "required": ["rules/common"] }"#,
    );
    repo.stage("src/ok.ts", "x");
    // Manual verification with an explicit, populated root is unaffected.
    let manual = env.root.join("manual-rules");
    write_root_rule(
        &manual,
        "naming/z.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    let out = run_guard(
        &env,
        &["check", "--rules", manual.to_str().unwrap()],
        &repo.root,
    );
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn uninstall_preserves_foreign_files_in_hooks_dir() {
    let env = Env::new();
    assert!(run_guard(&env, &["setup"], &env.root).status.success());
    // A foreign file that shares a hook name must survive uninstall.
    let foreign = env.config_dir.join("hooks").join("commit-msg");
    fs::write(&foreign, "#!/bin/sh\necho foreign\n").unwrap();
    let out = run_guard(&env, &["setup", "--uninstall"], &env.root);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(foreign.exists(), "foreign hook file was removed");
    assert_eq!(env.git_config_get("core.hooksPath"), None);
}

#[test]
fn git_commit_rejects_excess_sibling_files_until_rule_is_updated() {
    let env = Env::new();
    let repo = Repo::new(&env);
    repo.stage_ag_baseline_gitignore();
    assert!(run_guard(&env, &["setup"], &repo.root).status.success());
    let rule = r#"{
  "schema_version": 1, "title": "Direct file limit", "summary": "Reject excess direct files",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "tree.child-count", "granularity": "project-global", "config": {"max_children":2,"count_files":true,"count_directories":false}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: too many files", "required": true
}"#;
    write_rule(&env, "structure/file-limit.json", rule);
    let commit = |msg: &str| {
        Command::new("git")
            .current_dir(&repo.root)
            .env("GUARD_CONFIG_DIR", &env.config_dir)
            .env("GIT_CONFIG_GLOBAL", &env.git_config)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GUARD_BIN", guard_bin().replace('\\', "/"))
            .args(["-c", "commit.gpgsign=false", "commit", "-m", msg])
            .output()
            .unwrap()
    };
    repo.stage("src/a.ts", "a");
    repo.stage("src/b.ts", "b");
    let first = commit("at limit");
    assert!(
        first.status.success(),
        "{} {}",
        stdout(&first),
        stderr(&first)
    );
    repo.stage("src/c.ts", "c");
    let blocked = commit("over limit");
    assert!(!blocked.status.success());
    let output = format!("{} {}", stdout(&blocked), stderr(&blocked));
    assert!(output.contains("maximum is 2"), "{output}");
    write_rule(
        &env,
        "structure/file-limit.json",
        &rule.replace("\"max_children\":2", "\"max_children\":3"),
    );
    let allowed = commit("updated rule permits third file");
    assert!(
        allowed.status.success(),
        "{} {}",
        stdout(&allowed),
        stderr(&allowed)
    );
}

/// AG-SKILL-001's check-ignore evidence must not adopt repo-selection env
/// vars: when guard runs as a pre-commit hook, git sets GIT_DIR, and the
/// throwaway repository would otherwise inherit the audited repository's
/// `.git/info/exclude` as evidence — a false green a fresh clone would not
/// reproduce.
#[test]
fn check_skill001_ignores_info_exclude_under_git_dir_env() {
    let env = Env::new();
    let repo = Repo::new(&env);
    // `check` requires the rule catalog directory to exist.
    fs::create_dir_all(env.config_dir.join("rules")).unwrap();
    repo.stage_ag_baseline_gitignore();
    repo.stage(
        "skills-lock.json",
        r#"{"version": 2, "skills": {"modern-web-guidance": {"computedHash": "abc123", "source": "GoogleChrome/modern-web-guidance"}}}"#,
    );
    // No staged `.gitignore` covers the install location; the audited
    // repo's `.git/info/exclude` does — a fresh clone would not carry it.
    let git_dir = repo.root.join(".git");
    fs::create_dir_all(git_dir.join("info")).unwrap();
    fs::write(
        git_dir.join("info").join("exclude"),
        ".agents/skills/\n.claude/skills/\n",
    )
    .unwrap();

    // Without GIT_DIR: the misalignment is reported.
    let plain = run_guard(&env, &["check"], &repo.root);
    assert!(
        !plain.status.success(),
        "{} {}",
        stdout(&plain),
        stderr(&plain)
    );

    // With GIT_DIR/GIT_WORK_TREE set (as in a pre-commit hook): the run
    // must still fail — the throwaway check-ignore must not adopt
    // info/exclude from the environment.
    let hooked = env
        .command()
        .args(["check"])
        .env("GIT_DIR", git_dir.clone())
        .env("GIT_WORK_TREE", &repo.root)
        .current_dir(&repo.root)
        .output()
        .unwrap();
    let out = format!("{} {}", stdout(&hooked), stderr(&hooked));
    assert!(!hooked.status.success(), "{out}");
    assert!(out.contains("modern-web-guidance"), "{out}");
}
