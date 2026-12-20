# Global hook・CLI・設定契約

`guard` の配布形態と強制経路の契約。規約ファイルの形式は [rule-file-contract.md](rule-file-contract.md)、エンジン境界は [ADR-0001](adr/ADR-0001-rule-engine-responsibility-boundaries.md)、対象範囲は [ADR-0006](adr/ADR-0006-enforcement-scope.md) を正本とする。

## CLI

```
guard setup [--uninstall]   # global git hook shims の導入/撤去
guard check [--rules <dir>...] [--root <path>] [--no-cache] [--all] [--emit-baseline <path>] [--base <ref>] [--format text|json]
guard status                # 設定・catalog・cache の状態表示
guard doctor                # hook/規約/tool/cache の診断
```

- `check` は常に Git **index** を検査する。working tree の未 staging 内容は入力ではない。
- `--rules` を省略した場合、信頼された規約 root を設定から解決する (下記)。明示 `--rules` はテスト・一時検証用であり、hook からは使わない。この場合 `config.json` の `required` 契約も適用されない。
- `--all` は advisory (`required: false`) 規約の違反・診断を failure に昇格する。通常の `check` では warning として報告され exit code に影響しない (rule-file-contract の `required` 契約)。
- `--no-cache` は conformance cache (ADR-0001 の derived cache) を使わず全件評価する。
- `--emit-baseline <path>` は今回観測した全 external finding (baseline 抑制分を含む) を `.guard/baseline.json` 形式で書き出す。cache を使わず全件評価するため、採用時の負債固定と負債解消後の台帳縮小の両方に使う。書き出し先を commit すれば次回以降その finding は accepted debt として報告されなくなる (ADR-0008)。
- `--base <ref>` は `AG-GATE-001` の差分監査 (`base..HEAD`) の基底を指定する。未指定時は CI 環境変数 `GITHUB_BASE_REF` へフォールバックし、どちらもなければ AG-GATE-001 は NOT_RUN (warning) になる。失敗条件は基底の指定方法で区別する: 明示 `--base` で指定した基底が解決できない場合は required diagnostic で fail-closed する一方、`GITHUB_BASE_REF` 由来の基底がローカルに存在しない (fetch 範囲外など) 場合は非必須の NOT_RUN warning になる。CI 上で差分監査の未実施を必ず失敗として検出するには、workflow 側で明示 `--base` を渡すこと。
- `--format json` は機械可読な最小レポートを出力する。各 finding は構造化契約 (`guard-rules.md`) に従い、`rule_id` / `severity` (`error` | `warning`) / `file` (repo-relative POSIX) / `line` (1-based、ファイル単位のとき `null`) / `message` / `remediation_ref` を持つ。`message` は常に規約の message を保持し、外部 checker の詳細 (`code: message`) が必要な場合は追加フィールド `condition` に入る (AG-* 違反では両者は同値)。既定の `--format text` は人間可読行形式で、行番号が確定できる finding は `path:line` を表示し、AG-* 違反には `remediation:` 行を付ける。

### AG-* 規則の常時監査

`check` は rule catalog に加え、`aude-skills` の AG-* 規則 (`AG-CI-001`, `AG-CI-002`, `AG-CI-003`, `AG-GATE-001`, `AG-WAIVER-001`) を常に実行する。AG-* 規則は規約 file では宣言されない — 違反条件と waiver 可否の正本は `aude-skills` 側の `guard-rules.md` であり、採用 repository が緩和・変更できるものではないためである。実装対応表は [rule-catalog.md](rule-catalog.md) を参照する。

- Waiver は対象 repository の `quality-profile.yaml` の `waivers:` で宣言する。`rule_id` / `reason` / `issue` (`owner/repo#number`) / `expires` (`YYYY-MM-DD`) の必須項目が揃った宣言だけが受理され、期限切れ・記載不備・Waiver 不可ルールへの適用は `AG-WAIVER-001` の違反として fail-closed になる。期限切れの Waiver は免除として効力を持たない。
- workflow / profile / waiver 設定が読めない・解釈できない場合も黙って pass にはならず、required diagnostic で失敗する。

### `.guard/baseline.json` (accepted-debt 台帳)

external adapter (oxlint / biome / knip / ast-grep / clippy / command) の finding のうち、guard 導入前から存在する負債を repo が commit する台帳で抑制する。形式と semantics は [ADR-0008](adr/ADR-0008-lint-baseline.md) を正本とする。builtin structural check の violation は baseline 化できない。file が malformed または未対応 version の場合は `guard/baseline` diagnostic で fail closed する。

### clippy の cargo target cache

`cargo clippy` を実行する external check は、index を run ごとの一時 directory へ materialize するため path が毎回変わる。依存 artifact を `CARGO_TARGET_DIR` なしで置くと registry 依存を毎回再 compile し、大きい workspace では tool timeout を超える (issue #59)。そのため clippy には repository ごとに安定した target dir を `CARGO_TARGET_DIR` として渡す。

解決順は `GUARD_CLIPPY_TARGET_DIR` 環境変数 → `<common-git-dir>/guard/clippy-target` である。common git dir は linked worktree を含む全 worktree が共有する main worktree の `.git` であり、cache は repository 単位で1つに集約される (issue #115)。機械ローカルであり commit 対象にはならない。cargo は target dir の lock で同時 build を直列化し、artifact を rustc version・features・dependency identity で fingerprint するため、worktree 間で共有しても衝突しない。path scoped workspace member は各 worktree で rebuild されるが、checkout された code が異なる以上それが正しい動作である。worktree の `target/` は使わない — check artifact と利用者自身の build 出力を混ぜないためである。cache は pure cache であり、toolchain・manifest 変更は cargo の fingerprint が dir 内で rebuild を起こし、directory ごと削除しても安全である。

`check` は完了後にローカル運用記録を1件書く。macOS は `~/Library/Logs/guard/invocations/`、Linux/WSL は `$XDG_STATE_HOME/guard/invocations/`（未設定なら `~/.local/state/guard/invocations/`）、Windows は `%LOCALAPPDATA%/guard/logs/invocations/` を使う。各 `.json` は時刻、machine/repository/worktree、`allow` / `deny` / `diagnostic`、rule ID、index 内の相対 path、binary SHA-256、catalog SHA-256、version、CLI/hook の起動元を含む。source content、checker output、environment dump、network送信は含まない。最大512件を保持し、各 record は64 KiB以下とする。記録失敗は判定を変えず、stderrへ warning を出す。

## 設定 directory

`$GUARD_CONFIG_DIR` → `$XDG_CONFIG_HOME/guard` → `~/.config/guard` (Windows は `%APPDATA%\guard` → `%USERPROFILE%\.config\guard`) の順で解決する。機械ローカルの user state であり、検査対象 repository の管理物ではない。対象 repo は自分に適用される規約を追加・削除・緩和できない。

```
<config>/
  config.json   # 任意。{ "rules": ["<dir>", ...], "required": [...] }
  rules/        # config.json がない/空のときの既定規約 root
  hooks/        # core.hooksPath が指す hook 配置 directory
```

`config.json` の `rules` が非空ならそれらが root になり、空または未存在なら `rules/` が使われる。相対パスは config directory 基準で解決する。

`required` は採用契約として必須の規約 root を宣言する。各 entry は path 文字列 (最低 1 rule) または `{ "path": ..., "min_rules": N }`。`check` は各 required root を独立に load し、規則数が `min_rules` 未満なら失敗する — 存在しない・空・部分同期の共通 catalog は、個人 root の規則が存在しても成功扱いしない。load error・schema 不正も同じく失敗である。`status` / `doctor` は required root の健全性を報告する。

## Global hook

`guard setup` は `<config>/hooks/` に POSIX sh の shim を **Git の全 hook 名** (pre-commit, commit-msg, pre-push, prepare-commit-msg, post-*, reference-transaction, server-side hook を含む) それぞれに配置し、`git config --global core.hooksPath` をその directory に設定する。`core.hooksPath` は hook 名ごとの探索先を全て置き換えるため、pre-commit だけを置くと他の hook が全て失われる — これを防ぐのが shim 群の目的である。

- **既存 hook との共存**: global `core.hooksPath` が未設定のときだけ設定する。他者の値が既にある場合は上書きせず error とし、`guard doctor` が conflict を報告する。repo 固有の `core.hooksPath` (Husky 等) は global より優先されるため、その repo では guard は適用されず `doctor` が warn で明示する。
- **local hook の連鎖**: 各 shim は shadow された既定位置 `<git-common-dir>/hooks/<hook名>` が存在すれば引数・stdin・cwd を保ったまま先に実行し、その exit code を保持する。pre-commit では local hook の後に `guard check` も実行し、local hook の失敗は成功に変わらない。guard を実行するのは pre-commit のみであり、他の hook 種別は連鎖だけを行う (guard binary がなくても commit-msg 等は壊れない)。
- **fail closed**: pre-commit shim で `guard` binary が PATH にない場合、commit を拒否して `guard doctor` / `guard setup --uninstall` を案内する。
- **冪等**: `setup` の再実行は同じ状態に収束する。`setup --uninstall` は global `core.hooksPath` が guard の directory を指す場合に限り unset し、hook file を除去する。他者の値は触らない。

### repo 固有 hooksPath を持つ管理対象 repo との統合

repo 固有の `core.hooksPath` (Husky / Lefthook 等) は global より優先されるため、global shim はその repo では発火しない。`guard doctor` はこの状態を warn で報告するが、警告だけでは統合完了ではない。統合は repo 側の既存 hook 構成に `guard check` を組み込む形で行う — `guard check` は index を検査する独立した CLI であり、新しい mechanism は不要である。

- **Husky**: `.husky/pre-commit` 等の既存 hook に `guard check` を追加する (guard binary が PATH にあることが前提。fail closed は global shim と同じく binary 欠落時に非0終了する)
- **Lefthook**: `lefthook.yml` の `pre-commit` commands に `guard check` を追加する
- **独自 hooksPath**: その directory の `pre-commit` から `guard check` を呼ぶ。`guard check` は global hook と同じ index 検査を行うため、判定は global 適用時と同一である
- CI では同じ `guard check` を実行し、local hook を持たない経路 (API commit・`--no-verify`) も同等に検査する

この統合の実施は repo/dotfiles 側の adoption 責務であり、guard は機構 (`guard check`・`guard doctor` の warn) を提供する。

### 防げないもの (明示)

client-side hook は次を単独では防止できない。これらは同じ `guard check` を CI で実行して補う (ADR-0006):

- `git commit --no-verify`
- repo 固有 `core.hooksPath` による local override
- `git commit-tree` / `git hash-object` 等の plumbing・API commit
- hook file や global git config の手編集による無効化

## dotfiles との所有境界

規約本文・個人規約・導入/同期経路の所有は dotfiles が担う (ADR-0024)。具体的な config directory・規約 root・hook 有効化の採用契約は dotfiles ADR-0025 (rebuildup/dotfiles#309、Issue rebuildup/dotfiles#308) が正本であり、本書の path 規定と相互参照する。guard は同期機構を持たず、`<config>/rules` 以下の directory を信頼済み入力として読むだけである。規約の local edit は次回 `guard check` から即時反映され、device 間の反映は dotfiles の既存同期経路に従う。
