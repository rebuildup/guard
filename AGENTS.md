# Agent Contract

このリポジトリは、Git indexを対象に具体的な開発規約を pre-commit hook で強制する Rust CLI `guard` を開発する。`guard` は project、repository、binary の正式名である。

## 責務境界

規範と強制執行は分離されている（ADR-0038）。規範（違反条件・重大度・Waiver 可否）の正本は `rebuildup/aude-skills`、それを機械的に監査して Fail-closed で強制する番人が `guard` である。`guard check` は AG-* Rule ID（`AG-CI-001` / `AG-CI-002` / `AG-CI-003` / `AG-GATE-001` / `AG-WAIVER-001`）を常時監査し、違反には構造化レポートと非ゼロ終了で応答する。正本は `aude-skills/skills/quality-gate/references/guard-rules.md`、実装対応表は `docs/rule-catalog.md` にある。guard 側で規範を独自に定義・緩和しないこと。

## Canonical authorities

- 製品・検査機構の設計: このリポジトリの `docs/adr/`
- 共通開発組織規約: `rebuildup/aude-skills` v0.15.3（導入済み Skill と `skills-lock.json`）
- 文章作成規約: `rebuildup/writing-skills` release-0-6-0
- 環境導入・個人追加規約: user の dotfiles。ここへ秘密情報や機個別設定を複製しない
- 規約本文: aude-skills、dotfiles、対象リポジトリ。規約の実行・強制機構だけをこのリポジトリが持つ（ADR-0001）
- delivery state: GitHub のみを正本とする。Linear は使わない（ADR-0002）

## Bootstrap and validation

```sh
mise install
mise run validate:fast
mise run validate:integration
mise run validate:release
```

`validate:fast` は開発中の高速入口、`validate:integration` は ticket integration gate、`validate:release` は release candidate gate である。詳細な適用条件は `quality-profile.yaml` に従う。

## Worktree lifecycle

worktree を作る・消す場合は frontend に関係なく次を入口にする。

```sh
mise run worktree:setup
mise run worktree:teardown
```

Rust の `target/` を worktree 間で共有しない。詳細は `.agents/skills/worktree-workflow/SKILL.md` を参照する。

## Agent Skills

| 能力 | 使う Skill | 使う場面 |
| --- | --- | --- |
| delivery | `.agents/skills/github-delivery/SKILL.md` | Issue / branch / PR / release を扱う |
| recovery | `.agents/skills/agent-recovery/SKILL.md` | 中断した ticket work を復旧する |
| quality-gate | `.agents/skills/quality-gate/SKILL.md` | 検証レベル・CI・品質ゲートを設計・実行する |
| design-before-build | `.agents/skills/design-refinement/SKILL.md` | 非自明な設計・実装へ入る前に事実と未決定事項を分ける |
| engineering-decisions | `.agents/skills/engineering-decisions/SKILL.md` | 実装判断と user escalation の境界を決める |
| correctness | `.agents/skills/correctness-assurance/SKILL.md` | 不変条件と保証手段を設計する |
| code-naming | `.agents/skills/code-naming/SKILL.md` | コードを新規作成・変更・命名する |
| system-quality | `.agents/skills/system-quality/SKILL.md` | 実装・設計・初期化で全体品質を構成する |
| security-advisory | `.agents/skills/security-maintenance/SKILL.md` | dependency / toolchain の脆弱性情報を扱う |
| onboarding | `.agents/skills/onboarding/SKILL.md` | 新規参入者向け documentation を初期化・更新する |
| prose-artifact | `.agents/skills/writing-discipline/SKILL.md` | README / ADR / Issue / PR / commit 等の残る文章を書く |
| prose-japanese | `.agents/skills/natural-japanese/SKILL.md` | 日本語の reader-facing prose を書く |
| interaction-style | `.agents/skills/interaction-discipline/SKILL.md` | user-facing な進行報告・blocker報告・質問を作る |
| skill-selection | `.agents/skills/skill-selection/SKILL.md` | Agent Skill を追加・更新・除外する |
| workspace-lifecycle | `.agents/skills/worktree-workflow/SKILL.md` | worktree を作業単位に使う |
| execution-isolation | `.agents/skills/sandbox-runtime/SKILL.md` | worker ごとの独立 runtime を作る |
| resource-efficiency | `.agents/skills/resource-efficiency/SKILL.md` | ディスク・CPU・時間の浪費を減らす判断をする |

## House rules

- source code・identifier・commit message は英語、internal documentation・Issue・PR discussion は日本語
- commit message は `<work-prefix>: <short title>`
- text search は `rg` / `rg --files`
- 新しい script を `.py` で追加しない
- 新しい container definition は `Containerfile`
- 一時 artifact は `.tmp/`、外部参照 clone は `.reference/` に置き、commit しない
- 規約違反、規約読み込み失敗、必須検査の未実施を成功として報告しない
- 実装前の責務・命名・影響範囲は `system-quality` と `code-naming` に従う
- user へ返す判断は `engineering-decisions` の escalation 条件に限定する
- PR 作成時は `--base` を明示し、作成後に base ref を read-back 検証する。ticket PR の base は active release branch であり、`main` 宛は release branch のみ許可する (`release-base-guard` required check)
- v0.1.0 の製品スコープは [ADR-0006](docs/adr/ADR-0006-enforcement-scope.md) と [Issue #7](https://github.com/rebuildup/guard/issues/7) に従う。global Git hook は製品の対象とする。常駐プロセス、コミット時 network 通信、AI モデル依存は非対象とする。
