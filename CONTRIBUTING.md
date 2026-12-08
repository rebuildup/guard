# Contributing

このリポジトリは release-driven solo development profile を基礎にしつつ、release planning を含む canonical delivery state を GitHub だけへ置く。Linear は使わない。採用条件と初期 bootstrap 例外は [ADR-0002](docs/adr/ADR-0002-bootstrap-delivery-topology.md) を参照する。

## Source of truth

- released / integrated source state: `main`
- active release integration state: `release-x-y-z`
- implementation scope / acceptance criteria / dependency: GitHub Issues
- review / validation evidence: GitHub Pull Requests
- release target grouping: GitHub Milestones
- publication state: GitHub Releases と配布 artifact

## Branch and pull request flow

独立した ticket:

```text
main
└─ release-x-y-z
   └─ <issue-number>
```

hard dependency を持つ stack:

```text
main
└─ release-x-y-z
   └─ 123
      └─ 124
```

1 top-level Issue に対して branch 名は Issue 番号だけを使う。最初の meaningful commit を remote へ publish し、remote head SHA を確認した直後に Pull Request を作る。作業中なら Draft、readiness 条件を満たしていれば最初から Ready for review にする。

独立 ticket PR の base は target release branch、stacked dependent ticket PR の base は immediate predecessor ticket branch である。predecessor が変わった場合は downstream branch と current SHA の validation を再確認する。

ticket-class PR は acceptance criteria、current-SHA validation、blocking review の解消を満たした後、追加の merge 許可を待たず merge commit で landing できる。`release-* -> main` の release PR だけは current interaction における explicit user authorization を必須とする。squash merge と rebase merge は使わない。

## Language and commit messages

- source code、identifier、developer-facing log、commit message: 英語
- Issue、Pull Request、internal documentation、review discussion: 日本語
- commit message: `<work-prefix>: <short title>`

## Validation

変更内容に応じて `quality-profile.yaml` の entry point を使う。迷う場合は ticket integration gate を実行する。

```sh
mise run validate:fast
mise run validate:integration
```

release candidate では次を実行する。

```sh
mise run validate:release
```

失敗した検査、未実施の必須検査、stale な SHA の結果を成功として扱わない。CI と local は同じ canonical entry point を使う。

## Agent Skills

導入済み Skill は `.agents/skills/` と `skills-lock.json` を両方 commit する。upstream の Skill 本文を直接編集しない。project 固有の調整は別の project-local document、ADR、または独自 Skill へ置く。更新は `bunx skills@1.9.1 update -p -y` を使い、diff を確認してから取り込む。

## Worktree

worktree を使う場合は、作成後と削除前に次を実行する。

```sh
mise run worktree:setup
mise run worktree:teardown
```

Rust/Cargo の `target/` を worktree 間で直接共有しない。Worktrunk を使う場合は `.config/wt.toml` が同じ入口を呼ぶ。
