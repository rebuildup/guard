# ADR-0003: 開発 toolchain と初期 validation 構成

- Status: Accepted
- Date: 2026-12-05
- Follow-up: ADR-0005

## Context

この project は Windows、macOS、Linux、WSL で動く Rust CLI を対象にする。fresh clone、agent、CI が同じ toolchain と validation entry point を使う必要がある。tool version を contributor の global state へ委ねると、format や lint の結果が環境で変わる。

CI workflow 自体も変更対象であり、YAML の構文誤りや GitHub Actions 特有の event 解釈ミスを手動 review だけに委ねたくない。shell script は worktree lifecycle の入口に使うため、ShellCheck 相当の静的検査が必要である。

## Decision

### mise を project-local toolchain の入口にする

`mise.toml` に tool version を exact pin で記録する。初期状態では次を導入する。

- Rust 1.100.1: product implementation、format、Clippy、test、build
- Bun 1.4.5: Agent Skill 管理と vendored skill contract script の実行
- ShellCheck 0.11.0: shell script の静的検査
- jactionlint 2.7.0: GitHub Actions workflow の静的検査

`mise install` を bootstrap、`mise run validate:fast` / `validate:integration` / `validate:release` を validation entry point とする。Rust 固有の version source は作らず、mise 側と競合する二重 pin を避ける。

### jactionlint を workflow lint に使う

mise registry は `actionlint` を deprecated として扱い、upstream fix を取り込んだ `jactionlint` を推奨する。workflow lint は専用 parser と GitHub Actions semantics を持つ tool が必要であり、自前の YAML 解析や regex 検査は作らない。`jactionlint` は maintained であり、mise から再現可能に導入できるため採用する。

### CI は platform matrix を初期から持つ

GitHub Actions では ubuntu-latest、macos-latest、windows-latest で `mise run validate:integration` を実行する。この project は cross-platform CLI を要求し、path・process・Git object・外部 checker の扱いが platform 差を受けるため、platform matrix を後回しにしない。WSL は Linux 系実行環境として ubuntu job で代表し、Windows native とは区別する。

ticket branch への push と Pull Request で同じ検査を二重起動しないように、push trigger は `main` と `release-*` に限定する。superseded validation は concurrency で cancel する。

### vendored Agent Skills を hash 検査する

`.agents/skills/` に複製した Skill は直接編集しない。`skills-lock.json` version 2 の computed hash と directory 内容を照合する `scripts/quality/vendored-skills-contract.mts` を validation に含める。Skill 更新は upstream diff を確認したうえで `bunx skills@1.1 update -p -y` から行う。

## Alternatives considered

### rustup のみ

Rust ecosystemでは一般的だが、この project は Rust 以外に Bun、ShellCheck、jactionlint も必要である。mise は複数 tool を一つの bootstrap へまとめられる。`rust-toolchain.toml` を併用すると version authority が分かれるため採用しない。

### upstream actionlint

mise registry で deprecated と表示され、jactionlint への移行が案内される。新規 project で deprecated 扱いの tool を選ぶ理由がないため不採用とする。

### workflow lint を CI だけで実行する

local で検出できない failure を CI まで遅延させないため、同じ `jactionlint` コマンドを fast/integration/release の local entry point に含める。

### cargo audit の即時導入

初期 scaffold は external Rust dependency を持たない。cargo audit は dependency を導入した時点で security profile と一緒に再評価する。現時点で未導入であることを quality profile の current limits に残す。

## Consequences

contributor と CI は同じ entry point を使える。tool version 更新は `mise.toml` の diff として review できる。workflow lint と shell script lint は product code が小さい初期から実行される。

mise 自体は bootstrap prerequisite として残る。GitHub Actions では `jdx/mise-action` を full length SHA pin で導入し、local では user が mise を用意する。外部の未信頼 branch では repository-controlled task を実行前に review する必要がある。

## Re-evaluation

次の場合はこの ADR を見直す。

- Rust または workflow lint の maintained alternative が明確に優位になる
- mise が対象 platform または CI 要件を満たさなくなる
- external Rust dependency を導入し、advisory scan が必要になる
- release artifact の署名・配布・SBOM 要件が追加される
