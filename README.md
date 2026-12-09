# guard

`guard` は、Git の pre-commit hook から、ファイル単位で追加・変更できる具体的な開発規約を高速かつ厳格に強制する Rust CLI である。規約本文は `rebuildup/aude-skills` の `rules/` が正本であり、guard は規約の実行・強制機構だけを持つ (ADR-0001)。

## 対象と非対象

このツールは、明確な違反条件・適用範囲・例外条件・正例・反例を持つ規約を扱う。Oxlint、Biome、Knip、ast-grep、Clippy など既存の解析器で検査できる規約は各解析器へ委譲し、ファイル名・階層・配置など既存ツールで扱えない規約だけを専用検査で扱う。

設計上の責務境界と差分検査の正しさの条件は [ADR-0001](docs/adr/ADR-0001-rule-engine-responsibility-boundaries.md) に記録する。delivery と正本配置は [ADR-0002](docs/adr/ADR-0002-bootstrap-delivery-topology.md) に記録する。配布方式は [ADR-0007](docs/adr/ADR-0007-distribution.md) に記録する。

## Install

配布は GitHub Releases のビルド済みバイナリであり、mise の `github:` backend から導入する。

```toml
# mise.toml / mise.global.toml
[tools]
"github:rebuildup/guard" = "0.1.1"
```

```sh
mise install
```

Release asset は `guard-<version>-<target>` 形式の archive と `SHA256SUMS` で公開される。対応 target は `aarch64-apple-darwin`、`x86_64-apple-darwin`、`x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`、`x86_64-pc-windows-msvc`。WSL は Linux artifact をそのまま使う。

source からの build は repository root で `mise install && cargo build --release --locked` を実行する。

## Usage

```sh
guard --version
guard setup              # global pre-commit hook を導入 (冪等)
guard setup --uninstall  # hook を除去
guard check              # Git index を規約 catalog で検査
guard check --all        # 差分ではなく全件検査
guard status             # 設定・catalog・cache の状態表示
guard doctor             # hook・規約・tool・cache の診断
```

規約 root は `<config>/rules` (既定 `~/.config/guard/rules`) または `guard check --rules <dir>` で指定する。規約 file の形式は [docs/rule-file-contract.md](docs/rule-file-contract.md)、CLI と hook の contract は [docs/hook-and-cli.md](docs/hook-and-cli.md) を参照する。

## 対応 platform

Windows、macOS、Linux、WSL を対象とする。WSL は Linux 系実行環境として扱い、Windows native とは区別する。

## Bootstrap (development)

前提は mise だけである。Rust toolchain は repository-controlled な `mise.toml` から導入する。

```sh
mise install
```

`mise.lock` がある環境では次を使う。

```sh
mise install --locked
```

外部の未信頼 branch では、repository-controlled task を実行する前に内容を確認するか、bounded sandbox で実行する。

## Validation

```sh
mise run validate:fast
mise run validate:integration
mise run validate:release
```

各入口の意味と CI での使い方は `quality-profile.yaml` に定義する。`validate:integration` は ticket integration gate、`validate:release` は release candidate gate である。toolchain と workflow lint の選定理由は [ADR-0003](docs/adr/ADR-0003-development-toolchain-and-validation.md) に記録する。

## Documentation index

- [AGENTS.md](AGENTS.md) — agent が最初に読む root contract
- [CONTRIBUTING.md](CONTRIBUTING.md) — Issue / branch / PR / release の進め方
- [quality-profile.yaml](quality-profile.yaml) — validation taxonomy と gate
- [docs/adr/](docs/adr/) — 長寿命な設計判断
- `.agents/skills/` — project-local に複製した Agent Skills

中断した作業は会話履歴ではなく GitHub Issue、Pull Request、branch、commit、validation evidence から復旧する。手順の正本は `.agents/skills/agent-recovery/SKILL.md` にある。
