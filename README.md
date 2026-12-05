# 開発規約強制 CLI

Git の pre-commit hook から、ファイル単位で追加・変更できる具体的な開発規約を高速かつ厳格に強制するための Rust CLI である。現在は開発基盤と設計境界だけを持つ初期状態であり、規約検査エンジンは未実装である。

公開名は未確定である。ローカル作業識別子 `guard` は Cargo build を検証するためだけに使い、公開リポジトリ名・package 名として確定しない。

## 対象と非対象

このツールは、明確な違反条件・適用範囲・例外条件・正例・反例を持つ規約を扱う。Oxlint、Biome、Knip、ast-grep、Clippy など既存の解析器で検査できる規約は各解析器へ委譲し、ファイル名・階層・配置など既存ツールで扱えない規約だけを専用検査で扱う。

設計上の責務境界と差分検査の正しさの条件は [ADR-0001](docs/adr/ADR-0001-rule-engine-responsibility-boundaries.md) に記録する。delivery と正本配置は [ADR-0002](docs/adr/ADR-0002-bootstrap-delivery-topology.md) に記録する。

## 対応 platform

Windows、macOS、Linux、WSL を対象とする。WSL は Linux 系実行環境として扱い、Windows native とは区別する。現在の scaffold は platform 固有処理を持たない。検査エンジン実装時は path、process、Git object、外部解析器の扱いを platform matrix で検証する。

## Bootstrap

前提は mise だけである。Rust toolchain は repository-controlled な `mise.toml` から導入する。

```sh
mise install
```

`mise.lock` がある環境では次を使う。

```sh
mise install --locked
```

外部の未信頼 branch では、repository-controlled task を実行する前に内容を確認するか、bounded sandbox で実行する。

## 動作確認

現在の scaffold は help と version だけを返す。検査コマンドはまだ存在しない。

```sh
mise exec -- cargo run --locked -- --help
mise exec -- cargo run --locked -- --version
```

## Validation

```sh
mise run validate:fast
mise run validate:integration
mise run validate:release
```

各入口の意味と CI での使い方は `quality/profile.yaml` に定義する。`validate:integration` は ticket integration gate、`validate:release` は release candidate gate である。toolchain と workflow lint の選定理由は [ADR-0003](docs/adr/ADR-0003-development-toolchain-and-validation.md) に記録する。

## Documentation index

- [AGENTS.md](AGENTS.md) — agent が最初に読む root contract
- [CONTRIBUTING.md](CONTRIBUTING.md) — Issue / branch / PR / release の進め方
- [quality/profile.yaml](quality/profile.yaml) — validation taxonomy と gate
- [docs/adr/](docs/adr/) — 長寿命な設計判断
- `.agents/skills/` — project-local に複製した Agent Skills

中断した作業は会話履歴ではなく GitHub Issue、Pull Request、branch、commit、validation evidence から復旧する。手順の正本は `.agents/skills/agent-recovery/SKILL.md` にある。
