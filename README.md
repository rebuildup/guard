# guard

`guard` は、Git の pre-commit hook から、ファイル単位で追加・変更できる具体的な開発規約を高速かつ厳格に強制する Rust CLI である。規約本文は `rebuildup/aude-skills` の `rules/` が正本であり、guard は規約の実行・強制機構だけを持つ (ADR-0001)。

## aude-skills との責務境界

`guard` は `aude-skills` の規範に対する**番人**である。規範（違反条件・重大度・Waiver 可否の定義）は `rebuildup/aude-skills` が正本として所有し、guard はそれを機械的に監査して Fail-closed で強制する実行エンジンに専任する (ADR-0038)。guard 側で規範の独自解釈・独自例外を定義することはない。

- 規範の正本: `aude-skills/skills/quality-gate/references/guard-rules.md`
- guard が強制する Rule ID: 下記の `AG-*`。違反時は非ゼロ終了し、`rule_id`・`severity`・`file`・`line`・`message`・`remediation_ref` を含む構造化レポートを返す。
- 例外（Waiver）: 対象 repository の `quality-profile.yaml` の `waivers:` で宣言し、`guard` が機械検証する (AG-WAIVER-001)。期限切れ・記載不備・Waiver 不可ルールへの適用は違反として fail-closed になる。

## 対象と非対象

このツールは、明確な違反条件・適用範囲・例外条件・正例・反例を持つ規約を扱う。Oxlint、Biome、Knip、ast-grep、Clippy など既存の解析器で検査できる規約は各解析器へ委譲し、ファイル名・階層・配置など既存ツールで扱えない規約だけを専用検査で扱う。

加えて、`aude-skills` の規範のうち静的に強制可能なものを `AG-*` Rule ID として常時監査する。違反条件の正本は `aude-skills` 側の [guard-rules.md](https://github.com/rebuildup/aude-skills/blob/main/skills/quality-gate/references/guard-rules.md) であり、guard はその機械的実装である。

| Rule ID | 対象 | 違反条件（要約） | Waiver |
| --- | --- | --- | --- |
| `AG-CI-001` | `.github/workflows/*.yml` | PR 向け workflow が共通ルーター委譲も `base_ref` 分岐・差分スコープも持たず、integration/E2E 相当を無条件実行 | 可 (issue + 期限) |
| `AG-CI-002` | `quality-profile.yaml` | 必須レーン (`fast`, `integration`) の未宣言、参照先タスク/スクリプト不在 | 不可 |
| `AG-CI-003` | `.github/workflows/*.yml` | PR 向け workflow に `concurrency`（`cancel-in-progress: true`）がない | 可 (issue + 期限) |
| `AG-GATE-001` | diff (`base..HEAD`) / 設定 / test | 必須チェック削除、CI 対象からの無根拠な除外、根拠のない skip / lint 無効化の新規追加 | 不可（項目ごとの根拠コメントのみ） |
| `AG-WAIVER-001` | `waivers` 宣言 | 必須項目欠落、不正・期限切れの `expires`、Waiver 不可ルールへの適用 | 不可 |

設計上の責務境界と差分検査の正しさの条件は [ADR-0001](docs/adr/ADR-0001-rule-engine-responsibility-boundaries.md) に記録する。delivery と正本配置は [ADR-0002](docs/adr/ADR-0002-bootstrap-delivery-topology.md) に記録する。配布方式は [ADR-0007](docs/adr/ADR-0007-distribution.md) に記録する。

## Install

配布は GitHub Releases のビルド済みバイナリであり、mise の `github:` backend から導入する。

```toml
# mise.toml / mise.global.toml
[tools]
"github:rebuildup/guard" = "0.2.0"
```

```sh
mise install
```

Release asset は `guard-<version>-<target>` 形式の archive と `SHA256SUMS` で公開される。対応 target は `aarch64-apple-darwin`、`x86_64-apple-darwin`、`x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`、`x86_64-pc-windows-msvc`。WSL は Linux artifact をそのまま使う。

source からの build は repository root で `mise install && cargo build --release --locked` を実行する。

### v0.2.0 への移行 (AG-GATE-002 Waiver 契約)

v0.2.0 は保護面変更の承認契約を変更する。旧来の rule-wide な AG-GATE-002 waiver は不正宣言 (AG-WAIVER-001) となり何も免除しない。移行方法は次のとおりである。

- 既存の広域 waiver を外す: `waivers:` entry の削除だけの差分は正規の撤回として通る (期限切れ・無承認の waiver も同様)。タイミングを分けて、まず撤回だけの PR を入れる。
- これから保護面を変更する: 候補 diff 自身が発行した waiver は承認にならない。owner が先に対象変更 (exact path + before/after) に binding した `approved_change_sha256:` を持つ waiver を base branch へ記録し、候補はその正確な変更だけを適用して承認 entry を消費する。手順の正本は [docs/rule-catalog.md](docs/rule-catalog.md) の `AG-GATE-002` 項である。

## Usage

```sh
guard --version
guard setup              # global pre-commit hook を導入 (冪等)
guard setup --uninstall  # hook を除去
guard check              # Git index を規約 catalog と AG-* 規則で検査
guard check --all        # 差分ではなく全件検査
guard check --base <ref> # AG-GATE-001 の diff 監査の基底を指定
guard check --format json # 構造化レポート (機械可読)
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
