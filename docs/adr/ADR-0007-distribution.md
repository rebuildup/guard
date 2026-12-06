# ADR-0007: GitHub Releases + mise `github:` backend で配布する

- Status: Accepted
- Date: 2026-12-06
- Revises: ADR-0004 (publication 節の配布保留を解消)

## Context

ADR-0004 は公開名と repository を確定したが、Cargo package version `0.0.0` のまま GitHub Release・installer を「最初の release PR と publication validation が完了するまで」作らないと留保した。v0.1.0 の release candidate 検証 (Issue #13) で残ったブロッカーの一つがこの配布経路であり、Issue #23 で方式を決める。

`guard` は単一の静的リンクに近い Rust CLI であり、install 先の環境は user の mise 管理下 (pc-setup の `mise.global.toml`) に統一されている。dotfiles 側の採用契約 (dotfiles ADR-0025) は binary install を pc-setup の mise lock に委ねる。

## Decision

配布 artifact は GitHub Releases のビルド済みバイナリとし、利用者は mise の `github:` backend (`github:rebuildup/guard`) から導入する。cargo-dist、独自 installer script、crates.io publish は採用しない (`publish = false` を維持)。

- `.github/workflows/release.yml` が `v*` tag push で build matrix を実行し、GitHub Release を作成する。`workflow_dispatch` は同じ matrix の candidate build で、Actions artifact として検証用 archive を出すだけで release を作らない。
- target は `aarch64-apple-darwin`、`x86_64-apple-darwin`、`x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`、`x86_64-pc-windows-msvc` の 5 種。WSL は Linux artifact を利用する。
- asset は `guard-<version>-<target>.{tar.gz,zip}` (Unix は tar.gz、Windows は zip) と per-asset `.sha256`、release には集約した `SHA256SUMS` を付ける。archive 内容は binary 1 本だけで、directory は target triple 名を冠する。
- tag `v<version>` と `Cargo.toml` の version は workflow が一致を強制する。source SHA は release notes に記録する。
- mise backend は asset auto-detection に依存する。repo 名 prefix・OS/arch・archive 形式の scoring で一意に選ばれる命名を維持し、consumer 側で `asset_pattern` を固定しない。

## Consequences

- install 経路は `mise install` 一発に集約され、pc-setup の既存 tool provisioning 契約 (mise.global.toml + lock) にそのまま接続できる。
- candidate 検証は release を作らずに Actions artifact で行える。正式 release は承認済み tag/source に限定される。
- mise の asset 選択は heuristic であるため、asset 命名を変える変更は install 経路を壊し得る。命名は本 ADR の contract として扱う。
- Windows artifact は CI 上の cross-compile ではなく windows runner の native build であり、実機未検証の target を「確認済み」とは記録しない (Issue #26 の multi-env 検証で扱う)。
- checksum は release asset に対する改竄検知であり、署名 (cosign 等) は行わない。信頼境界は GitHub Releases と mise の検証に置く。

## Re-evaluation

次のいずれかが発生したら再評価する。

- mise `github:` backend の asset 選択仕様が変わり、現在の命名で一意に選べなくなる
- crates.io など registry 経路が必要になる (その場合は package publish の再決定が先)
- Windows native / WSL 実機検証で artifact の不具合が見つかる
