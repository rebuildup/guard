# ADR-0008: `.guard/baseline.json` で既存 finding を grandfather する

- Status: Accepted
- Date: 2026-12-08
- Related: Issue #63, aude-skills#280

## Context

`code/lint-baseline` を含む external adapter check は index 全体の finding を violation として報告する。baseline / diff 機構がないため、guard 導入前から lint 負債を持つ repository では全 finding が commit を塞ぎ、採用自体が不可能になる (実測: ae-a8n 3572 件、Aulymo_v03 1515 件級)。

受け入れ可能な設計は「新規負債の拒否」を維持したまま既存負債だけを grandfather することである。規約緩和 (opt-in 化) は goal の「例外を増やさない」制約に反し、diff 検査のみでは既存 file への追記負債を扱えない。

## Decision

repository が commit する `.guard/baseline.json` を、external adapter finding の accepted-debt 台帳として導入する。

- 形式は `{version: 1, findings: [{rule, path?, code, message}]}`。`rule` は catalog rule id、`code` / `message` は adapter が正規化した finding の値をそのまま記録する。`path` は project-global finding で省略する。
- 一致は完全一致 (rule + path + code + message の組) とし、multiset ではなく集合として扱う (同一 finding は rule ごとに重複排除済み)。一致した finding は violation にせず accepted debt とする。一致しない finding は通常どおり violation であり、**新規負債は拒否される** (ratchet)。
- baseline が抑制できるのは external adapter (oxlint / biome / knip / ast-grep / clippy / command) の finding のみ。builtin structural check の violation は baseline 化できない。構造規約の負債は引き続き refactoring で解消する。
- baseline file は Git index に commit されるため index signature の一部であり、変更は conformance cache を invalidate する。さらに `cache::adapter_configs_changed` が `.guard/baseline.json` を全 external rule の observable input として監視し、scope に関係なく再評価を強制する。baseline から entry を消せば、まだ存在する finding は次回 run で violation に復活する。
- malformed / 未対応 version の baseline file は diagnostic (`guard/baseline`, required) を出し、empty baseline として fail closed する。黙って finding を抑制も違反も変えない状態にはしない。
- 生成は `guard check --emit-baseline <path>`。suppressed を含む全 external finding を uncached で評価して書き出す (cache 済み rule の finding を取りこぼして baseline が縮まないよう、emit 時は cache を使わない)。生成物を commit すれば採用時の負債が固定される。

## Consequences

- lint 負債を持つ repo が guard を採用できる。負債の解消はコード修正で進め、baseline の再生成 (`--emit-baseline`) で台帳を縮める運用になる。
- message を含む完全一致のため、tool の message 形式が変わると既存 finding が「新規」扱いで violation に復活し得る。これは fail-closed 方向の誤判定であり、安全側である。抑制漏れ (本来 violation であるべき新規 finding の見逃し) は起きない。
- baseline file 自体は repo 管理のため、review で負債の追加を検出できる。機械的な縮小強制 (自動 prune) は持たず、運用に委ねる。
- rule schema (aude-skills 側 catalog) の変更を伴わない。baseline は guard 固有の repo 設定であり、`.guard/commands.json` と同じ層に置く。
