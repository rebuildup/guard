# ADR-0006: 規約強制の製品スコープと正本

- Status: Accepted
- Date: 2026-12-06
- Extends: [ADR-0001](ADR-0001-rule-engine-responsibility-boundaries.md)
- Delivery: [Issue #7](https://github.com/rebuildup/guard/issues/7)

## Decision

初期化時に保留した global Git hook は v0.1.0 の製品スコープとする。常駐プロセス、コミット時の network 通信、AI モデル依存は引き続き非対象とする。

規約は、抽象的な品質評価ではなく、明確な拒否条件を持つ単位に分割する。規約の具体例と判定条件から必要な schema と checker を導く。既存解析器で表現可能な規約は既存解析器を利用し、不足する path/tree 検査だけを内蔵する。新規規約は再ビルド、登録コード、中央一覧編集を要求せず、次回のローカル検査から有効になる。新しい検査能力そのものが必要な場合は schema/adapter の変更として扱う。

規約本文の正本は ADR-0001 の所有境界を維持する。aude-skills は共通規約、dotfiles は個人規約と環境導入、対象 repository は固有規約を所有する。guard は機械可読な規約の契約、実行と判定を所有する。対象 repository が上位規約を無断で緩和できないようにする。デバイス間の同期は既存の環境管理経路に委ね、guard は同期機構を重複実装しない。

full scan と incremental scan の意味は一致させる。適合済み snapshot、規約、検査器、設定その他の判定入力に対する証跡だけを再利用する。影響範囲が証明できなければ全範囲を検査する。必須検査の未実行、規約読み込み失敗、検査器異常を成功扱いしない。ローカル hook の回避を完全には防止できないため、同一検査を CI でも実行可能にする。

実装範囲、依存順、具体的な規約の受入条件は [Issue #7](https://github.com/rebuildup/guard/issues/7) とその関連 Issue を正本とする。ADR に作業計画を複製しない。通常 ticket は変更範囲の契約検証で統合し、全体性能、実環境、配布検証は release candidate に集約する。release から main への統合は ADR-0002 の承認境界を維持する。

## Consequences

規約の追加によって検査対象を拡張できるが、既存検査器で判定不能な意味判断を実装済みと扱わない。共通規約を厳格化する場合は、正本所有者側の変更を伴う。初回リリースは実際の規約データ、グローバル hook、配布、差分検査を成立させるものであり、設計または scaffold の完成だけではリリース可能としない。
