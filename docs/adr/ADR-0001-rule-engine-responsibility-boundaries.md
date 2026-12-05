# ADR-0001: 規約検査エンジンの責務境界

- Status: Accepted
- Date: 2026-12-05

## Context

このツールは、具体的な開発規約を Git pre-commit hook で高速かつ厳格に強制する。規約は 1 ファイル 1 規約とし、ディレクトリで分類する。規約ファイルの追加・変更に CLI の再ビルドを要求しない。

検査には 2 種類ある。Oxlint、Biome、Knip、ast-grep、Clippy など既存解析器で表現できる規約と、ファイル名・階層・配置など既存解析器の責務外にある規約である。既存解析器の解析能力をこのツールへ再実装すると、誤判定と保守負担が増える。一方、path だけで判定できる規約に外部解析器を必須へすると、pre-commit の起動コストと導入負担が増える。

速度のために適合状態を保存し、変更差分だけを再検査する必要がある。ただし、規約・検査器・対象ファイルのどれが変わっても結果が変わり得る。差分検査と全件検査が異なる判定を返すなら、開発者は state を消すまで誤った結果に拘束される。

## Decision

### 規約本文と実行機構を分離する

規約本文の正本はこのリポジトリに置かない。共通開発規約は aude-skills、環境導入と個人追加規約は dotfiles、対象 project 固有の規約は対象 repository が持つ。このリポジトリは、規約ファイルの形式、読み込み、検査実行、結果判定、適合状態、pre-commit への接続を所有する。

規約ファイルは実行時に走査する。規約の追加・変更・削除は再ビルドなしで検査対象へ反映する。規約ファイルの schema と検査器 interface はこのリポジトリの公開 contract として version 管理する。

### 検査器を 2 つの責務へ分ける

外部解析器で検査できる規約は adapter 経由で既存解析器へ委譲する。adapter は解析規則そのものを実装せず、対象解決、入力生成、process 実行、結果の正規化、version/report 取得だけを担当する。

既存解析器で表現できないファイル名・階層・配置の規約だけを built-in checker として実装する。built-in checker は path、Git index metadata、必要最小限の file content marker を扱い、言語解析や lint rule を再実装しない。

### Git index を唯一の検査対象 snapshot にする

pre-commit の判定入力は Git index が表す snapshot に限定する。unstaged な変更は判定入力にしない。検査対象の file identity は path と index blob identity に結び付ける。外部解析器が実ファイルを必要とする場合も、index snapshot から materialize した内容を使い、working tree の残存差分へ依存しない。

### 差分検査を full scan の短縮として定義する

full scan を判定の意味上の基準とする。incremental scan は、同じ index snapshot に対する full scan と同じ結果へ収束する実行戦略である。別の判定手続きを新たに定義しない。

adapter または built-in checker ごとに、file-local、directory-local、project-global のどの粒度で結果が独立するかを宣言する。影響範囲を証明できない checker は project-global として扱い、関連する全件検査へ倒す。依存関係を横断する checker について、変更ファイルだけへ外部ツールを適用した結果を full scan と同じとみなさない。

differential test では、同じ fixture 群・同じ index snapshot・同じ規約集合に対して full scan と incremental scan を実行し、違反の有無、rule identity、対象 path、message identity が一致することを検証する。

### 適合状態は derived cache とする

適合状態は canonical source にしない。derived cache として保存する。cache key には少なくとも rule file identity、rule content hash、checker identity/version、対象 path、index blob identity、関連設定 hash を含める。rule schema、規約内容、checker version、除外条件、対象 blob のいずれかが変われば対応する cache entry を無効化する。

cache が欠損・破損・読み込み不能な場合は以前の成功を推定せず再検査する。必要な再検査を実行できない場合は fail closed で非適合として終了する。cache は machine-local state に置き、Git の正本へ commit しない。

### 実行責務を小さい境界へ分ける

実装時の主要境界は次のとおりとする。

- rule catalog loader: 規約ファイルの discovery、parse、schema validation、diagnostic
- target resolver: Git index snapshot、変更集合、削除・rename の解決
- execution planner: 規約ごとの影響範囲と checker granularity から必要検査を決定する
- external checker adapter: 既存解析器の実行と結果正規化
- built-in structural checker: path/name/placement 規約の判定
- conformance store: 適合状態の記録と invalidation
- reporter: violation、load failure、unexecuted required check を区別して報告する
- hook runner: pre-commit process への接続と exit status の決定

これらは実装の module 名を固定するものではない。責務が分離されていることを示す設計境界である。

### fail closed にする

次は成功扱いしない。

- 1 件以上の規約違反
- 規約ファイルの parse / schema / reference 解決失敗
- 対象規約へ必要な checker が存在しない
- full scan / incremental scan に必要な対象解決の失敗
- cache 復元後に必要な再検証を実行できない状態
- 外部 checker の起動失敗、timeout、version/report 取得失敗

### runtime 依存を限定する

常駐プロセス、コミット時 network 通信、AI モデルへの依存を設けない。外部解析器は local executable として呼び出し、version を検査 evidence へ記録する。Rust 側の platform 差は path・process・encoding・symlink 扱いへ局所化し、Windows native、macOS、Linux、WSL-as-Linux で同じ規約意味を保つ。

## Consequences

規約本文の変更は、所有者側 repository で review できる。CLI は規約追加のたびに再配布されない。既存解析器の進化には adapter version の更新で追従できる。

差分検査の性能は checker granularity に依存する。project-global checker は差分最適化できず、必要に応じて full scan を実行する。性能と正しさが競合した場合は正しさを優先する。

state は高速化のための cache であり、正しさの根拠ではない。利用者は cache を削除しても同じ index snapshot と規約集合から同じ判定を再構成できる。

## Non-goals

この ADR は独自 DSL の構文、個別規約の内容、配布方法、global hook への実装適用を決定しない。これらは別途設計する。
