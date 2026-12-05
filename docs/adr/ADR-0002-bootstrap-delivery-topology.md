# ADR-0002: 初期 delivery topology と GitHub 単一正本

- Status: Accepted
- Date: 2026-12-05
- Follow-up: ADR-0004

## Context

この project は release-driven solo development profile を基礎にする。標準 profile では release planning / health / portfolio を Linear に置くが、この project では GitHub を唯一の正本とする要求がある。開発中の implementation state と release planning state を複数 service へ分けると、初期段階では reconciliation rule だけが増え、利用する portfolio 機能に見合わない。

公開 project 名は未確定である。仮称で公開リポジトリや公開 package を作ると、後の改名で外部参照と配布 identity を無駄に変更する。一方、開発基盤そのものは名前確定前に検証可能な形で必要である。

## Decision

### GitHub だけを delivery state の正本にする

公開後の canonical state は次へ統一する。

- released / integrated source state: `main`
- active release integration state: `release-x-y-z`
- implementation scope / acceptance criteria / dependency: GitHub Issues
- review / candidate integration / validation evidence: GitHub Pull Requests
- release target grouping: GitHub Milestones
- publication state: GitHub Releases と配布 artifact

Linear は導入しない。GitHub Projects も初期状態では導入しない。1 repository の小規模な release planning は Milestones と Issue metadata で扱い、複数 repository を跨ぐ portfolio 管理が必要になった時点で再評価する。

### release-driven branch topology を維持する

`main` は released / integrated state、`release-x-y-z` は active release integration line とする。ticket branch は Issue 番号だけを使い、ticket PR は merge commit で target release trunk へ landing する。`release-* -> main` の release PR だけ explicit user authorization を必須とする。

最初の公開後は repository settings で merge commit のみを許可し、`main` を ruleset または branch protection で保護する。存在しない CI check 名を推測して required status check にしない。CI が存在する場合でも、固定 required check へ登録するかどうかは安定した workflow identity が確認できてから決める。

### 公開名確定前は GitHub artifact を作らない

公開リポジトリ、GitHub Release、package registry artifact を仮称で作成しない。現在のローカル repository は検証可能な作業状態であり、canonical publication ではない。公開名が確定したら、GitHub repository を作成し、local history と `release-0-1-0` branch を初期状態として publish する。

### 初期 scaffold だけ bootstrap exception とする

GitHub repository と Issue が存在しない間は、通常の Issue → number-only branch → PR flow を成立させられない。この初期 scaffold は bootstrap exception として `main` に直接 commit し、同じ commit から `release-0-1-0` を作成する。GitHub publication 後の変更は通常 flow に従う。

## Consequences

GitHub 以外に reconciliation 対象を持たず、Issue / PR / milestone / release の整合を一つの system で確認できる。一方、Linear の portfolio view は利用できない。複数 project の release health を横断管理する必要が生じた場合は、この ADR を revise する。

ローカル scaffold は公開名が決まるまで canonical remote を持たない。この期間の validation evidence は local commit SHA に結び付くが、GitHub 上の review evidence ではない。公開後に初期 scaffold をそのまま release 済みとして扱わず、最初の release PR と publication validation を別途実行する。

## Re-evaluation

次のいずれかが発生したら再評価する。

- 複数 repository の release portfolio を継続的に管理する必要が生じる
- GitHub Milestones では dependency / health / forecast を十分に表現できない
- project 名と公開範囲が確定し、private / public の publishing policy を固定できる
- 初期 scaffold を公開後の release train へ正式に接続する
