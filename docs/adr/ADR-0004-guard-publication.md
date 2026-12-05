# ADR-0004: `guard` として公開する

- Status: Accepted
- Date: 2026-12-05
- Revises: ADR-0002

## Context

ADR-0002 は、公開名が未確定の間は仮称で GitHub repository や package artifact を作らないと決めた。公開名は `guard` に確定し、公開範囲は public repository と明示された。これにより、ローカル repository を canonical publication へ接続する条件がそろった。

## Decision

`guard` を project、repository、binary の正式名とする。canonical remote は `https://github.com/rebuildup/guard` とし、public repository として `main` と `release-0-1-0` を publish する。

公開は artifact release を意味しない。Cargo package version は初期 scaffold の `0.0.0` のままとし、GitHub Release、package registry artifact、installer は最初の release PR と publication validation が完了するまで作成しない。

repository settings では merge commit のみを許可し、`main` を branch protection で保護する。required approving review count は 0、conversation resolution は必須、required status checks は固定しない。direct push、force push、branch deletion は通常運用で許可しない。

この公開処理は ADR-0002 の bootstrap exception の一部として扱う。公開後の変更は通常の Issue → number-only branch → PR flow に従う。

## Consequences

GitHub repository が delivery state の唯一の正本になる。公開前のローカル commit は upstream history として保持され、以後の validation evidence は published SHA と GitHub Actions run へ結び付けられる。

`guard` は一般語であり、検索時の識別性は高くない。ただし公開名として確定した以上、識別性だけを理由に binary 名や repository 名を分けない。package registry や installer の公開名は、配布 artifact を設計する時点で衝突の有無を確認する。

## Re-evaluation

次のいずれかが発生したら再評価する。

- public repository を private へ戻す必要が生じる
- package registry 上で `guard` を利用できない、または利用すべきでないことが判明する
- GitHub Release や配布 artifact の公開条件を定める
