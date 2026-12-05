# ADR-0005: GitHub dependency automation の境界

- Status: Accepted
- Date: 2026-12-05
- Related: ADR-0002, ADR-0003, ADR-0004

## Context

public repository では dependency alert、依存更新、GitHub Actions の trust boundary を初期状態から明示する必要がある。一方、ADR-0002 は `main` への正規 delivery path を current release PR に限定する。GitHub Dependabot の version updates は `target-branch` を指定しない限り default branch へ PR を作成し、security updates は常に default branch へ PR を作成する。また `.github/dependabot.yml` は default branch から読まれる。この挙動をそのまま有効化すると、release-driven topology と自動化の向きが衝突する。

調査日: 2026-12-05  
確認元: [Dependabot pull requests](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-pull-requests)、[About the dependabot.yml file](https://docs.github.com/en/code-security/concepts/supply-chain-security/about-the-dependabot-yml-file)

## Decision

Dependabot version updates は Cargo と GitHub Actions に対して有効化し、`target-branch` を active release branch に設定する。初期の対象は `release-0-1-0` とする。新しい release branch へ移行した時点で、branch 作成と同じ変更で `target-branch` を更新する。

この設定は default branch の `.github/dependabot.yml` に届いた時点で実効化する。したがって、最初の release integration が `main` へ merge されるまで、Dependabot は公開直後の `target-branch` を持たない設定を読みうる。その transitional state で `main` 向けの Dependabot PR が現れた場合は merge せず close し、必要な更新だけを Issue 化して release branch 向けに実施する。

Dependabot vulnerability alerts は有効な検出手段として維持する。Dependabot security updates は無効化し、脆弱性修正 PR を default branch へ自動生成させない。alert を確認した場合は通常どおり GitHub Issue を作成し、release branch 向けの ticket PR で修正する。

GitHub Actions では action 参照の full length SHA pinning を repository setting でも必須にする。workflow 内の pin 漏れを review だけに依存させない。

## Consequences

Dependabot による定期更新は release integration line に入り、`main` への arbitrary PR を増やさない。脆弱性修正の自動 PR は生成されないため、検出から修正までに人または agent の triage が必要になる。この遅延は、現時点で external Rust dependency を持たないことと、release topology を保つ利益を考慮して受け入れる。

release branch の切り替えで Dependabot 設定の更新を漏らすと、更新 PR が古い release branch へ向く。release branch transition checklist へこの確認を含める必要がある。

## Re-evaluation

次のいずれかが発生したら再評価する。

- Dependabot security updates が default branch 以外へ安全に向けられるようになる
- external Rust dependency が導入され、手動 triage の遅延が security risk として見合わなくなる
- release branch transition が自動化され、`target-branch` の同期が保証される
- merge executor または repository guard が arbitrary branch から `main` への PR merge を技術的に拒否できるようになる
