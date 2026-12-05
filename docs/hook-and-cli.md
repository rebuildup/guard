# Global hook・CLI・設定契約

`guard` の配布形態と強制経路の契約。規約ファイルの形式は [rule-file-contract.md](rule-file-contract.md)、エンジン境界は [ADR-0001](adr/ADR-0001-rule-engine-responsibility-boundaries.md)、対象範囲は [ADR-0006](adr/ADR-0006-enforcement-scope.md) を正本とする。

## CLI

```
guard setup [--uninstall]   # global pre-commit hook の導入/撤去
guard check [--rules <dir>...] [--root <path>] [--no-cache] [--all]
guard status                # 設定・catalog・cache の状態表示
guard doctor                # hook/規約/tool/cache の診断
```

- `check` は常に Git **index** を検査する。working tree の未 staging 内容は入力ではない。
- `--rules` を省略した場合、信頼された規約 root を設定から解決する (下記)。明示 `--rules` はテスト・一時検証用であり、hook からは使わない。
- `--all` は advisory (`required: false`) 規約の違反・診断を failure に昇格する。通常の `check` では warning として報告され exit code に影響しない (rule-file-contract の `required` 契約)。
- `--no-cache` は conformance cache (ADR-0001 の derived cache) を使わず全件評価する。

## 設定 directory

`$GUARD_CONFIG_DIR` → `$XDG_CONFIG_HOME/guard` → `~/.config/guard` (Windows は `%APPDATA%\guard` → `%USERPROFILE%\.config\guard`) の順で解決する。機械ローカルの user state であり、検査対象 repository の管理物ではない。対象 repo は自分に適用される規約を追加・削除・緩和できない。

```
<config>/
  config.json   # 任意。{ "rules": ["<dir>", ...] } で additive な規約 root を列挙
  rules/        # config.json がない/空のときの既定規約 root
  hooks/        # core.hooksPath が指す hook 配置 directory
```

`config.json` の `rules` が非空ならそれらが root になり、空または未存在なら `rules/` が使われる。相対パスは config directory 基準で解決する。

## Global hook

`guard setup` は `<config>/hooks/pre-commit` に POSIX sh の shim を置き、`git config --global core.hooksPath` をその directory に設定する。

- **既存 hook との共存**: global `core.hooksPath` が未設定のときだけ設定する。他者の値が既にある場合は上書きせず error とし、`guard doctor` が conflict を報告する。repo 固有の `core.hooksPath` (Husky 等) は global より優先されるため、その repo では guard は適用されず `doctor` が warn で明示する。
- **local hook の連鎖**: shim は shadow された既定位置 `<git-common-dir>/hooks/pre-commit` が存在すれば先に実行し、その exit code を保持する。local hook の失敗は成功に変わらない。guard 自体の失敗も同時に報告される。
- **fail closed**: `guard` binary が PATH にない場合、shim は commit を拒否して `guard doctor` / `guard setup --uninstall` を案内する。
- **冪等**: `setup` の再実行は同じ状態に収束する。`setup --uninstall` は global `core.hooksPath` が guard の directory を指す場合に限り unset し、hook file を除去する。他者の値は触らない。

### 防げないもの (明示)

client-side hook は次を単独では防止できない。これらは同じ `guard check` を CI で実行して補う (ADR-0006):

- `git commit --no-verify`
- repo 固有 `core.hooksPath` による local override
- `git commit-tree` / `git hash-object` 等の plumbing・API commit
- hook file や global git config の手編集による無効化

## dotfiles との所有境界

規約本文・個人規約・導入/同期経路の所有は dotfiles が担う (ADR-0024)。具体的な config directory・規約 root・hook 有効化の採用契約は dotfiles ADR-0025 (rebuildup/dotfiles#309、Issue rebuildup/dotfiles#308) が正本であり、本書の path 規定と相互参照する。guard は同期機構を持たず、`<config>/rules` 以下の directory を信頼済み入力として読むだけである。規約の local edit は次回 `guard check` から即時反映され、device 間の反映は dotfiles の既存同期経路に従う。
