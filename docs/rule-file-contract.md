# 規約ファイル契約 (rule file contract)

`guard` が読み込む規約ファイルの機械可読な形式を定義する。規約本文の正本は所有者 repository (共通規約は aude-skills、個人規約は dotfiles、固有規約は対象 repository) にあり、この文書と `schema/rule-file.schema.json` は形式と実行 semantics だけを定める。設計上の責務境界は [ADR-0001](adr/ADR-0001-rule-engine-responsibility-boundaries.md) と [ADR-0006](adr/ADR-0006-enforcement-scope.md) を参照。

## 形式

- 1 ファイル 1 規約。ファイル形式は JSON のみ。
- `schema_version` は整数で、実行中の `guard` が対応する版と一致しなければならない。不一致は読み込み失敗である。
- JSON Schema (`schema/rule-file.schema.json`) に適合しないファイル、未知の field、未知の `checker` / `adapter` / `config` key、参照不正は全て読み込み失敗であり、成功扱いしない。
- コメントや実行可能な任意コードを規約ファイルへ埋め込まない。規約ファイルはデータであり、shell 実行や式評価の対象にしない。

## discovery と rule ID

- 規約 root directory を再帰的に走査し、`*.json` を規約ファイルとして読む。隠し directory と `node_modules` 等の生成物 directory は走査しない。
- rule ID は規約 root からの相対 path から `.json` 接尾辞を除いた POSIX 形式の文字列とする (例: `naming/abbreviation`)。ID は安定であり、ファイル名変更は ID 変更を意味する。
- 規約 source は加算的である。共通 (aude-skills)・個人 (dotfiles)・対象 repository の規約は全て適用される。信頼済み source の規約を対象 repository が無効化・上書きする手段は提供しない。
- 異なる source 間で同一 ID が存在する場合は衝突として読み込み失敗にする。ID の一意性は path で保証し、内容の優先順位付けは行わない。
- 規約 root の走査自体に失敗した場合 (権限、IO エラー、ディレクトリではない等) は読み込み失敗である。一部だけ読めた状態を成功扱いしない。

## 必須 field

| field | 型 | 意味 |
| --- | --- | --- |
| `schema_version` | integer | 形式版。現行は `1`。 |
| `title` | string | 規約の短い名前。 |
| `summary` | string | 何を拒否・要求するかの説明。 |
| `rationale` | string | 任意。存在理由の背景。 |
| `scope` | object | `include` (必須、index path への glob の非空配列) と `exclude` (任意)。評価対象 path の絞り込み。 |
| `checks` | array | 1 件以上の check。各 check が engine・granularity・config を持つ。 |
| `exceptions` | array | 任意。`{path, reason, contract?, attestation?}`。`path` は具体的な glob、`reason` は必須、`contract` は外部契約・framework 規定・仕様への pointer。`attestation` は provenance に結び付く抑制条件 (後述)。repository 全体を覆う例外は認めない。 |
| `examples` | object | `valid` / `invalid` の配列。各要素は文字列 (path または snippet) または `{path?, content?, note?}`。check 種別ごとの解釈は後述。 |
| `message` | string | 違反 message の template。`{path}`・`{rule}` を参照できる。 |
| `required` | boolean | 既定 `true`。`false` の規約は違反を warning として報告する。ただし実行不能な required 規約は常に fail closed。 |
| `limitations` | array of string | 任意。規約の一部を機械判定できない場合に、未対応の側面を明示する。未対応を黙って除外しないための欄であり、記載された側面は適合判定の対象外であることを意味する。 |

## check の種類

各 check は `engine` で種類を判別する discriminated union である。

### built-in check

`{"engine": "builtin", "checker": "<id>", "granularity": "...", "config": {...}}`

built-in checker は path・Git index metadata・最小限の file content marker のみを扱い、言語解析や lint rule を再実装しない。`granularity` は `file-local` / `directory-local` / `project-global` のいずれかで、その check の結果を完全に決定する最小 scope を宣言する。証明できない場合は `project-global` とする。

両 engine 共通の optional field `requires` は check の適用条件を宣言する。index path への glob の配列で、少なくとも 1 件が index 上の path に一致する場合にのみ check が適用される (any-of)。空・省略時は常に適用される。stack 固有の check (例: JS package を必要とする knip、Cargo project を必要とする clippy) は対応する manifest や package 境界を `requires` で明示し、非対象 repository では tool を起動せず diagnostic も出さない。適用可否の変化 (manifest の追加・削除) は cache の再評価条件に含まれる。

| checker | 責務 | config (v1) |
| --- | --- | --- |
| `path.token` | path の token (basename・directory 名を区切り文字と camelCase で分割した単位) に対する辞書規則 | `map`: `{ "denied-token": "canonical-token" }` の object。denied token が path に現れたら違反。`match`: `"basename"` (既定) または `"any-segment"`。 |
| `path.pattern` | 明示 pattern による path 判定 | `pattern`: Rust regex。`target`: `"basename"` / `"path"` / `"any-segment"`。 |
| `path.hierarchy` | 親子 directory・leaf の token 関係 | `relation`: `"parent-child-shared-token"` (親 directory 名の token が子 entry の token と 1 つ以上一致する階層を拒否)。token 分割は既定規則 (区切り文字と camelCase) を使う。framework 規定名の除外は `exceptions` で行う。 |
| `path.sibling` | 同一 directory 内の正規化名衝突 | `aliases`: `{ "variant": "canonical" }` の object (省略時は大小文字・区切り文字の正規化のみ)。同一 directory で正規化後に同名となる file 同士・directory 同士を拒否し、両者は混同しない。`numbered_directories`: boolean (既定 `false`)。有効時は無番号の兄弟 directory が存在する場合に限り、同じ正規化基底名に数字 suffix を付けた directory を拒否する。`v1/` と `v2/` のように無番号の兄弟がない場合は対象外。directory の違反 path と例外は末尾 `/` を持つ。 |
| `path.placement` | 配置規則 | `rules`: `[{ "paths": [glob], "require_prefix": "..." または "forbid_tracked": true }]` の配列。`forbid_tracked` は index に存在すること自体を違反とする。 |
| `tree.child-count` | directory の直下の子数 | `child_count`: 非負整数（等値で拒否）または `max_children`: 非負整数（上限超過で拒否）のどちらか一方。`count_files` / `count_directories`: 既定 `true`、両方 `false` は不可。`include_root`: 既定 `false`、`true` のとき root の scope path は `.`、違反 path は `./`。tracked leaf（symlink / gitlink を含む）は file として一度だけ数える。単一 child 拒否は `child_count: 1`、直下 file 10 件超過の拒否は `max_children: 10, count_files: true, count_directories: false`。上限判定または root 評価は cache の正当性のため `project-global` として実行する。 |
| `tree.evidence` | 機械可読な証跡の要求 | `evidence`: 証跡を示す glob (例: 同一 directory の `*.status.json`)。`/` を含まない glob は同一 directory 内の basename に、含む glob は repo 相対 path に適用する。対象 path と同じ directory に証跡が存在しない場合を違反とする。frontmatter key 形式は v1 未対応。 |

### external check

`{"engine": "external", "adapter": "<id>", "adapter_version"?: "...", "granularity": "...", "config": {...}}`

external check は既存解析器へ委譲する。adapter は解析規則を実装せず、対象解決・index snapshot からの入力生成・process 実行・結果正規化・version/report 取得だけを担当する。adapter が未導入・version 不一致・timeout・出力 parse 失敗の場合は fail closed である。adapter ごとの `config` でサポートする key と rule 参照は adapter contract で定義し、未知 key は読み込み失敗とする。

| adapter | 用途 | config (v1) |
| --- | --- | --- |
| `oxlint` | JS/TS lint rule | `rules`: `["plugin/rule", ...]`。`config`: inline override object (任意)。対象拡張子は adapter が決める。 |
| `biome` | JS/TS/JSON/CSS lint・format 規則 | `rules`: `["group/rule", ...]`。`config`: inline override object (任意)。 |
| `knip` | 未使用 file/export/dependency・循環の検出 | `issue_types`: `["files", "exports", "types", "dependencies", "cycles"]` の部分集合。`config`: knip config への override object (任意)。 |
| `ast-grep` | 構文パターン規則 | `rules`: `[{ "id": "...", "language": "...", "rule": {...} }]` (ast-grep rule の object 配列)。 |
| `clippy` | Rust lint | `lints`: `["clippy::lint-name", ...]`。`config`: `clippy.toml` への override object (任意)。 |
| `command` | 信頼済み生成・検証 command (generated 規約等) | `contracts`: 対象 repository が登録した生成契約 ID の配列。command argv・inputs・outputs・workdir は登録側が持ち、規約ファイルは ID 参照だけを持つ。空配列は対象なしを意味し valid。登録のない ID は読み込み失敗。 |

### external check の実行契約

- 入力は Git index の materialized snapshot (`git checkout-index`) であり、working tree の未 staging 内容・untracked file・`.git` は含まない。検査用の一時 directory で実行し、index と working tree を変更しない。materialization path は worktree ごとに安定 (`<temp>/guard-stable-<git-dir hash>`、`GUARD_STATE_DIR` で移動可能) であり、同一 worktree の連続 run で tool の path-keyed cache (cargo fingerprint 等) が再利用される。並行 run は lock file で直列化し、取得できない場合は一意の一時 directory へ fallback する (正しいが cache は cold)。
- 同一 `adapter`・同一 `config`・同一 `adapter_version` の check は 1 回の process 起動にまとめる。規約ごとに 1 process とはしない。scope が index 上のどの path にも一致しない batch は tool を起動しない。
- tool の version は run ごとに 1 回だけ probe し、`adapter_version` が指定された場合は報告 version への部分一致で検証する。不一致・tool 不在・timeout・出力 parse 失敗はすべて diagnostic であり、規約違反とは区別される。required 規約の check が実行できない場合は成功としない。
- tool は materialized index (system temp 配下) を cwd として実行し、その directory が version manager の設定探索 root になる。`mise.toml`・`rust-toolchain.toml` などの project-local toolchain 設定は index content としてのみ解決され、working tree・unstaged・untracked の設定 file は tool から不可視である。machine-global の version manager 設定 (mise global config、rustup home 等) は引き続き有効である。version manager は cwd から filesystem root まで設定 file を遡って探索するため、materialized index の祖先 directory (system temp やその上位) に project 設定 marker (`mise.toml`・`Cargo.toml`・`rust-toolchain.toml`・`.git` 等) が存在する場合は tool 実行を fail closed で拒否する。この ancestor 状態は engine identity にも畳み込まれ、marker の出現・消失・変更時に conformance cache が正しく無効化される。commit 時の検査で version manager が tool の install・download・network fetch を行わないよう、mise 系 shim には auto-install を無効化する env (`MISE_AUTO_INSTALL` 等) を、rustup proxy には `RUSTUP_AUTO_INSTALL=0` を設定する。解決できない toolchain は install を試みず diagnostic となる。
- `oxlint` は要求 rule を `-D` で強制し、repo 側 config で無効化できないようにする。`config` key は config file 全体の override として扱う。`biome` は要求 rule のみを `error` で有効化した生成 config を使う。`knip` は `issue_types` を `--include` に、`config` を knip config override に渡す。`ast-grep` は rule object 配列を YAML 化して `--inline-rules` に渡す (rule object は ast-grep の rule schema に従い、regex 指定は `regex` key を使う)。`clippy` は `cargo clippy --offline` で実行し、network による依存取得を行わない。依存が cache にない repository では diagnostic になる。
- `command` adapter の登録は index で追跡される `.guard/commands.json` が正本である。`{"schema_version": 1, "commands": [{"id", "argv": [...], "outputs": [glob...], "timeout_seconds"?}]}`。argv は shell を介さない配列実行であり、規約ファイルは任意 command を指定できない。`outputs` に一致する file は実行後に index blob と byte 比較し、差分・未追跡の生成物は違反となる。contract は batch をまたいで 1 回だけ実行される。

## examples の解釈

- `path.*` / `tree.*` check を持つ規約では、example は repository-relative path を基本とする。`{path, note}` object で補足できる。
- external check (特に `command`・構文規則) では、`{path, content, note}` で path と content snippet を組にできる。
- examples は契約テストと文書の両方で使う。実行可能な判定との一致は #9 以降の contract test が保証する。

## 適用と判定

- `scope.include` / `exclude` は Git index 上の path に対する glob で評価する。glob は `*`・`**`・`?`・`[...]`・`{a,b}` の brace 展開をサポートし、OS 依存の path 表記差を吸収するため `/` 区切りに正規化して比較する。`*` と `?` は `/` を跨がず、`**` は任意の深さに一致する。
- `exceptions` は `scope` 適用後の path に対して評価し、適用された違反を抑制する。例外自体も規約 file の一部として hash に含まれる。
- `exceptions[].attestation` (`{kind, manifest}`) は例外を provenance に結び付ける。`kind: "sha256-manifest"` では `manifest` (index path への glob) が指す manifest file 群 (`{"version":1,"files":{"<repo-relative-path>":"<sha256 hex>"}}`) を読み、違反 path が登録済みかつ index blob content の sha256 が一致する場合にのみ抑制する。未登録・hash 不一致・manifest 不在/ malformed・manifest 間の hash 衝突は全て fail closed で抑制しない。manifest の問題は owning rule の diagnostic になる。manifest blob identity は conformance cache の rule fingerprint に畳み込まれ、manifest 編集で再評価が強制される。attestation なしの例外は従来どおり無条件に抑制する。
- 規約の判定入力には rule file の内容 hash、schema version、checker/adapter の identity と version、対象 index blob identity、関連設定 hash が含まれる (#11 の cache key)。
- adapter の engine identity は次の順で決まる。解決した binary が version manager の shim/proxy (mise shims、rustup proxy) の場合は manager の機械固有状態 (install・toolchain・global config・選択 env) の複合 filesystem fingerprint、実体 binary の場合は binary 自身の fingerprint、判定不能な dispatcher の場合のみ `--version` probe を使う。mise 管理下の binary (shims・`installs/<plugin>/<version>/` 配下・`rust-proxies`) の場合、version dir 直下だけでなく `node_modules` 等に深く nest した実行 payload まで再帰的に stat する payload fingerprint を engine identity に畳み込み、同一 version 内での executable の in-place 書換えも cache を無効化する。payload walk はその binary を供給し得る plugin に scope され、rust backend の proxy は rustup 状態 fingerprint も併記する。読取り不能な状態は error kind として fingerprint に記録し、欠落・空 tree と区別する (fail closed)。project-local の toolchain 設定 (`mise.toml`・`rust-toolchain.toml`・`mise.lock`・`.tool-versions`・`.cargo/config.toml` 等) は index content であり、cache の設定 file 監視 glob で変更を検出する。fingerprint 経路では cache hit 時に外部 process を一切起動しない。manager 状態のいずれかが変化すれば identity が変わり安全に再検査される。すべての external identity には materialized index 祖先の ambient marker fingerprint が付随し、`command` adapter はこの ambient identity のみを持つ。
- 規約の追加・変更・削除は次回のローカル検査から有効であり、CLI の再ビルドを要求しない。

## v0.1.0 catalog

v0.1.0 で有効化する共通規約の一覧と正本上の位置は [rule-catalog.md](rule-catalog.md) を参照。catalog は release ごとの scope contract であり、規約本文は引き続き所有者 repository が正本を持つ。
