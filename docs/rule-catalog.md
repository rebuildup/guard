# v0.1.0 規約 catalog

v0.1.0 で有効化する共通規約の索引。形式は [rule-file-contract.md](rule-file-contract.md)、正本の所有境界は ADR-0006 に従う。規約ファイルの canonical な置き場は aude-skills の `rules/` であり、この表は release scope と engine 割当の contract である。

status の意味: `adopted` は所有者 repository へ反映済み、`proposed` は所有者側の PR/Issue で提案中、`pending` は未着手。共通規約の所有者側反映は aude-skills Issue #273 / PR #274 (draft) で提案中であり、個人規約・同期境界は dotfiles Issue #308 で検討中である。

| rule ID | 規約 | engine | granularity | status |
| --- | --- | --- | --- | --- |
| `naming/abbreviation` | 登録済み語は略語 token を使う | builtin `path.token` | file-local | proposed |
| `naming/parent-leaf-duplication` | 親 directory と leaf の同一 token を拒否 | builtin `path.hierarchy` | directory-local | proposed |
| `naming/no-multiple-hyphens` | 任意命名の basename でハイフン 2 個以上を拒否 | builtin `path.pattern` | file-local | proposed |
| `naming/nonstandard-terms` | 規約辞書の非標準同義語を拒否 | builtin `path.token` | file-local | proposed |
| `naming/sibling-alias-collision` | 別名正規化後に同名となる sibling を拒否 | builtin `path.sibling` | directory-local | proposed |
| `naming/temporary-names` | 一時性 token を通常ソースで拒否 | builtin `path.token` | file-local | proposed |
| `structure/single-child-directory` | 単一 child directory の階層を拒否 | builtin `tree.child-count` | directory-local | proposed |
| `structure/abstract-classification` | 任意の抽象分類 directory を拒否 | builtin `path.token` | file-local | proposed |
| `placement/required-locations` | docs/・public/・.tmp/・.reference/ の配置規則 | builtin `path.placement` | file-local | proposed |
| `hygiene/barrel-files` | 未使用・循環・透過再 export の index/barrel を拒否 | external `knip` + `ast-grep` | project-global | proposed |
| `hygiene/orphan-fixtures` | test 参照・discovery 契約のない fixture を拒否 | external `knip` + builtin `path.pattern` | project-global | proposed |
| `hygiene/stale-patches` | 適用完了・不要化の証跡なき patch/migration を拒否 | builtin `tree.evidence` | project-global | proposed |
| `hygiene/generated-drift` | 生成物と生成元の不一致を拒否 | external `command` | project-global | proposed |
| `code/lint-baseline` | 既存解析器で強制するコード規約 | external `oxlint` / `biome` / `clippy` / `ast-grep` | project-global | proposed |

## engine 判定の根拠

- path・階層・配置・token 辞書は Git index の path metadata だけで判定できるため built-in checker とする。言語解析を再実装しない (ADR-0001)。
- 未使用 export/file/dependency・循環は knip の module graph 解析が必要なため external とする。knip は entry からの到達解析で unused files / exports / types / dependencies / cycles を報告する (https://knip.dev/reference/issue-types)。
- lint 系規約は oxlint (JS/TS、600+ rule)・Biome・Clippy・ast-grep の実在 rule だけを参照し、検出不能な意味判断は規約に含めない。
- generated 検証は隔離 snapshot 内での再生成が必要なため、対象 repository が信頼済みとして登録した `command` adapter に限定する。
- `command` adapter の command は規約ファイルから任意指定できない。信頼済み登録の機構は #10/#12 で確定する。

## 既知の未対応事項

- `hygiene/barrel-files` の「参照されない再 export」「循環」は knip の `exports`/`cycles` issue type で検出する。「透過再 export のみの任意 index」の判定は ast-grep の構文パターンで表現し、表現できない残余は未対応として明示する。
- `code/lint-baseline` の具体的な rule 集合は対象 repository の stack に依存する。v0.1.0 では adapter 契約と代表 rule のみを確定し、repo ごとの rule 選定は導入時に行う。
- receiver と重複する意味の判定など、既存規則にも明示的構文パターンにもない意味判断は規約化しない (#8 受入条件)。
