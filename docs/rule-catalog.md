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

## AG-* 規則 (aude-skills 番人監査)

`aude-skills` の規範のうち静的に強制可能なものは、Rule ID (`AG-*`) 付きの常時監査規則として `guard check` に組み込まれている。違反条件・重大度・Waiver 可否の正本は `aude-skills` 側の [`guard-rules.md`](https://github.com/rebuildup/aude-skills/blob/main/skills/quality-gate/references/guard-rules.md) と [ADR-0038](https://github.com/rebuildup/aude-skills/blob/main/docs/adr/ADR-0038.md) であり、この表は guard 側の実装対応を示す。guard は独自の規則や例外をここに追加しない。

違反時は非ゼロ終了し、各違反に `rule_id` / `severity` / `file` / `line` / `message` / `remediation_ref` を含む構造化レポートを返す (`guard check --format json`)。Waiver は対象 repository の `quality-profile.yaml` の `waivers:` で宣言し、guard が機械検証する (AG-WAIVER-001)。

| Rule ID | 対象 | 違反条件 | Waiver | 正本 ref |
| --- | --- | --- | --- | --- |
| `AG-CI-001` | `.github/workflows/*.yml` | PR トリガー workflow が共通ルーター未委譲かつ `base_ref` 分岐・差分スコープ (`fast` / `changed`) なしで、`validate:integration` / E2E 相当を無条件実行 | 可 (issue + 期限) | [verification-stage-placement.md](https://github.com/rebuildup/aude-skills/blob/main/skills/quality-gate/references/verification-stage-placement.md) |
| `AG-CI-002` | `quality-profile.yaml` | 必須レーン (`fast`, `integration`) 未宣言、または参照先 task / script がリポジトリに存在しない (`mise.toml` / `package.json` / `scripts/`) | 不可 | 同上 |
| `AG-CI-003` | `.github/workflows/*.yml` | PR トリガー workflow に `concurrency` + `cancel-in-progress: true` がない | 可 (issue + 期限) | 同上 |
| `AG-CI-004` | `.github/workflows/*.yml` | Workflow honesty 欠陥: `GITHUB_HEAD_REF` を参照する PR トリガー workflow で `actions/checkout` に明示 `ref:` がない、job に `timeout-minutes` がない、branch scoping なしの `push` + `pull_request` で同一フルジョブを重複実行 | 可 (issue + 期限) | [gate-honesty.md](https://github.com/rebuildup/aude-skills/blob/main/skills/quality-gate/references/gate-honesty.md) |
| `AG-GATE-001` | diff (`base..HEAD`) / 設定 / test | 必須チェック削除、CI 対象からの無根拠な除外 (`paths-ignore` 等)、根拠コメントのない test `skip` / lint 無効化 directive の新規追加 | 不可（項目ごとの根拠コメントのみ） | [gate-honesty.md](https://github.com/rebuildup/aude-skills/blob/main/skills/quality-gate/references/gate-honesty.md) |
| `AG-GATE-002` | diff (`base..HEAD`) | 保護対象 gate 定義 surface (`.github/workflows/**`, `quality-profile.yaml`, `REVIEW.md`, `.claude/settings*.json`, `CODEOWNERS`) を明示的な承認 (有効 Waiver) なしで変更 | 可 (issue + 期限) | [harness-enforcement.md](https://github.com/rebuildup/aude-skills/blob/main/skills/quality-gate/references/harness-enforcement.md) |
| `AG-SKILL-001` | `skills-lock.json` / `.agents/skills/` / `.claude/skills/` / `.gitignore` | 破損または必須 schema 違反の `skills-lock.json`、lock 未記録の外部 skill file / script の無断ベンダリング、`--gitignore` 導入 skill の配置先と `.gitignore` の不整合 | 可 (issue + 期限) | [skill-selection](https://github.com/rebuildup/aude-skills/blob/main/skills/skill-selection/SKILL.md) |
| `AG-SOT-001` | repo files / Markdown | 廃止済み外部 tracker 設定 (Orca / Linear SoT 設定) の再導入、または解決不能なローカル相対 Markdown link (anchor 含む) | 可 (issue + 期限) | [github-delivery](https://github.com/rebuildup/aude-skills/blob/main/skills/github-delivery/SKILL.md), [ADR-0037](https://github.com/rebuildup/aude-skills/blob/main/docs/adr/ADR-0037.md) |
| `AG-PY-001` | diff (`A`/`C`/`R` ファイル) | 新規追加・コピー・非 Python → Python リネームされた `.py` / `.pyw` / `.pyi` ファイル、または Python shebang (`python*` / `pypy*`) を持つ新規ファイルで、Accepted な project-local ADR に裏付けられた有効な `.config/python-exceptions.json` エントリがない | 不可（`.config/python-exceptions.json` + Accepted ADR のみ） | [python-guard.md](https://github.com/rebuildup/aude-skills/blob/main/skills/quality-gate/references/python-guard.md), [ADR-0001](https://github.com/rebuildup/aude-skills/blob/main/docs/adr/ADR-0001.md) §11 |
| `AG-MEDIA-001` | 追跡対象リポジトリファイル | `.config/media-exceptions.json` に理由つきで明示許可されていない `.png` / `.bmp` / `.tif` / `.tiff` / `.gif` のコミット（既定の恒久形式: `.webp` / `.svg` / `.avif` / `.mp4` / `.webm`） | 不可（`.config/media-exceptions.json` の path / prefix + reason を使用） | [evidence-and-media-lifecycle.md](https://github.com/rebuildup/aude-skills/blob/main/skills/quality-gate/references/evidence-and-media-lifecycle.md) |
| `AG-TMP-001` | 追跡対象ファイルと `.gitignore` | `.tmp/**`、ルート直下のアドホック一時ディレクトリ (`evidence/` / `verification/` / `logs/` / `smoke/` / `eval/` / `captures/`)、日付付き plan/sprint メモのコミット。またはルート `.gitignore` に `.tmp/` がない | 可 (issue + 期限) | [temporary-artifacts.md](https://github.com/rebuildup/aude-skills/blob/main/skills/onboarding/references/temporary-artifacts.md) |
| `AG-SEC-001` | 追跡ファイル & `.gitignore` | 平文シークレットファイル (`.env`, `.env.local`, `.env.*.local`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`。`.env.example` / `.env.schema` / `.env.template` を除く) の追跡、または `.gitignore` に `.env` 除外 rule がない | 不可 | [secrets-management](https://github.com/rebuildup/aude-skills/blob/main/skills/secrets-management/SKILL.md) |
| `AG-SEC-002` | 追跡ファイル（staged 内容） | 秘密鍵 header (`-----BEGIN ... PRIVATE KEY-----`) や主要 API トークン形式 (GitHub PAT / AWS key 等) の高信頼パターンが追跡対象ファイルの内容に検出 | 不可 | 同上 |
| `AG-WAIVER-001` | `waivers` 宣言 | `rule_id` / `reason` / `issue` / `expires` の欠落、不正・期限切れの `expires`、Waiver 不可ルールへの適用 | 不可 | [ADR-0038](https://github.com/rebuildup/aude-skills/blob/main/docs/adr/ADR-0038.md) |
| `AG-WT-001` | `.worktreeinclude`, `mise.toml`, Cargo config | `.worktreeinclude` が `.env` / 秘密鍵 file や広域 unsafe glob を含む、または worktree 運用設定を持つ Rust リポジトリで `worktree:setup`/`worktree:teardown` entry point や Cargo target-dir 分離が欠落 | 可 (issue + 期限) | [worktree-workflow](https://github.com/rebuildup/aude-skills/blob/main/skills/worktree-workflow/SKILL.md) |
| `AG-DOC-001` | `AGENTS.md` / `CLAUDE.md` / `.github/copilot-instructions.md` | 常時読込ルート契約文書の context budget 超過 (hint) または全ファイルの手書き index 化兆候。重大度は `warning` (`required: false`) で、`--all` で逸脱時に昇格 | 不可 (warning) | [policy-evaluation](https://github.com/rebuildup/aude-skills/blob/main/skills/policy-evaluation/SKILL.md), [onboarding](https://github.com/rebuildup/aude-skills/blob/main/skills/onboarding/SKILL.md) §2–3 |
| `AG-DOC-002` | `docs/adr/`、root docs & configs | 正規配置違反: `docs/adr/ADR-<number>.md` 形式外の ADR file 名、root `README.md` / `AGENTS.md` の別位置複製、`.config/<capability>.json` 以外の場当たり的 root 設定 file | 可 (issue + 期限) | [onboarding](https://github.com/rebuildup/aude-skills/blob/main/skills/onboarding/SKILL.md) §2 |
| `AG-PORT-001` | 追跡対象 source / config / workflow / test | 個人環境依存の絶対 path (`/Users/<user>/`、`/home/<user>/`、`C:\Users\<user>\` 形式) の混入 | 可 (issue + 期限、fixture 文字列用) | [onboarding](https://github.com/rebuildup/aude-skills/blob/main/skills/onboarding/SKILL.md) §1, [sandbox-runtime](https://github.com/rebuildup/aude-skills/blob/main/skills/sandbox-runtime/SKILL.md) |

### 実装上の適用条件

- `AG-CI-001` / `AG-CI-003` は `on: pull_request` を持つ workflow だけを対象にする。diff scope の受理根拠は、workflow 本文の `base_ref` 参照、`validate:fast` / `--changed` / changed-files 検出、`pull_request.paths` フィルタ、または reusable workflow (`uses:` に `.github/workflows/` を含む) への委譲である。
- `AG-CI-002` は `quality-profile.yaml` が index に存在するときだけ評価する。未追跡のときは NOT_RUN を warning として報告し、黙って pass にはしない。
- `AG-GATE-001` は `--base <ref>`（未指定時は `GITHUB_BASE_REF`）で diff を計算できるときだけ評価する。基底を解決できない・指定がない場合は NOT_RUN を warning として報告する。基底解決失敗は fail-closed である。
- `AG-SKILL-001` の必須 schema は aude-skills の reference gate (`checks/gates/skill-lock.mts`) が読む形に合わせる。すなわち top-level object、`skills` object、各 entry の非空文字列 `computedHash`（`version` が在る場合は number）。`.gitignore` 整合の判定は参照 gate と同じく `git check-ignore` で行い、network access は行わない。lock 記録済み skill の vendoring (tracking) は `--copy` の明示的 fallback として許容する。
- `AG-SOT-001` の廃止 tracker 検出は、`orca.yaml` / `orca.yml` の file 名と、設定 file (`json` / `toml` / `yaml` / `yml` / `lock` 等) 内の固有 identifier (`stablyai/orca`, `orca-frontend`, `orca-cli`, `orca-per-workspace-env`, `linear-release-control`, `linear.app`) に対して行う。`docs/adr/` 配下の歴史的記録は github-only SoT spec の textual-absence 免除に従い対象外とする。Markdown link 検査は index 上の `.md` file の相対 link (inline / image / reference 定義) を対象にし、code block / inline code 内の記述は link と扱わず、絶対 URL と root 相対 (`/` 起点) path は対象外とする。意図的な壊れた参照 fixture は期限付き Waiver で許可する。
- `AG-PY-001` は staged index diff (`git diff --raw --cached`、HEAD..index) を常時評価し、base ref が解決するときは committed diff (`base...HEAD`、merge-base 基準) も併せて評価する。Git エラー・不正な diff レコードは fail-closed で、base がない場合の committed scan は NOT_RUN を warning として報告する。例外は index 上の `.config/python-exceptions.json` だけで、参照 ADR は `docs/adr/*.md` または `adr/*.md` 配下の実在する通常ファイル（symlink 不可）で `Status: Accepted` / `Approved` / `承認済み` 等を持つこと。マニフェストの形式不正・必須項目欠落・`..` を含むパス・未承認 ADR はいずれも違反で、quality-profile.yaml の `waivers:` では抑制できない。
- `AG-GATE-002` は AG-GATE-001 と同じ `base..HEAD` diff を対象にする（基底指定・解決の契約も同じ）。受理される承認は、有効な AG-GATE-002 Waiver のみである。コミットメッセージやコメント内の宣言は機械検証できないため承根拠にならない。
- `AG-CI-004` の `timeout-minutes` 条件は `.github/workflows/*.yml` の全 job を対象にするが、reusable workflow 呼び出し job (`uses:`) は除外する（GitHub Actions は呼び出し job に `timeout-minutes` を受け付けないため、timeout 責務は呼び出し先 workflow 側にある）。
- `AG-CI-004` の重複トリガー条件は、`push` トリガーに `branches` / `branches-ignore` / `tags` / `tags-ignore` のいずれもない `push` + `pull_request` の併用を検出する（`push` を既定 branch に限定すれば重複は解消される）。`on: [push, pull_request]` の sequence 形は scoping を持たないため常に検出対象である。
- `AG-WT-001` の `.worktreeinclude` 検査は file が index に存在するときだけ評価する。secret 判定は `.env` 系（`.env.example` / `.env.schema` を除く）と秘密鍵 file (`*.pem` / `*.key` / `*.ppk` / `id_rsa` / `id_dsa` / `id_ecdsa` / `id_ed25519`) であり、glob を含む entry のうち `target/` 以外で始まるものを広域 unsafe glob とみなす（`worktree-workflow` は literal path のみを要求し、例外的に許される glob は `target/` seed の allowlist のみ）。
- `AG-WT-001` の Rust lifecycle 検査は、root `Cargo.toml` が追跡され、かつ `.worktreeinclude` か `.config/wt.toml` のいずれかが追跡されているリポジトリだけを対象にする。`mise.toml` の `worktree:setup` / `worktree:teardown` task 欠落、または `.cargo/config.toml` の `build.target-dir` / `build.build-dir` が checkout 外を指す共有 path（絶対 path・`~/`・`../`・env var 参照）のときに違反とする。
- `AG-DOC-001` は `AGENTS.md` / `CLAUDE.md` / `.github/copilot-instructions.md` が index に存在するときだけ評価する。正本 (`policy-evaluation` §8 / ADR-0011 §6) は普遍的な token 上限を定めず、定量 model は「byte 増加が baseline の 10% または 512 bytes の大きい方を超えたら review 対象」のみである。guard は checked-in TSV baseline を持たないため HEAD commit を baseline とし、staged byte size がその formula を超えると hint を出す（HEAD に存在しない新規 always-on file は baseline 0 扱い）。語数・token 数は ADR-0011 が provider 依存の推定と明示しているため gate 条件にはしない（byte のみで判定）。手書き index 化兆候は、URL を除去した上で repo 相対 path 参照を含む Markdown 箇条書きが 5 連続した run として検出する。code block 内と table 行は対象外（capability → Skill 対応表は pointer 構造であり index ではない）。hint は advisory で exit code を 0 に保ち、waiver 対象外である。
- `AG-DOC-002` の ADR file 名検査は `docs/adr/` 配下の追跡 file の basename が `ADR-<number>.md`（ASCII 数字のみ、slug 付加なし、大文字小文字を区別）に一致することだけを見る。root docs 複製は basename が `README.md` / `AGENTS.md` の追跡 file を root 以外で検出する（内容一致は要求しない。正本が禁じているのは配置そのもの）。root 設定 file 検査は root 直下 (深さ 1) の file のうち拡張子が `.json` / `.yaml` / `.yml` / `.toml` / `.ini` / `.cfg` / `.conf` / `.xml` のものを候補にし、dotfile 設定（tool-native の dotted 慣習）と正本・catalog 由来の allowlist（`mise.toml`, `quality-profile.yaml`, `skills-lock.json`, `Cargo.toml`, `package.json`, 主要な lockfile / 言語 manifest / toolchain・lint tool 設定、`tsconfig*` / `jsconfig*`）以外を場当たり的設定とみなす。guard 自身の `docs/adr/` は slug 付き file 名で正本形式に先行して存在するため、期限付き waiver (`rebuildup/guard#124`) で抑制している。
- `AG-MEDIA-001` は `.config/media-exceptions.json` を正規ゲート実装 (`check-media-assets.mts`) と同じ意味論で検証する。`.png` / `.bmp` / `.tif` / `.tiff` / `.gif` が既定拒否で、例外は `path`（完全一致）または `prefix`（前方一致）と空でない `reason` を持つエントリでのみ有効。設定が正規ローダーが拒否する形（JSON でない、`reason` 欠落など）の場合は例外を一切適用せず、required diagnostic で run を失敗させる。サイズ上限 (`maxImageBytes` / `maxVideoBytes`) は検証するが、本 issue では強制しない。
- `AG-TMP-001` の「日付付き plan/sprint メモ」は、正本がファイル名パターンを定めないため、ルート直下のファイルのうちベース名に `plan` / `sprint` を含み、暦日付 (`YYYY-MM-DD` / `YYYYMMDD` / `YYYY-MM`) またはスプリント週 (`YYYY-Www` / `YYYYww`) を持つものと解釈する。日付のないメモと、正規ディレクトリ配下の日付付きファイル (durable 昇格) は対象外。ルート `.gitignore` は `.tmp/` または `.tmp` の行で `.tmp/` を無視していなければならない。
- 未読・不正な workflow / profile / waiver / media-exception / `.gitignore` 設定は黙って無視されず、required diagnostic として run を失敗させる。
- `AG-SEC-001` の secret ファイル判定は basename を index の任意の深さで比較する（`config/.env` も対象）。`.gitignore` 契約は root の `.gitignore` のみを評価し、未追跡のときも違反とする。コメント行・空行・否定 (`!`) rule は契約を満たさない。
- `AG-SEC-002` は高信頼パターン（秘密鍵 header、GitHub PAT、AWS key、Slack / Google / Stripe / npm / OpenAI トークン等の固定 prefix 形式）のみを使用し、entropy 推定や汎用 keyword 推測は行わない。AG-SEC-001 で名前により拒否されるファイルと契約用 placeholder ファイル (`.env.example` 等) は内容スキャン対象外とする。非 UTF-8（binary）内容はスキャンしない。
- `AG-SEC-001` / `AG-SEC-002` の違反メッセージは path・行番号・種別のみを含み、secret 値そのものは出力しない (FR-3)。`quality-profile.yaml` にこれらの rule への waiver を宣言した場合は AG-WAIVER-001 違反になる。
- `AG-PORT-001` は追跡対象 file（symlink / gitlink / 非 UTF-8 を除く）の内容に対し、user segment 付きの 3 形式（`/Users/<user>/`、`/home/<user>/`、`C:\Users\<user>\`、いずれも区切り文字を含む）だけを高信頼パターンとして検出する。`/home` 単独・`/homeless/`・`~/`・`/usr/home/` 等は対象外。Markdown 文書 (`.md`) は正本の対象表記 (source / config / workflow / test) 外であり、rule 記述が pattern 形そのものを書けるよう対象外とする。違反メッセージは path・行番号・種別のみを含み、一致した path 文字列は出力しない。`scheme://host` 配下の URL path segment（`/home/<route>/` 等の web route）は残留ノイズとして受け入れ、fixture 文字列と同様に waiver channel で扱う。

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
