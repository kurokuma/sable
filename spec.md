# クロスプラットフォーム型軽量マルウェア解析サンドボックス 開発仕様書

- 版: 0.1.0（設計案）
- 更新日: 2027-01-01 JST
- プロジェクト名: 未定（以下、本システム）
- 開発対象: macOS Apple Silicon / Linux x86_64・ARM64
- 開発端末: Windows x86_64 + WSL2 + Docker を想定
- 対応する検証仕様: mock_malware_spec.md

> 本書は実装仕様であり、既存製品の機能を本システムで検証済みとするものではない。最初の版では安全な模擬検体だけを使い、実マルウェアの取得・実行は開発・CI・受入試験の対象に含めない。

## 1. 背景と目的

CAPE Sandboxは動的解析、設定抽出、パッカー解析、YARA、挙動シグネチャ、ネットワーク解析など豊富な機能を持つ。一方、通常構成ではWindowsゲスト、監視エージェント、ハイパーバイザー、ネットワークやゲストのスナップショットを管理する必要がある。Apple Siliconでは従来のx86/x64 Windowsゲストの全システムエミュレーションが重く、Windows ARMの変換機構にも互換性上の制約がある。

PocketNTはMicrosoft純正Windows DLLを用い、NTカーネルの機能をユーザーモードで実装する互換実行基盤である。Linux x64/ARM64とmacOS ARM64に対応するが、開発初期であり、一般のWindowsアプリケーション実行を目的としている。これを安全な解析環境に組み込み、CAPEの分析資産と統合することで、Windows OS全体を起動する必要のない、導入・操作が簡単なローカル解析基盤を研究開発する。

### 1.1 製品目標

1. macOS / Linuxで単一のインストーラーまたは少数のコマンドから導入・更新・削除できる。
2. ユーザーモードWindows PE（x86/x64を優先、ARM64も対象）について、静的解析・動的観測・設定抽出・アーティファクト解析を一つのワークフローで実施できる。
3. CAPEの分析コード、設定パーサー、挙動シグネチャ、既存ルールと外部連携資産を可能な限り再利用する。
4. WindowsフルOSの仮想化を必須とせず、安全な短命VMと共通の解析パイプラインを採用する。
5. GUI、CLI、REST APIの三経路で同等の操作を提供する。ローカル利用を標準とし、データベースや多数の常駐サービスを必須にしない。
6. LLMなしで、全解析機能と決定論的なレポートが動く。LLMは任意のレポート補助に限定して後から追加する。
7. 全フェーズを自作の無害な検体と固定データで検証できる。

### 1.2 非目標

- Windowsカーネル全体、カーネルモード検体、EDRドライバ、完全なWindowsシステムダンプ、実在する攻撃者インフラとの通信の再現。
- CAPE全機能の初期リリースでの完全互換。実装状態と観測範囲を明記する。
- Windows本体やMicrosoft DLLの再配布、Prismの独自実装。
- 実マルウェアを用いる開発・CI・性能評価。模擬試験から実検体での検出率を推定しない。
- 解析対象への変更・検知回避の促進、外部C2への接続、攻撃インフラへの自動アクション。
- 自動的な解析環境の防御弱体化。高度な自律LLM、LLMによるデバッガ・実行制御は当面の対象外。

## 2. 基本設計判断

| 判断 | 採用方針 | 理由 |
|---|---|---|
| 開発形態 | 新規コントローラー/解析サービスとPocketNTの薄い改造を別管理 | PocketNTの上流更新を追従しやすくする |
| CAPEの利用 | CAPE本体を丸ごとフォークせず、独立パッケージ・選択した処理・互換アダプタを利用 | 依存関係を抑え、保守可能性を上げる |
| 実行境界 | 検体ごとに破棄される専用VM | PocketNTやDocker単独を安全境界と見なさない |
| 解析コア | Python、型付きスキーマ、プラグイン契約 | Pythonの既存分析資産を再利用 |
| 実行コア | PocketNTのC/C++とプラットフォーム別ランナー | 観測の共通化とOS差分の分離 |
| UI | FastAPI + React/TypeScript（静的ビルド配信） | ローカル一体型配布。Node.js常駐不要 |
| 永続化 | SQLite WAL + ローカルアーティファクトストア | 個人・小規模運用でDBサーバー不要 |
| ネットワーク | オフライン標準、必要時は閉じた模擬サービスのみ | 実在C2・外部サイトへの到達を防止 |
| 配布 | macOS/Linuxネイティブランナー + 管理コアのネイティブまたはDocker配布 | ハイパーバイザー統合を無理にコンテナに入れない |
| 検証 | benign fixture allowlist、再現性のあるgoldenデータ | 実検体が不要。判定の再現性を確保 |
| LLM | 既定オフ、手動レポート生成、外部送信は別途同意 | コスト、機密性、ハルシネーション対策 |

## 3. 対応プラットフォーム

| ホスト | 開発・実行計画 | Windows PEの実行方式（候補） | 制約 |
|---|---|---|---|
| Linux x86_64 | 最初の実行ターゲット | PocketNT x64、x86はWOW64を利用する構成 | CPU/カーネル条件、観測互換性の確認 |
| macOS ARM64 | 第2実行ターゲット | PocketNT ARM64 + WindowsのPrism | macOS実機でテスト。Prism経由で挙動が異なる可能性 |
| Linux ARM64 | 第3実行ターゲット | PocketNT ARM64 + Prism | 4KBページ、CPU要件、利用可能な仮想化機能 |
| Windows x86_64 | WSL2 + Dockerで編集、ビルド、無害な単体試験 | Linux版の開発用 | WSL2/Docker内の実行互換性は未確認。Mac版の最終ビルド・実機確認はMacで行う |
| Intel Mac | 当面対象外 | — | PocketNT macOS版の対象外 |
| Linux / macOSのコンテナ | 管理コア・後処理・テスト用 | — | コンテナ単独で検体を実行しない |

PocketNTの対応条件、Prism、仮想化バックエンドの制約は上流更新ごとに再評価する。LinuxではKVM、macOSでは上流のlibkrun/Hypervisor.frameworkをまず候補とするが、実装・隔離検証の成否で採否を決定する。

必要なWindowsイメージとライセンスは利用者が正規に用意する。上流が対応するWindowsビルドのマニフェスト・ハッシュを検証し、解析用のWindowsファイルをアプリやCIアーティファクトに同梱しない。

## 4. アーキテクチャ

```mermaid
flowchart TD
    U[Local Web UI / CLI / REST] --> C[Controller / Job Scheduler]
    C --> S[Static analysis workers]
    C --> B[Execution backend adapter]
    B --> H[Native runner: KVM or macOS hypervisor]
    H --> V[Disposable analysis VM]
    V --> P[PocketNT + Windows user-mode files]
    V --> Q[Bounded observation channel]
    Q --> N[Event normalizer]
    S --> E[Evidence store]
    N --> E
    V --> A[Quarantined artifacts]
    A --> E
    E --> X[Parsers / YARA / capa / network / signatures]
    X --> R[Deterministic report]
    R --> O[UI / JSON / STIX / Optional integrations]
    R --> L[Optional LLM report assistant]
```

### 4.1 コンポーネント責務

- Controller: ジョブ管理、スケジューリング、ポリシー検査、タイムアウト、停止、進捗、バージョン管理。
- Native runner: VM作成・起動・停止・破棄の唯一の責務を持つ。検体由来データをホストコマンドとして解釈しない。
- PocketNT Runtime: 上流に対する小さな観測用改造。互換レイヤーそのものの安定性を保つ。分析後処理は内蔵しない。
- Observation collector: バージョン付きの構造化イベント、取得元、時刻、プロセス参照、アーティファクト参照を収集。ログ欠落を検知可能にする。
- Analysis workers: 静的解析、抽出、分類、ネットワーク解析、署名評価。依存が重いプラグインはオプション。
- Evidence store: 原本と派生物を分離し、内容ハッシュ・来歴・アクセス制御を管理。
- Reporting: 決定論的出力、CAPE互換出力、UI表示、外部連携。
- LLM adapter: オプション。解析エンジンや実行ポリシーの制御権限を持たない。

### 4.2 バックエンド契約

バックエンドは初期化、能力一覧、ジョブ起動、構造化イベント取得、制限時間での停止、アーティファクト回収、破棄を提供する。能力一覧は以下を個別に返す。

- architectures, static, nt_events, win32_api_events, process, registry, file, network, memory_read, debugger_observation, screenshot, interactive_view
- availability: supported / partial / unsupported / not_tested
- backend_version, guest_image_id, platform, cpu_translation, limitations

初期バックエンドはPocketNT。必要ならSpeakeasyを任意の補助エミュレーションとして追加する。将来、適切な権限がある外部CAPEを同じ分析サービスから利用するための独立アダプタを検討する。能力が不足していれば明示的に unsupported を返し、見かけ上の成功を作らない。

### 4.3 リポジトリ構成（案）

```text
project/
  core/                    # controller、ジョブ・ポリシー・データモデル
  backends/pocketnt/       # adapter + pinned upstream + 小規模パッチ
  runners/linux/           # native VM lifecycle
  runners/macos/
  processing/              # 解析モジュール
  plugins/                 # CAPE-parsers等のwrapper
  compatibility/cape/      # event/report/signature互換
  reporting/               # canonical / CAPE / STIX / HTML
  integrations/            # 任意の外部連携、MCP
  llm/                     # 任意のレポート補助
  web/
  cli/
  fixtures/                # ソース、架空データ、golden manifest
  tests/                   # 決定論的・プラットフォーム別
  packaging/
  docs/
  licenses/
```

外部のPocketNT、CAPE関連OSSはコミット・リリースを固定し、アップデート時に差分と回帰試験を実施する。

## 5. 安全設計（必須、優先順位P0）

### 5.1 信頼境界と脅威

不信頼入力には検体、PEメタデータ、アーカイブ、設定パーサーの入力、ログ、PCAP、メモリダンプ、画像、ファイル名、外部API応答が含まれる。解析エンジン、解析ワーカー、VMチャネル、レポート表示、LLMにも攻撃面がある。単なる「Windowsを起動できる」互換層は安全な隔離境界ではない。

上流Linux版ではWindows側のZ:がLinuxのルートを参照する設計であり、上流のファイル権限/トークン/AppContainer未強制にも注意が必要。素のランタイムを直接ホスト上で動かす構成は禁止する。

### 5.2 強制ポリシー

- Phase 0〜全開発フェーズの実行対象はローカルで生成し、登録済みハッシュとビルド来歴を確認した無害なfixtureに限定。任意バイナリの実行を既定で拒否する。
- ジョブごとの短命VM。ベースイメージは読み取り専用、書き込みはジョブ専用差分領域に限定。終了・異常終了後は差分と一時状態を破棄。
- ホストのホーム、全ルート、SSH鍵、クラウド認証情報、Dockerソケット、USB、クリップボード、ホスト共有フォルダ、ホストプロセスやデバイスを公開しない。
- 外部ネットワークとホスト/管理ネットワークへの到達を既定拒否。閉じた模擬ネットワークは完全に内部で運用する。ユーザー入力で任意外部宛先を指定する機能は開発版に搭載しない。
- 解析サービスと実行VM間のインターフェースは最小限・型付き・サイズ制限付き。結果は不信頼扱いし、生のゲスト指示をホストで実行しない。
- 非管理者、最小権限。CPU・メモリ・処理時間・ディスク・プロセス数・ログ量の上限を強制。ワーカーはVM外であっても追加隔離する。
- 安全条件の確認に失敗した場合は fail-closed。VMやネットワークが正常に隔離できない場合、代わりにホスト/Docker上で実行しない。
- GUIはlocalhostのみのバインドを既定とする。外部接続は別の認証・TLS・認可設計が完了するまで無効。アーティファクトは隔離領域に保管、UIは実行・自動展開しない。
- サードパーティへの送信（VirusTotal等、LLM含む）は既定無効。ローカル検証中はネットワーク連携をスタブに置換。
- 監査ログは安全ポリシーの結果、ランタイム版、イメージ、fixtureハッシュ、開始終了、停止理由、破棄の確認を記録。
- 重大事故（ホストへの書込み、外部アクセス、残存状態、未検証fixtureの実行）が一つでもあれば動的解析のリリースを停止する。

実行機能の適用範囲を将来広げる際は、本書の開発試験の達成とは別に、権限・隔離・セキュリティレビュー・運用承認が必要。模擬テスト合格は実マルウェアの安全実行を保証しない。

## 6. 解析機能・CAPE資産の採用方針

評価区分: A=独立ライブラリ/データとして採用候補、B=変換・薄い移植で対応候補、C=PocketNT向けの新規設計・実装が必要、N=当面対象外。各項目の状態は実証前の候補である。

| ID | 機能 | CAPE等の資産 | 区分 | フェーズ |
|---|---|---|---|---|
| A01 | ファイルタイプ、PE構造、セクション、Import/Export、リソース、署名、ハッシュ | CAPE static、pefile、LIEF候補 | A/B | P1 |
| A02 | Entropy、可読・難読化文字列抽出 | FLOSS、CAPE static | A/B | P1 |
| A03 | YARAによるファミリー候補・ルールマッチ | YARA、CAPE data/yara、YARA-X任意 | A/B | P1 |
| A04 | 機能分類、ATT&CK候補 | capa | A | P1 |
| A05 | アーカイブ・書類の静的メタデータ検査 | CAPE processing、必要な抽出器 | A/B | P1/P3 |
| A06 | プロセス/スレッド/ファイル/レジストリ/IPCの観測 | PocketNT、CAPE behavior | C/B | P2 |
| A07 | NTシステムコールと引数、戻り値、失敗記録 | PocketNTのdispatcher | C | P2 |
| A08 | Win32 API呼び出しの意味レベルの追跡 | capemon参考、独立の観測機構 | C | P2/P4 |
| A09 | プロセスツリー、時系列、終了状態 | CAPE behavior | B | P2 |
| A10 | ネットワークイベント・PCAP | isolated capture、CAPE network | B/C | P2/P3 |
| A11 | DNS、HTTP、TLS metadata、Suricata、ネットワークIOC | CAPE network、Suricata | A/B | P3 |
| A12 | ファミリー別設定情報の抽出 | CAPE-parsers、RATDecoders、MWCP、MalDuck、MaCo | A/B | P3 |
| A13 | 抽出データ、派生ファイルの再解析 | CAPE processing | B/C | P3 |
| A14 | プロセスメモリの限定的取得、ダンプの来歴 | capemon参考、PocketNT | C | P4 |
| A15 | PEイメージ/Import情報復元の分析 | capemon関連コード、PE解析器 | B/C | P4 |
| A16 | パッカー解析、受動・能動的アンパックの可否調査 | CAPE/capemonの設計・仕様 | C | P4 |
| A17 | デバッガ観測、YARA連動イベント、命令トレースの可否調査 | CAPE debugger/capemon | C | P5 |
| A18 | 挙動シグネチャ・ATT&CK紐付け | CAPE signatures | B | P3/P5 |
| A19 | スクリーンショット、限定的な操作画面 | PocketNT GUI、独立ビュー | B/C | P6 |
| A20 | JSON、HTML、検索・比較、根拠表示 | CAPE reporting参考、新UI | B/C | P6 |
| A21 | IOC/STIX 2.1、OpenCTI、MISP、Slack webhook | 既存コネクタ、CAPE互換API | A/B | P7 |
| A22 | API/MCP、ローカルジョブ結果取得 | CAPE API/MCP参考 | B | P7 |
| A23 | LLMによるレポート補助 | ローカル/外部LLM adapter | B | P8 |
| A24 | Windows全体メモリ、カーネルドライバ解析 | Volatility、フルWindows VM | N | 対象外 |

注: 初期段階から高度なアンパックやデバッガの完全な互換性は約束しない。P4/P5の検証は無害なデータ変換と自作の公開シンボル付きPE、既知の観測点、固定ログによる。実際の悪性挙動の実装、任意コードへの書換え、検知回避の自動化をテスト用コードに組み込まない。

### 6.1 Config・アーティファクト抽出

- 原本と許可された派生物に対してパーサーを適用。ハッシュ、抽出元、parser_id、parser_version、入力範囲、成功/失敗、適用根拠を出力。
- パーサープラグインはオフライン・低権限・時間制限付きのワーカーで実行。外部実行を伴うパーサーは個別審査し、初期開発環境では無効。
- Configの正規化モデル: family_candidate、CNCs、campaign、botnet、version、mutex、user_agent、build、extra、evidence_refs。抽出値を任意通信や実行に用いない。
- CAPE-parsersを最初に採用。その後MaCo/MWCP/MalDuck/RATDecodersの対応API・バージョン・ライセンスに応じて追加。
- 既存パーサーの採否と互換性は合成fixture、固定されたライブラリの単体テストとスキーマ検証で確認する。上流の実検体入りテスト資産は取り込まない。
- アーティファクトは内容ハッシュで重複排除。原本を変更せず、サイズ・深さ・総数制限付きで静的解析に再投入。実行は再帰的に行わない。
- P4/P5では追加情報の取得可否と分類連携を検討。観測されたデータと再構築した派生物を明示的に区別する。

### 6.2 CAPE互換性

1. 正規イベントとcanonical reportを本システムの唯一の基準とする。
2. CAPEに近い behavior/processes、behavior/processtree、network、static、dropped、CAPE、signatures、ttps、info のビューをアダプタで生成する。APIやフィールドの詳細は固定したCAPEリビジョンの契約に合わせる。
3. CAPEのSignatureクラス/必須helperを使用するルールは、依存先の洗い出しと互換テストを行い、移植可能なルールをallowlist登録する。
4. NTイベントからWin32 APIを断定的に捏造しない。直接観測したAPI、直接観測したNTイベント、意味的な分類、推定を区別。存在しないAPIイベントに依存する署名は未評価またはpartial。
5. 対応状態をルール/機能別に記録。CAPE互換レポートは部分互換と明記。既存コネクタの互換性はローカルmockで契約試験した後にサポートを表明する。

### 6.3 解析レベル

| プロファイル | 内容 | 開発版の条件 |
|---|---|---|
| static | 実行なし。PE、strings、YARA、Config候補 | 隔離ワーカー、入力制限 |
| standard | static + 短時間の動的観測 + 閉じたネットワーク | 登録fixture・専用VM・安全条件必須 |
| diagnostic | standard + 限定的追加観測・自作デバッグfixture | fixture専用、観測点・サイズ・時間の上限 |
| compare | 保存済み結果の比較 | 実行なし |
| report | 保存済み結果の整形・任意LLM要約 | 既定は決定論的レポート |

初期状態で任意の実行対象の投入、ネットワーク許可、任意のデバッガアクション、再実行指示などは提供しない。

## 7. データモデル・API

### 7.1 状態遷移

accepted → validating → queued → running → processing → reporting → complete

分岐: rejected (入力/ポリシー), failed (基盤), timed_out, cancelled, partial (一部結果のみ)。すべての終端状態から破棄確認が必要。VM破棄に失敗した場合は安全事故として記録し、新規動的ジョブを停止する。ジョブ成功と分析結果の悪性/良性は別概念。

### 7.2 Canonicalイベント

| フィールド | 意味 |
|---|---|
| event_id, job_id, schema_version | 一意な参照と互換性 |
| timestamp_utc, monotonic_ns, seq | 順序と時刻 |
| origin | direct_nt / direct_api / runner / pcap / parser / fixture_replay |
| subject | process_id、thread_id、parent_ref等 |
| category, action, outcome | event意味、操作、成功/拒否/未観測 |
| parameters | 既知かつサイズ制限付きのデータ |
| evidence_refs | 生ログ、PCAP、ファイル、範囲への参照 |
| observed_or_inferred | 観測・派生・推定・合成区分 |
| backend, coverage | 観測能力と欠落情報 |

### 7.3 レポート

schema_version、job、sample、engine_versions、environment、policy、static、behavior、network、artifacts、configs、matches、attack_mapping、ioc_candidates、coverage、errors、evidence_index、fixture_mode、llm_summary（任意）。

- 実行できなかった場合や未実装APIがある場合は、断定的な良性判定を出さない。
- 文字列からのIOC候補、設定抽出された値、観測された通信先、解析者/LLMの推測を区別する。
- ATT&CKは根拠と推定条件付き。fixtureデータは合成としてラベル付けし、現実の脅威として集計しない。
- HTML/PDFは後処理の出力（PDFは任意後段）。JSONを正本とする。日本語・英語を切り替え可能。
- YARA、Sigmaなどの検知ルール出力は候補としてレビューを経る。生成した候補は無害なfixtureで検証する。

### 7.4 API（設計案）

API契約は実装段階にOpenAPIで固定。すべてローカル認証、ID参照、ページング、サイズ制限を前提とする。

| 方法/経路 | 意味 |
|---|---|
| GET /api/v1/health | 状態、互換性、安全ポリシー |
| GET /api/v1/capabilities | 実行/解析機能の可否 |
| POST /api/v1/jobs | 許可済みfixtureの解析依頼、プロファイル指定 |
| GET /api/v1/jobs/{id} | 進捗、状態、失敗理由 |
| POST /api/v1/jobs/{id}/cancel | 中止・破棄 |
| GET /api/v1/jobs/{id}/report | canonical / CAPE互換結果 |
| GET /api/v1/jobs/{id}/events | フィルタ付きイベント |
| GET /api/v1/jobs/{id}/artifacts | メタデータと参照（権限制限） |
| GET /api/v1/jobs/{id}/configs | 抽出設定・根拠 |
| POST /api/v1/compare | 保存済みレポート比較 |
| POST /api/v1/reports/{id}/summary | 任意LLM要約（既定無効、明示承認） |

MCPはP7でread-onlyを既定とし、ジョブの状態/結果/設定/比較などの問い合わせを許可リスト内で提供する。任意OSコマンド、任意URL取得、ネットワーク変更、無制限の検体取得は提供しない。

### 7.5 永続化・保守

SQLite（WAL）の job、sample、event_index、artifact、config、report、rule_match、backend、audit テーブル。大きなイベント/PCAPは個別ファイルまたはJSONL等に保存し、SQLiteに索引を持つ。ファイル名は安全なIDを採用し、内容ハッシュで検証。保存量の上限と保管期間、削除、エクスポートを提供。バックアップはDBとデータストアの整合点を持つ。将来分散実行時のみ外部DB/キューを検討。

## 8. UI・運用・配布

### 8.1 画面要件

- Dashboard: ジョブ状態、検体総数、解析失敗の分類、エンジン互換性。合成データは独立表示。
- Submit: 登録済みfixture、プロファイル、予定上限、隔離状態。ポリシー拒否の理由。
- Analysis: Overview、Static、Config、Behavior、Process Tree、API/NT Events、Network、Memory/Artifacts、YARA、ATT&CK、Errors/Coverage、Report。
- Compare: 複数レポート比較、設定・ハッシュ・挙動差分。観測能力の異なる結果を注意表示。
- Settings: 言語、保存期間、ワーカー数、上限、イメージの整合性、任意コネクタ、LLM設定。
- JSON/HTMLエクスポート。PCAPやダンプは権限付きの隔離アーティファクト一覧から参照。プレビューは不信頼入力を安全に扱う。

Web UIは読みやすい独自デザインとし、CAPEの画面の複製はしない。モバイルは閲覧対応を優先。

### 8.2 配布の目標

- Windows開発: WSL2 + Ubuntu 24.04、VS Code/Codex等、Dockerで管理側の依存環境とCI再現性を確保。ソースはWSLのファイルシステムを推奨。
- Linux: ネイティブrunner、Python/解析ツールを固定したパッケージ、初期化・ヘルスチェックを提供。
- macOS: ネイティブrunner/CLIと管理コアを配布。Homebrew等は署名・配布方針が決まった後の候補。
- Docker Composeは管理/静的処理の選択肢。VM管理の権限を全コンテナに共有しない。ヘルスチェックが必要条件を満たさない場合、動的解析は無効になる。
- インストーラーは利用者の明示同意のもと正規Windowsイメージの取得/検証を行う。ライセンス同意を勝手に代行しない。
- バージョン固定、チェックサム、SBOM、署名、アップグレード・ロールバック、データバックアップ、アンインストールを設計。初期MVPは手動パッケージで可。

## 9. LLMレポート機能（P8）

- 最低限の要件: 決定論的な日本語/英語レポートを基礎に、主要観測、抽出Config、IOC候補、ATT&CKの解釈、追加解析候補を文章化。
- 対応: OpenAI互換API、DeepSeek、ローカルOllama等。提供元、モデル、入力/出力の上限とタイムアウトを設定可能。APIを利用しない状態で全機能が動く。
- 既定オフ。外部サービスには検体、ダンプ、PCAP、生認証情報を送信しない。最小化した構造化レポートをレビュー・同意の上送る。固定fixtureのテストではローカルmockを既定とする。
- 証拠IDを各結論に必須とし、根拠なしの推測を区別する。LLMの出力は分析結果本体に上書きしない。外部登録・ジョブ実行・ネットワーク操作権限は与えない。
- サンプル文字列/ログに含まれる命令は不信頼データとして扱う。自由なHTML、コマンド、URL取得などを実行しない。
- 利用不可時は決定論的レポートへフォールバックし、エラーとLLM不使用を表示。キャッシュにはprovider/model/prompt_version/report_hashを保持。

## 10. 開発フェーズ・受入ゲート

フェーズは実装順であり、互換性/隔離の大きな懸念が解消しない場合に後工程へ進まない。UIの最小確認画面とマルチプラットフォームのCI骨組みは先行し、GUI全面開発はP6とする。P0以降のテストは別紙の無害なfixtureだけを用いる。

| Phase | 成果物・要求 | 完了条件 / 対応テスト |
|---|---|---|
| P0 | ビルド再現性、ライセンス/BOM、Linux x64 upstream検証、VM分離、fixture allowlist、停止・破棄 | T00系: 無害PEの基準動作、隔離・拒否・停止復元。全重大安全ゲート合格までP2不可 |
| P1 | 静的エンジン、YARA、FLOSS/capa等、PEメタデータ、データモデル、CLI基礎 | T10系: 固定ハッシュ/セクション/文字列/分類のgolden比較 |
| P2 | PocketNT観測、プロセス/ファイル/registry/NT event、network metadata、VMジョブ管理 | T20系: 安全な既知の挙動の再現、イベント範囲の明示、隔離回帰 |
| P3 | CAPE-parsers、追加パーサー、Config/artifact再解析、ネットワーク後処理、CAPE signatures互換初期版 | T30系: 架空Configと証拠、合成PCAP、署名/ATT&CKのfixture評価 |
| P4 | メモリの限定的観測、派生PEの静的分析、パッカー/抽出機能の実現可能性評価 | T40系: 非実行データ展開・観測・固定ダンプgolden。未対応範囲と制約を記録 |
| P5 | デバッガ観測のPoC、ルールイベント連携、互換レイヤー拡張 | T50系: 自作デバッグプログラムの既知観測点、合成トレース、エラー処理。検証できない機能はunsupported |
| P6 | Web UI完成、検索/比較、パッケージ、Linux x64/ARM64、macOS ARM64の実機テスト | T60系: OS別インストール、起動、fixture matrix、UIと削除/再起動 |
| P7 | REST API完成、STIX、OpenCTI/MISP互換、MCP read-only、ローカル連携 | T70系: Mock/契約テスト、重複排除、外部送信禁止 |
| P8 | 任意LLM要約と日本語/英語レポート | T80系: provider mock、根拠参照、誤情報・注入入力、障害時fallback |
| P9 | 研究項目: 複数バックエンド、類似性・クラスタリング、高度解析の評価 | T90系: 人工データによる比較、権限レビュー。自律実行は初期スコープ外 |

依存関係: P0→P1/P2、P1+P2→P3、P2→P4→P5、P1〜P5の動作範囲を確定→P6、P3+P6→P7、P6→P8。P4/P5で見通しの立たない機能は限定版のまま出す選択肢を残すが、その範囲を明示し、同等機能と称しない。

### 10.1 MVPの境界

必須: P0〜P3、P6の最小UI/配布抜粋、JSON/HTML、標準的なCLI、Linux x64、macOS ARM64の対象環境での無害試験。P4/P5の高度機能は別マイルストーンでPoC結果に依存。Linux ARM64は互換性の実機確認ができ次第追加。MVPの宣言には全安全ゲートと対象プラットフォームごとのテスト合格が必要。

### 10.2 品質指標・暫定性能目標

| 指標 | 設計目標 / 計測方法 |
|---|---|
| 安全重大ケース | 100%合格必須。未実施を合格扱いにしない |
| 必須無害fixture | 対象OS/archごとに100%合格。非対応はリリース能力表に記録 |
| 観測完全性 | expectedイベントが取得できた割合と追加イベント。必須イベント欠落は失敗 |
| Config精度 | 架空ground truthの完全一致、誤抽出例の除外 |
| 再現性 | 同一fixture/版の正規化レポートを反復比較。非決定項目は明示的に除外 |
| 起動・リセット時間 | cold/warm、median/p95を採取。VM起動とアプリ開始を分ける |
| 資源 | runner/VM/worker別のpeak RSS・CPU・I/O・サイズ・保存量を記録 |
| 比較 | 同一の無害fixture・同一ホスト条件でPocketNT候補とCAPE等の結果を比較（利用可能時） |
| 軽量化 | 初期の暫定研究目標: warmで開始まで5秒以内、解析時間上限60秒、標準VMメモリ上限2GiBで無害fixtureが通ること。実測と互換性次第でP0で見直す |
| 配布 | サポート対象ごとに初期化、更新、削除、ポリシー検証が再現可能 |

性能目標は保証値ではない。上流macOS版の「約8MB」は付属Linux環境のサイズでありVM全体のメモリ消費ではない。「約0.2秒」は小型VMの起動時間であって解析開始時間ではない。

## 11. 開発・CI・リスク

### CI

- PR: lint/typecheck、unit、schema、static fixture、mock API、再生型イベント、policylint。
- OS別保護CI: 対象カーネル/CPU/ハイパーバイザーの能力がある専用runnerで、登録fixtureだけ動的実行。一般の共有CIで特権を求めない。
- リリース: SBOM、固定依存、ライセンスチェック、包材のチェックサム検証、各対象実機のテスト証跡。非対応環境では明示スキップし、全体合格には含めない。
- 実マルウェア、実C2、未知の外部ファイルはCIしない。アップストリームテストを取り込む際も生成元を確認。

| リスク | 対策・判断 |
|---|---|
| PocketNTの成熟度/互換性不足 | 静的/抽出/後処理を分離、機能別coverage、PoC失敗時の縮小 |
| Prism経由とLinux x64の差 | archごとにfixture基準、同一検体でも挙動が異なる可能性を明記 |
| VM/ログ/アーティファクト境界の不備 | fail-closed、短命VM、外部通信禁止、独立レビュー |
| CAPEシグネチャ依存の不一致 | APIとNTイベントの区別、互換アダプタ、ルールごとの能力判定 |
| 解析依存の脆弱性 | pin、隔離worker、制限、SBOM、更新テスト |
| 高度デバッガ開発コスト | P4/P5を研究ゲート化し、自作fixtureで可能性を評価 |
| 外部サービスへの情報漏えい | 既定無効、合成データでテスト、承認済み最小化データのみ |
| 多機能による重量化 | optional plugin、SQLite、オンデマンド起動・インストール |
| ライセンス混在 | PocketNT GPL-3.0、個別CAPEファイルやcapemon、パーサー・ルール・Windows素材ごとの確認と帰属表示 |

## 12. 参照先・未検証事項

設計の前提を形成する一次資料（確認基準日: 2027-01-01）:

- PocketNT: https://github.com/everettjf/PocketNT
- Architecture: https://pocketnt.com/docs/architecture
- Development: https://pocketnt.com/docs/development
- Linux: https://pocketnt.com/docs/linux
- macOS: https://pocketnt.com/docs/macos
- Security/Use: https://pocketnt.com/docs/use
- CAPE: https://github.com/kevoreilly/CAPEv2
- capemon: https://github.com/kevoreilly/capemon
- CAPE debugger: https://capev2.readthedocs.io/en/latest/usage/monitor.html
- CAPE-parsers: https://github.com/CAPESandbox/CAPE-parsers
- CAPE processing/signatures: https://github.com/kevoreilly/CAPEv2/tree/master/docs/book/src/customization
- CAPE MCP: https://capev2.readthedocs.io/en/latest/usage/mcp.html
- Speakeasy: https://github.com/mandiant/speakeasy
- capa: https://github.com/mandiant/capa
- FLOSS: https://github.com/mandiant/flare-floss
- OpenCTI/CAPE integration: https://hub.filigran.io/en/cybersecurity-solutions/opencti-integrations/cape-sandbox
- WSL2: https://learn.microsoft.com/en-us/windows/wsl/about

未検証: PocketNTのWSL2/Docker上での実行、専用VM/隔離構成の実装可能性、各アーキテクチャのNT/API観測、各OSSのARM64ビルド・ライセンス整合、CAPEデバッガ機能の移植、既存OpenCTIコネクタのAPI互換性、性能目標。実装時に上流コミットを固定し、別紙に定めるテストで確認する。

本書の決定は暫定案であり、模擬検体以外を実行できる品質・安全性を保証する記述ではない。
