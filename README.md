# SABLE

Windowsのプログラムとスクリプトを、Linuxの使い捨てVMで動かして調べる、軽量なサンドボックスです。

[CAPE v2](https://github.com/kevoreilly/CAPEv2) の考え方を取り入れ、常設のWindows仮想マシンの代わりに、解析のたびに作って捨てるmicroVMの中で [PocketNT](https://github.com/everettjf/PocketNT) を動かします。解析用のWindowsを仮想マシンとして用意し、スナップショットを管理する必要はありません。

![プロセスツリー](docs/images/processes.png)

画像は、`reg.exe`、`curl.exe` などを順に起動するだけの無害なバッチファイルを、実機のVMで解析した結果です。

> [!WARNING]
> 本物のマルウェアで試したことはありません。確かめたのは無害な検体だけです。投入したファイルは、既定では静的解析だけを行います。VMで実行する前に、[隔離の設計と残っている危険](docs/isolation.md)を読んでください。

## できること

| 分野 | 内容 |
|---|---|
| 検体 | x64版とx86版のEXEとDLL、スクリプト（bat、cmd、js、jse、vbs、vbe、wsf、ps1）。ファイル、暗号化ZIP、URLから投入 |
| 静的解析 | PEの構造、文字列、YARA、capa、FLOSS |
| 挙動 | プロセスの親子とコマンドライン、ファイル、レジストリ、メモリの操作、画面のコマ送り |
| スクリプト | PowerShell、JScript、VBScriptが、難読化を解いて実行する直前の内容 |
| 通信 | 外へ出さずに、VM内の模擬サーバーがTCPの全ポートで応答。HTTPSは復号して記録し、PCAPも保存 |
| マルウェアの設定 | CAPEのYARAルールとCAPE-parsersで、ファミリーの候補と接続先などを抽出。展開後のメモリと、書き出されたファイルも対象 |
| 整理 | 検索、絞り込み、比較、類似度、ATT&CKの候補、IOCの候補、根拠つきの要約 |
| 出力と連携 | HTML、JSON、CAPE互換のJSON、STIX、MISP。OpenCTIとMISPへの送信、読み取り専用のMCP |

良性か悪性かの判定はしません。当たったルールと、その根拠の記録を示します。

## 画面

### 検体の投入

ファイルを選ぶと種類を表示します。「使い捨てのVMで実行する」を選ばなければ、静的解析だけを行います。

![検体の投入と解析の一覧](docs/images/submit.png)

### 概要

操作の件数と、いつ何をしたかを示します。マスを押すと、その時間の記録に絞ります。

![解析結果の概要](docs/images/overview.png)

その下に、当たったルールとATT&CKの候補を並べます。CAPEのシグネチャの結果と、判断できなかったものの理由もここに出ます。名前を押すと、根拠の記録へ移ります。

![当たったルールとATT&CKの候補](docs/images/detections.png)

この例のように、Windows付属のプログラムを動かすだけの無害な検体でも、多くのシグネチャに当たります。一致は手がかりで、悪性の判定ではありません。

### プロセス

起動の親子を線でつなぎ、コマンドライン、動いていた期間、終了コード、当たったルールを並べます（先頭の画像）。プロセスを押すと、そのプロセスが変えたファイルとレジストリ、通信、スクリプト、実行ファイルを作ったプロセスを表示します。

### 挙動とWin32 API

システムコールなどの操作と、Win32 APIの呼出しを切り替えて見られます。語、プロセス、操作、結果、検出で絞れます。下の例は、`reg.exe` が呼んだ関数と引数です。

![Win32 APIの呼出し](docs/images/apis.png)

### ファイルとレジストリ

作成、変更、削除されたファイルとレジストリを、行ったプロセスとその親とともに示します。プロセスや操作で絞れます。

![レジストリの変更と、行ったプロセス](docs/images/registry.png)

自動起動の設定（Runキー、サービス、Winlogon、スタートアップフォルダーなど）に当たる変更があれば、先頭にまとめます。登録されたファイルを検体が作っていれば、その書込みへたどれます。Windowsのサービスに頼んで行わせた変更は、行った検体のプロセスと結び付きません。

### 通信

どのプロセスがどこと通信したかを図で示します。相手はすべてVM内の模擬サーバーです。

![通信の相関図](docs/images/network.png)

### スクリプト

実行の直前に渡された内容を示します。下の例では、`'Write-Output SABLE_'+'DEMO'` が `Write-Output SABLE_DEMO` に組み立てられたことが分かります。

![スクリプトの展開後の内容](docs/images/scripts.png)

### メモリ

メモリに残っていた番地をDLLの関数と照合し、プログラムが使う関数を復元します。下の例は、自分のコードを書き換える検証用のプログラムです。

![復元したインポート情報](docs/images/imports.png)

ほかに、画面のコマ送り、静的解析、設定とIOCのタブがあります。

## 仕組み

```mermaid
flowchart LR
  U[利用者] -->|画面 / CLI| C[コントローラー]
  C --> S[静的解析ワーカー<br>Landlock + seccomp]
  C -->|読み取り専用ディスク| V
  subgraph J[bubblewrapの囲い]
    subgraph V[使い捨てmicroVM / NICなし]
      R[sable-runtime<br>PocketNTの派生] <--> N[模擬サーバー<br>DNS / HTTP / TLS / TCP]
    end
  end
  V -->|一方向の記録| S
  S --> P[レポート]
```

1. 検体を読み取り専用のディスクに入れ、新しいVMを起動します。
2. VMの中で検体を動かし、システムコール、通信、画面、書き出されたファイル、展開後のメモリを記録します。
3. 記録は一方向の仮想シリアルでだけ外へ渡します。
4. VMと差分ディスクを捨てます。捨てたことを確かめられなければ、以後の実行を止めます。
5. 記録を隔離したワーカーで解析し、レポートにまとめます。

VMにはネットワークカードがなく、検体の通信はインターネットにも手元のネットワークにも届きません。隔離を確かめられないときは、別の方法で代用せず実行を拒否します。詳しくは [docs/isolation.md](docs/isolation.md) と [docs/linux-runner.md](docs/linux-runner.md) にあります。

## 対応環境

| ホスト | 状態 |
|---|---|
| Linux x86_64（KVM） | 対応。Linux Mint 22.3の実機1台で確認 |
| macOS ARM64、Linux ARM64 | 未対応。ランナーがない |
| WSL2、コンテナの中 | 対象外。導入を拒否する |

## 導入（Linux x86_64）

Python 3.12と、VMで実行する場合は約14GBの空きが必要です。管理者権限を使うのは、最初の準備だけです。

### 1. 必要なものを入れる

```bash
sudo apt install git qemu-system-x86 bubblewrap squashfs-tools docker.io python3-venv
sudo usermod -aG kvm,docker "$USER"   # 実行後にログインし直す
```

`docker` グループに入った利用者は、管理者と同じことができます。Ubuntu 23.10以降では、AppArmorの制限でVMでの実行が無効になることがあります（理由は `sable health` が表示します）。

### 2. 配布用アーカイブを作る

ビルド済みの配布物はまだ公開していないので、手元で作ります。

```bash
git clone https://github.com/kurokuma/sable
cd sable
python3 fixtures/build.py
python3 packaging/build.py dist
```

### 3. 導入する

```bash
cd dist
sha256sum -c SHA256SUMS
tar -xzf sable-0.8.1-linux-x64.tar.gz
bash sable-0.8.1/packaging/install.sh install
```

`~/.local/bin/sable` が入ります。見つからないときは、`~/.local/bin` を `PATH` に加えてください。

### 4. Windowsの基底イメージを作る（VMで実行する場合）

```bash
bash sable-0.8.1/packaging/install.sh windows
```

WindowsはMicrosoftから取得します。ライセンスへの同意は、途中の質問に利用者自身が答えてください。SABLEにWindowsのファイルは含みません。

### 5. 確かめる

```bash
sable health                                            # 使えない機能があれば、理由が出る
sable submit F00 --variant x64 --profile standard       # 付属の無害な検体をVMで動かす
```

更新、巻き戻し、削除、バックアップは [docs/install.md](docs/install.md) にあります。

## 使い方

### 画面を開く

```bash
sable serve
```

表示されたURLを同じPCのブラウザーで開きます。127.0.0.1でだけ待ち受け、認証はありません。複数人で使うPCには向きません。別のPCから見るときは、そのPCで次を実行したまま、同じURLを開きます。

```bash
ssh -N -L 8765:127.0.0.1:8765 利用者@解析用のPC
```

`sable serve --allow-url` で起動すると、URLから検体を取得できます。取得は解析用のPCから直接行うため、接続元のIPアドレスが相手に伝わります。

### APIから使う

画面を開いている間は、同じアドレスでAPIを使えます。

```bash
curl --data-binary @sample.exe "http://127.0.0.1:8765/api/v1/uploads?name=sample.exe"   # 投入。job_idが返る
curl http://127.0.0.1:8765/api/v1/jobs/JOB_ID                                            # 状態
curl http://127.0.0.1:8765/api/v1/jobs/JOB_ID/report -o report.json                      # レポート
```

VMでの実行、暗号化ZIP、ほかの経路は[API仕様](#api仕様)にあります。

### 投入した検体をVMで実行する

機器の承認と、投入ごとの指定の両方が要ります。承認してよい機器の条件は [docs/isolation.md](docs/isolation.md) にあります。

```bash
sable execution allow --note "確認した内容"     # この機器で一度だけ。denyで取り消す
sable submit-file sample.exe --execute
sable submit-file sample.dll --execute --entry 関数名
sable submit-file sample.ps1 --execute --arguments 'one "two words"' --seconds 30
```

### 結果を扱う

```bash
sable submit-file suspicious.zip --encrypted    # 静的解析だけ。パスワードは端末で尋ねる
sable jobs
sable report JOB_ID --format html --output report.html
sable report JOB_ID --format stix --output report.stix.json
sable summary JOB_ID
sable compare JOB_A JOB_B
sable similar JOB_A JOB_B JOB_C
sable delete JOB_ID                             # 解析結果と保存した検体を消す。元には戻せない
sable prune --days 30                           # 30日より前に終わった解析を、確認なしで消す
```

画面（`sable serve`）が動いている間は、これらのコマンドを使えません。画面から操作するか、画面を止めてから実行します。

画面では、一覧の各行の「削除」で1件ずつ、チェックボックスで選んで「まとめて削除」で一度に消せます。どちらも確認を挟みます。解析中のものは、先に中止します。同じ検体の解析がほかに残っている間は、検体の本体は消えません。削除したことは監査ログに残ります。

### LLMで要約する（任意）

既定では無効です。画面の「環境」にある「LLMによる要約」で、次の項目を入れて保存すると、各解析の「要約」で文章を作れます。

| 項目 | 内容 |
|---|---|
| 形式 | OpenAI形式（`/chat/completions`）か、Anthropic形式（`/v1/messages`） |
| Base URL | 自由に入力できる。`http` と `https` の両方を使える |
| モデル | 自由に入力できる |
| APIキー | 不要なら空のまま。保存後は画面に表示しない |

| 使うもの | 形式 | Base URLの例 |
|---|---|---|
| 解析用のPCで動くOllama | OpenAI形式 | `http://127.0.0.1:11434/v1` |
| ほかのPCで動くOllama | OpenAI形式 | `http://192.0.2.10:11434/v1`（アドレスは例） |
| OpenAI | OpenAI形式 | `https://api.openai.com/v1` |
| Anthropic | Anthropic形式 | `https://api.anthropic.com` |

- 「保存して接続を確かめる」は、決まった短い文だけを送ります。解析の内容は送りません。
- `127.0.0.1` は、画面を見ているPCではなく、解析用のPCを指します。
- 解析用のPCの外へつなぐには、「外部への送信を許す」を選びます。要約を作るたびに、送る内容を見て承認します。LAN内のPCでも同じです。
- `http` は暗号化されません。ほかのPCへつなぐと、APIキーと送る内容が途中の経路で読めるので、信頼できるネットワークの中だけで使ってください。

送る内容、キーの保存場所、ファイルでの設定は [docs/summary.md](docs/summary.md) にあります。

## API仕様

`sable serve` が、画面と同じアドレスで提供します。

| 項目 | 内容 |
|---|---|
| 基点 | `http://127.0.0.1:8765/api/v1`（以下の経路は、この後ろに付ける） |
| 認証 | なし |
| 待ち受け | 127.0.0.1だけ。別のPCからは、[画面を開く](#画面を開く)と同じSSHトンネルで使う |
| 形式 | JSON（UTF-8）。検体の投入では、本文がファイルの中身そのもの |
| 日時 | UTCのISO 8601形式 |
| OpenAPI | `GET /openapi.json` |

レポートの文字列には、検体が作った値がそのまま入ります。HTMLやコマンドとして解釈せず、データとして扱ってください。

### 投入から取得まで

`curl` と `jq` を使う例です。

```bash
api=http://127.0.0.1:8765/api/v1

# 投入する。応答は解析の配列
id=$(curl -sS --fail-with-body --data-binary @sample.exe "$api/uploads?name=sample.exe" | jq -r '.[0].job_id')

# 終わるまで待つ
until curl -sS "$api/jobs/$id" | jq -e '.state | IN("complete","partial","timed_out","cancelled","rejected","failed")' > /dev/null; do sleep 2; done

# レポートを取得する
curl -sS "$api/jobs/$id/report" -o report.json
curl -sS "$api/jobs/$id/report?format=html" -o report.html
```

### 経路の一覧

| 方法 | 経路 | 内容 | 成功時 |
|---|---|---|---|
| POST | `/uploads` | ファイルの投入 | 202、解析の配列 |
| POST | `/urls` | URLからの投入 | 202、解析の配列 |
| POST | `/jobs` | 付属の無害な検体の解析 | 202、解析 |
| GET | `/jobs` | 解析の一覧と検索 | 200、解析の配列（新しい順） |
| GET | `/jobs/{job_id}` | 状態 | 200、解析 |
| POST | `/jobs/{job_id}/cancel` | 中止の依頼 | 202、解析 |
| DELETE | `/jobs/{job_id}` | 結果と保存した検体の削除。元には戻せない | 204、本文なし |
| GET | `/jobs/{job_id}/report` | レポート | 200 |
| GET | `/jobs/{job_id}/events` | 挙動の記録 | 200、配列 |
| GET | `/jobs/{job_id}/artifacts` | 保存物の一覧。中身は返さない | 200、配列 |
| GET | `/jobs/{job_id}/configs` | 抽出したマルウェアの設定 | 200、配列 |
| GET | `/jobs/{job_id}/screenshots/{番号}` | 画面のPNG。番号は1から | 200、`image/png` |
| POST | `/compare` | レポートの比較 | 200 |
| POST | `/similar` | 類似度とグループ分け | 200 |
| GET | `/reports/{job_id}/summary` | LLMを使わない要約と、保存済みのLLMの要約。`lang=en` で英語 | 200 |
| POST | `/reports/{job_id}/summary` | LLMによる要約の作成 | 200 |
| GET | `/llm` | LLMの設定。キーは有無だけを返す | 200 |
| PUT | `/llm` | LLMの設定の保存 | 200 |
| DELETE | `/llm` | LLMを無効にし、設定とキーを消す | 204、本文なし |
| POST | `/llm/test` | 保存した設定で接続を確かめる。解析の内容は送らない | 200 |
| GET | `/fixtures` | 付属の無害な検体の一覧 | 200、配列 |
| GET | `/health` | 版、使える機能、安全に関する設定 | 200 |
| GET | `/capabilities` | 実行基盤の対応範囲 | 200 |

### POST /uploads

ファイルの中身を、そのまま本文にします。1件32MBまでです。`curl -F` などのmultipart形式は415で断ります。指定はURLの問い合わせ文字列に書きます。

| 名前 | 型 | 既定 | 内容 |
|---|---|---|---|
| `name` | 文字列 | `sample` | ファイル名。拡張子でスクリプトの種類を見分ける。日本語や空白はパーセント符号化する |
| `execute` | 真偽 | `false` | `true` でVMで実行する。付けなければ静的解析だけ |
| `seconds` | 整数 | 60 | 実行する秒数。5から60 |
| `arguments` | 文字列 | 空 | コマンドラインの引数 |
| `entry` | 文字列 | 空 | DLLで呼ぶ関数の名前か `#番号`。空なら自動で選ぶ |

暗号化ZIPのパスワードは、URLに残らないよう `X-SABLE-Password` ヘッダーで渡します（パーセント符号化）。暗号化ZIPは、中のファイルごとに1件の解析になります。

```bash
# VMで30秒動かす
curl -sS --data-binary @sample.exe "$api/uploads?name=sample.exe&execute=true&seconds=30"
# 暗号化ZIP
curl -sS --data-binary @sample.zip -H "X-SABLE-Password: infected" "$api/uploads?name=sample.zip"
```

VMで実行するには、先に解析用のPCで `sable execution allow` による承認が要ります。APIからは承認できません。

### POST /urls

`sable serve --allow-url` で起動した場合だけ使えます。

| 名前 | 型 | 既定 | 内容 |
|---|---|---|---|
| `url` | 文字列 | 必須 | httpかhttpsのURL。内部のアドレスには接続しない |
| `password` | 文字列 | 空 | 暗号化ZIPのパスワード |
| `execute` | 真偽 | `false` | VMで実行する |
| `options` | オブジェクト | | `arguments`、`entry`、`seconds`。意味は `/uploads` と同じ |

```bash
curl -sS -H "Content-Type: application/json" "$api/urls" \
  -d '{"url": "https://example.com/a.exe", "execute": true, "options": {"seconds": 30}}'
```

### POST /jobs

| 名前 | 型 | 既定 | 内容 |
|---|---|---|---|
| `fixture_id` | 文字列 | 必須 | `/fixtures` にある番号（`F00` など） |
| `variant` | 文字列 | 自動 | `/fixtures` の `variants` から選ぶ |
| `profile` | 文字列 | `static` | `static`（静的解析）、`standard`（VMで実行）、`diagnostic`（デバッガ観測） |
| `points` | 文字列の配列 | すべて | `diagnostic` で観測する関数 |

### GET /jobs

| 名前 | 既定 | 内容 |
|---|---|---|
| `q` | なし | 名前、ハッシュ、保存物、抽出した設定、当たったルールから探す。256文字まで |
| `limit` | 50 | 1から500 |
| `offset` | 0 | 読み飛ばす件数 |

### 解析（job）の形

```json
{
  "job_id": "3d2b3958b8994fee97a7931a6837942e",
  "fixture_id": "UPLOAD",
  "variant": "x64",
  "name": "sample.exe",
  "source": "upload",
  "sample_sha256": "951a214ae3e34a9b009e2c8c28b6a9561fc345d315399f6191f3cff0d13ac33f",
  "file_type": "EXE（x64）",
  "profile": "standard",
  "points": [],
  "state": "complete",
  "reason": "",
  "created": "2027-01-02T11:05:16.709753Z",
  "updated": "2027-01-02T11:05:58.680665Z"
}
```

`source` は `upload`、`archive`（暗号化ZIP）、`url`、`fixture`（付属の検体）のどれかです。

| `state` | 意味 | 終了 |
|---|---|---|
| `accepted`、`validating`、`queued` | 受付、確認中、待機中 | |
| `running` | VMで実行中 | |
| `processing`、`reporting` | 解析中、まとめ中 | |
| `complete` | 完了 | ○ |
| `partial` | 一部だけ完了。`reason` に理由が入る | ○ |
| `timed_out` | 時間切れ。それまでの記録は残る | ○ |
| `cancelled` | 中止 | ○ |
| `rejected` | 実行の条件を満たさない | ○ |
| `failed` | 失敗。`reason` に理由が入る | ○ |

`complete`、`partial`、`timed_out` 以外では、レポートがないことがあります。

### GET /jobs/{job_id}/report

| 名前 | 既定 | 内容 |
|---|---|---|
| `format` | `json` | `json`、`html`、`cape`（CAPE互換のJSON）、`stix`（STIX 2.1）、`misp` |
| `lang` | `ja` | HTMLの言語。`ja` か `en` |

`json` の主な項目は次のとおりです。

| 項目 | 内容 |
|---|---|
| `job`、`sample` | 解析の情報と、検体のハッシュや大きさ |
| `static` | 静的解析の結果 |
| `execution` | 終了の理由、終了コード、標準出力など。実行しなければ `null` |
| `behavior` | 挙動の記録。`/events` と同じ形 |
| `network` | 通信。DNS、HTTP、TLSの内容を含む |
| `scripts` | スクリプトの展開後の内容 |
| `screenshots`、`memory`、`artifacts` | 画面、保存したメモリ、保存物の一覧 |
| `configs` | 抽出したマルウェアの設定 |
| `matches`、`attack_mapping` | 当たったルールと、ATT&CKの候補 |
| `ioc_candidates` | IOCの候補 |
| `coverage`、`errors` | 観測できた範囲と、解析中の問題 |
| `verdict` | 常に `not_assessed`。良性か悪性かは判定しない |

### GET /jobs/{job_id}/events

| 名前 | 既定 | 内容 |
|---|---|---|
| `category` | すべて | `process`、`file`、`registry`、`network`、`memory` など |
| `limit` | 100 | 1から500 |
| `offset` | 0 | 読み飛ばす件数 |

各記録の `subject` に行ったプロセス、`action` に操作、`outcome` に結果、`parameters` に対象や値が入ります。

### POST /compare、POST /similar

本文は `{"job_ids": ["...", "..."]}` です。`/compare` は2件から5件、`/similar` は2件から50件までで、`/similar` には `threshold`（0より大きく1以下、既定0.6）も指定できます。

### POST /reports/{job_id}/summary

| 名前 | 既定 | 内容 |
|---|---|---|
| `lang` | `ja` | `ja` か `en` |
| `approval` | なし | 外部のLLMへ送る内容を確かめた印。`GET` の応答の `llm.approval` の値を渡す |
| `again` | `false` | 保存済みの要約があっても作り直す |

設定がなければ、応答の `used` が `false` になり、LLMを使わない要約だけを返します。

### PUT /llm

| 名前 | 型 | 既定 | 内容 |
|---|---|---|---|
| `api` | 文字列 | 必須 | `openai` か `anthropic`。互換のサーバーも、どちらかで使う |
| `base_url` | 文字列 | 必須 | 接続先。`http` か `https` の任意のURL。例は `http://127.0.0.1:11434/v1`、`https://api.anthropic.com` |
| `model` | 文字列 | 必須 | モデルの名前。任意の文字列で、200文字まで |
| `provider` | 文字列 | 接続先のホスト名 | 画面に出す名前 |
| `api_key` | 文字列 | 省略 | 省くと、同じ接続先に保存したキーを使い続ける。空文字なら消す |
| `external` | 真偽 | `false` | 解析用のPCの外への送信を許す。`127.0.0.1` と `::1` 以外の接続先では `true` が要る |
| `timeout_seconds` | 整数 | 120 | 1から300 |
| `max_input_chars` | 整数 | 24000 | 送る事実の上限。1000から100000 |
| `max_output_tokens` | 整数 | 8000 | 出力の上限。100から32000 |

応答は `GET /llm` と同じ形で、`key` が `saved`（保存済み）、`environment`（環境変数を使用）、`none` のどれかになります。`POST /llm/test` の応答は `ok`、`model`、`reason`、`seconds` です。詳しくは [docs/summary.md](docs/summary.md) にあります。

### エラー

本文は `{"detail": "理由"}` です。入力の形が違う場合だけ、`detail` が配列になります。

| 番号 | 意味 |
|---|---|
| 403 | ほかのWebサイトのページから送られた要求 |
| 404 | 解析、レポート、画面がない |
| 409 | 解析が終わっていないのに、レポートの取得か削除をしようとした |
| 413 | 本文が大きすぎる、または `Content-Length` がない。投入以外の本文は16KBまで |
| 415 | multipart形式 |
| 421 | `Host` が、`127.0.0.1` か `localhost` の待ち受けポートではない |
| 422 | 入力が正しくない、または実行やURLからの取得が許可されていない |

### 認証がないことの影響

解析用のPCで動くプログラムと、そこにログインできる人は、誰でも検体の投入、実行（承認済みの場合）、結果の閲覧と削除、LLMの設定の変更ができます。複数人で使うPCには向きません。待ち受けるアドレスを外へ広げる中継は設定しないでください。

ブラウザーで開いたほかのサイトがこのAPIを勝手に使うことは、`Host`、`Origin`、`Sec-Fetch-Site` の確認で防ぎます。

## 主な限界

- C2の本物の応答は返りません。命令を待つ動きや、次の段階をダウンロードして実行する動きは、その手前までしか見えません。
- PocketNTはWindowsのすべてを再現するものではありません。動かない検体や、本物のWindowsと違う動きをする検体があります。
- サンドボックスを見破る検体への対策はしていません。
- Win32 APIは、表にある関数（386種）を検体自身のコードから呼んだものだけを、回数の上限まで記録します。システムコールを直接呼ぶ検体や、DLLを自前で写して使う検体の呼出しは、主要なNTシステムコールにしか出ません。
- CAPEのシグネチャ604件のうち約200件は、SABLEが取らない情報を使うので、多くの場合「判断できない」になります。
- 記録はVMの中で作るので、VMを乗っ取った検体は偽造できます。
- 保存の上限に達すると、状態が「一部のみ」になります。PowerShellの検体で起きやすくなります。

試験の結果と未検証の項目は [docs/status.md](docs/status.md) にあります。

## 仕様に対する進捗

[開発仕様書](spec.md)と比べた、0.12.0時点の状態です。仕様の機能24件のうち、対象外の1件を除く23件では、実装済みが13件、一部だけが10件です。「済」は無害な検体と合成データの試験に合格したという意味で、本物のマルウェアでの効果を示すものではありません。

### 開発フェーズ

| フェーズ | 内容 | 状態 |
|---|---|---|
| P0 | VMの隔離、実行と破棄 | 完了 |
| P1 | 静的解析 | 完了 |
| P2 | 挙動の観測 | 完了 |
| P3 | 設定の抽出、通信の解析、シグネチャ | 完了 |
| P4 | メモリの観測 | 完了 |
| P5 | デバッガ観測 | 必須7件中6件。残りはmacOS ARM64の実機が要る |
| P6 | Web UI、配布、各OSでの確認 | 必須9件中8件。macOSとLinuxのARM64が残る |
| P7 | 外部連携、MCP | 完了（模擬サーバーでの確認） |
| P8 | 要約、任意のLLM | 完了（模擬LLMでの確認） |
| P9 | 類似度、比較の研究項目 | 完了（架空のデータでの確認） |

「完了」は、仕様に対応する必須の試験にすべて合格したことを示します。仕様がMVPの条件とするmacOS ARM64に未対応なので、MVPの条件はまだ満たしていません。

### 機能

| ID | 機能 | 状態 | 補足 |
|---|---|---|---|
| A01 | PEの構造、セクション、インポート、リソース、ハッシュ | 一部 | 署名は有無だけを示し、検証しない |
| A02 | エントロピー、難読化された文字列 | 済 | FLOSSを使用 |
| A03 | YARA | 済 | CAPEのルールを含む |
| A04 | 機能の分類、ATT&CKの候補 | 済 | capaを使用 |
| A05 | アーカイブと文書の検査 | 一部 | ZIPだけ。OfficeやPDFの中身は調べない |
| A06 | プロセス、スレッド、ファイル、レジストリ、IPCの観測 | 一部 | IPCは未対応。スレッドは、ほかのプロセスへの操作だけ |
| A07 | NTシステムコールの引数と戻り値 | 一部 | 主要な約30種類だけ |
| A08 | Win32 APIの追跡 | 一部 | 表にある386種。検体自身のコードから呼んだものだけ |
| A09 | プロセスツリー、時系列、終了状態 | 済 | |
| A10 | 通信の記録とPCAP | 済 | |
| A11 | DNS、HTTP、TLS、Suricata、通信のIOC | 済 | Suricataは入っている場合だけ |
| A12 | マルウェアの設定の抽出 | 一部 | CAPE-parsers（54ファミリー）だけ。MWCPなど、ほかのパーサーは未導入 |
| A13 | 取り出したデータとファイルの再解析 | 済 | 静的解析だけ。再実行はしない |
| A14 | プロセスのメモリの限定的な取得 | 済 | |
| A15 | メモリからのPEとインポート情報の復元 | 済 | 番地をDLLの関数と照合して、表を書き足す。実際のパッカーでは未検証 |
| A16 | パッカーの解析とアンパック | 一部 | 展開後の内容を受動的に保存するだけ。実際のパッカーでは未検証 |
| A17 | デバッガ観測、命令トレース | 一部 | 登録した無害な検体だけ。命令トレースはない |
| A18 | 挙動シグネチャ、ATT&CKとの対応 | 一部 | 自作の21件と、CAPEのシグネチャ604件。約200件は情報が足りず判断できない |
| A19 | スクリーンショット、操作画面 | 済 | 画面のコマ送り。人が操作する画面は作らない方針 |
| A20 | JSON、HTML、検索、比較、根拠の表示 | 済 | |
| A21 | STIX、OpenCTI、MISP、Slack | 一部 | Slackは未対応。OpenCTIとMISPは模擬サーバーでだけ確認 |
| A22 | REST API、MCP | 済 | 仕様にあるローカル認証は、利用者の判断で外した。MCPは読み取り専用 |
| A23 | LLMによるレポートの補助 | 済 | 既定で無効。OpenAI形式とAnthropic形式に対応し、画面で設定できる。Base URLとモデルは任意。実際のLLMの文の質は未評価 |
| A24 | Windows全体のメモリ、カーネルドライバー | 対象外 | 仕様で対象外 |

### 仕様の範囲を超えて加えたもの

- 投入した検体のVMでの実行（機器の承認と、投入ごとの指定が必要）
- スクリプトの実行と、展開後の内容の記録
- 通信相手の模擬。TCPの全ポートで応答し、HTTPSの中身も記録する

### 残っている主な作業

- 本物の検体を動かす前の、隔離の第三者による審査と運用の承認
- macOS ARM64とLinux ARM64のランナー
- 本物の検体での、Win32 APIの記録、CAPEのシグネチャ、インポート情報の復元の確認
- 実物のOpenCTI、MISPとの接続の確認

## CAPE v2との比較

文書と設定ファイルを読んで比べた、机上の比較です。同じ検体を両方で動かした比較はしていないので、検出率や速さの優劣は分かりません。CAPE v2は、2027-01-01の版（[`5ded5e0`](https://github.com/kevoreilly/CAPEv2/tree/5ded5e0dad3efa0f562be9c1de498da1e1540894)）を見ました。CAPEには任意の機能が多く、表では既定で無効のものも「できる」に含めています。

| 項目 | SABLE 0.12.0 | CAPE v2 |
|---|---|---|
| 位置づけ | 1台で使う個人向け。開発中で、本物の検体での実績はない | 2019年から続く本格的なサンドボックス。利用者と開発者の集まりがある |
| 実行環境 | 使い捨てmicroVMの中のPocketNT。Windowsの全体は動かさない | 仮想マシンか物理マシンの本物のWindows（推奨は10か11 23H2） |
| 準備 | 導入スクリプト2つ。ライセンスに同意すれば、Windowsの取得と基底イメージの作成まで進む | 導入スクリプトのほか、Windowsのゲスト、エージェント、スナップショット、ネットワークを利用者が用意 |
| 動かすホスト | Linux x86_64（KVM）だけ | Linux（Ubuntu 24.04を推奨）。仮想化はKVMを推奨し、VMware、VirtualBox、Proxmox、クラウドなども選べる |
| Windowsとの互換性 | PocketNTが再現していない機能を使う検体は動かない | 本物のWindowsなので、この種の問題は小さい |
| 実行できる検体 | x86とx64のEXEとDLL、スクリプト | 左に加え、Office、PDF、MSI、LNK、JAR、ブラウザーなど多数 |
| 挙動の記録 | NTシステムコールの入口（主要な約30種類）と、Win32 APIの入口（386種） | APIフックによる、Win32 APIを含む広い範囲 |
| プロセスツリー | あり | あり |
| スクリプトの展開後の内容 | AMSIの入口で記録 | AMSIの内容を記録 |
| アンパック | 受動的。実行可能に変える時と、終了時のメモリを保存し、PEとインポート表を復元 | 受動的と能動的の両方。注入された中身、プロセスのダンプ、パッカーごとの対応 |
| 設定の抽出 | CAPE-parsersの54ファミリー | CAPE-parsersの全体に加え、RATDecoders、MWCP、MalDuck、MaCo |
| デバッガ | 無害な付属の検体の観測だけ | YARAで制御でき、ブレークポイント、命令トレース、流れの変更ができる |
| サンドボックス回避への対策 | なし | あり |
| 挙動シグネチャ | 自作の21件と、CAPEのコミュニティーの604件（うち約200件は判断できない） | 本体と、コミュニティーの数百件 |
| 通信 | VM内の模擬サーバーだけ。外へは出せない | 遮断（既定）、INetSim、インターネット、Tor、VPN、SOCKSから選べる |
| HTTPSの中身 | 模擬サーバーが復号 | 中継する道具や、取り出した鍵で復号 |
| メモリ全体の解析 | なし | Volatilityで可能 |
| 画面 | 変化した画面のコマ送り | スクリーンショットと、ゲストの遠隔操作 |
| 保存先 | SQLiteとファイル | SQLデータベースと、MongoDBまたはElasticsearch |
| 複数台、複数人での利用 | なし | 複数台への分散、利用者の管理 |
| 外部連携 | STIX、OpenCTI、MISP、読み取り専用のMCP | REST API、MISP、MAEC、検体の投入もできるMCPなど |
| LLMによる要約 | 任意（既定で無効） | 確認した範囲では見つからない |
| ライセンス | GPL-3.0-only | GPL-3.0 |

### どちらを選ぶか

- 本物のマルウェアを調べる、検体を確実に動かしたい、回避やパッカーに対処したい場合は、CAPE v2が適しています。
- Windowsのゲストを管理せずに、外へ一切つながらない環境で、単純なプログラムやスクリプトの動きを手早く見たい場合は、SABLEが候補になります。

SABLEは、CAPEのYARAルール、CAPE-parsers、コミュニティーの挙動シグネチャを利用しています。シグネチャとYARAルールは導入時に取得するもので、リポジトリにも配布物にも含みません。CAPEの監視プログラムは使わず、記録とシグネチャの実行部は新しく書きました。

## 文書

| 文書 | 内容 |
|---|---|
| [install.md](docs/install.md) | 導入、更新、巻き戻し、削除、バックアップ |
| [linux-runner.md](docs/linux-runner.md) | 観測の範囲、模擬サーバー、リポジトリから直接使う手順 |
| [isolation.md](docs/isolation.md) | 隔離の設計、残っている危険、実行の承認 |
| [config-extraction.md](docs/config-extraction.md) | ファミリーの判定と設定の抽出 |
| [summary.md](docs/summary.md) | 要約と、任意のLLM |
| [integrations.md](docs/integrations.md) | OpenCTI、MISP、MCPとの連携 |
| [status.md](docs/status.md) | 進み具合、試験の結果、未検証の項目 |

## 開発（Docker）

```bash
python fixtures/build.py
docker build --target core     -f packaging/dev/Dockerfile -t sable-core .
docker build --target analysis --build-arg LOCK=requirements.lock -f packaging/engines.Dockerfile -t sable-analysis .
docker build --target network  -f packaging/dev/Dockerfile -t sable-network .
docker build --target selftest -f runners/linux/guest/Dockerfile -t sable-selftest .
bash dev-test.sh
python tests/gate.py P1
```

## ライセンス

Copyright (C) 2027 SABLE contributors

SABLEは [GNU General Public License version 3](LICENSE)（GPL-3.0-only）で提供します。無保証です。VM内の実行部品 `sable-runtime` は、PocketNT 0.6.1（GPL-3.0）に観測機能を加えた派生物です。`runtime/patch` がその変更で、[名称とアイコンの追加条項](runtime/patch/ADDITIONAL-TERMS.md) も適用されます。Windows、およびSABLEで解析するプログラムには、それぞれの条件が適用されます。第三者の成果物は [licenses/THIRD_PARTY.md](licenses/THIRD_PARTY.md) にあります。

SABLEはPocketNT、CAPE Sandbox、Microsoftの公認や支援を受けたものではありません。
