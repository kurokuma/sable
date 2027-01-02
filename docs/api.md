# API

`sable serve` が、画面と同じアドレス（`http://127.0.0.1:8765`）でAPIを提供します。認証はありません。仕様は `GET /api/v1/openapi.json` でOpenAPIとして取得できます。

待ち受けるのは127.0.0.1だけです。別のPCから使うときは、そのPCで `ssh -N -L 8765:127.0.0.1:8765 利用者@解析用のPC` を実行したまま、同じアドレスを使います。

## 投入から取得まで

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

ファイルの中身を、そのまま本文にします。`curl -F` などのmultipart形式は415で断ります。1件32MBまでです。

`name` の拡張子で、スクリプトの種類を見分けます。日本語や空白を含む名前は、パーセント符号化してください。

### VMで実行する

`execute=true` を付けます。付けなければ、静的解析だけを行います。先に、解析用のPCで実行の承認（`sable execution allow`）が要ります。APIからは承認できません。

```bash
curl -sS --data-binary @sample.exe "$api/uploads?name=sample.exe&execute=true&seconds=30"
```

| 指定 | 内容 |
|---|---|
| `name` | ファイル名 |
| `execute` | `true` でVMで実行 |
| `seconds` | 実行する秒数。5から60まで（既定は60） |
| `arguments` | コマンドラインの引数 |
| `entry` | DLLで呼ぶ関数の名前か `#番号` |

### 暗号化ZIP

パスワードは、URLに残らないようヘッダーで渡します。中のファイルごとに1件の解析になり、応答の配列に並びます。

```bash
curl -sS --data-binary @sample.zip -H "X-SABLE-Password: infected" "$api/uploads?name=sample.zip"
```

### URLから取得する

`sable serve --allow-url` で起動した場合だけ使えます。

```bash
curl -sS -H "Content-Type: application/json" -d '{"url": "https://example.com/a.exe", "execute": false}' "$api/urls"
```

## 経路

| 方法と経路 | 内容 |
|---|---|
| `GET /health`、`GET /capabilities` | 状態と、使える機能 |
| `POST /uploads` | ファイルの投入 |
| `POST /urls` | URLからの投入 |
| `GET /fixtures`、`POST /jobs` | 付属の無害な検体の一覧と、その解析 |
| `GET /jobs` | 解析の一覧。`q`（検索）、`limit`（500まで）、`offset` |
| `GET /jobs/{id}` | 状態 |
| `POST /jobs/{id}/cancel` | 中止 |
| `DELETE /jobs/{id}` | 結果と保存した検体の削除。元には戻せない |
| `GET /jobs/{id}/report` | レポート。`format` は `json`（既定）、`html`、`cape`、`stix`、`misp`。HTMLは `lang=en` で英語 |
| `GET /jobs/{id}/events` | 挙動の記録。`category`、`limit`、`offset` |
| `GET /jobs/{id}/artifacts` | 保存物の一覧。中身は返さない |
| `GET /jobs/{id}/configs` | 抽出した設定 |
| `GET /jobs/{id}/screenshots/{番号}` | 画面のPNG。番号は1から |
| `POST /compare`、`POST /similar` | レポートの比較と類似度。`{"job_ids": [...]}` |
| `GET`、`POST /reports/{id}/summary` | 要約の取得と、LLMによる作成 |

経路の前に `/api/v1` が付きます。

## エラー

本文は `{"detail": "理由"}` です。入力の形が違う場合だけ、`detail` が配列になります。

| 番号 | 意味 |
|---|---|
| 403 | ほかのWebサイトのページから送られた要求 |
| 404 | 解析かレポートがない |
| 409 | レポートの取得で、解析が終わっていない。または、解析中のものを削除しようとした |
| 413 | 大きすぎる、または `Content-Length` がない |
| 415 | multipart形式 |
| 421 | `Host` が `127.0.0.1` か `localhost` の、待ち受けているポートではない |
| 422 | 入力が正しくない、または実行が承認されていない |

## 認証がないことの影響

解析用のPCにログインできる人と、そこで動くプログラムは、誰でも検体の投入、実行（承認済みの場合）、結果の閲覧と削除ができます。複数人で使うPCには向きません。

ブラウザーで開いたほかのサイトが、このAPIを勝手に使うことは、`Host`、`Origin`、`Sec-Fetch-Site` の確認で防ぎます。待ち受けるアドレスを外へ広げる中継は設定しないでください。
