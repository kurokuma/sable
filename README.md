# SABLE

CAPE v2の考え方を取り入れた、軽量なWindows PE解析基盤です。Windows仮想マシンの代わりに、使い捨てmicroVMの中で [PocketNT](https://github.com/everettjf/PocketNT) を動かす設計です。VM内の実行部品 `sable-runtime` は、PocketNT 0.6.1に観測機能を加えた派生物（GPL-3.0）です。PocketNTの公認製品ではありません。

利用者が投入したファイルは、既定では静的解析だけを行います。x64版とx86版のEXEとDLL、スクリプト（bat、js、vbs、ps1など）をVMで実行するには、機器の承認と投入ごとの指定が要ります。本物のマルウェアで試したことはありません。隔離の設計と残っている危険は [docs/isolation.md](docs/isolation.md)、進み具合と未検証の項目は [docs/status.md](docs/status.md) にあります。

## 対応環境

| ホスト | 状態 |
|---|---|
| Linux x86_64（KVM） | 対応。Linux Mint 22.3の実機1台で確認 |
| macOS ARM64、Linux ARM64 | 未対応。ランナーがない |
| WSL2、コンテナの中 | 対象外。導入を拒否する |

実行できる検体はx64版とx86版のPEと、スクリプトだけです。実際のマルウェアでの検証はしていません。

## 導入（Linux x86_64）

配布用アーカイブからの導入、更新、巻き戻し、削除は [docs/install.md](docs/install.md) にあります。

要約と任意のLLMは [docs/summary.md](docs/summary.md)、OpenCTI、MISP、MCPとの連携は [docs/integrations.md](docs/integrations.md) を見てください。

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

## リポジトリから使う（Linux）

```bash
pip install '.[web,capa,floss,cape]'
python fixtures/build.py
sable health
sable submit F01 --variant x64
sable submit-file suspicious.zip --encrypted   # --execute を付けなければ静的解析だけ
sable report JOB_ID --format html --output report.html
sable compare JOB_A JOB_B
sable similar JOB_A JOB_B JOB_C
sable summary JOB_ID
sable report JOB_ID --format stix --output report.stix.json
sable serve
```

capaのルールとCAPEのYARAルールは、場所を `SABLE_CAPA_RULES` と `SABLE_CAPE_RULES` で渡します（配布用アーカイブから導入した場合は設定済み）。ファミリーの判定と設定の抽出については [docs/config-extraction.md](docs/config-extraction.md) を見てください。リポジトリ外から実行するときは `SABLE_FIXTURES` も指定します。動的解析の準備は [docs/linux-runner.md](docs/linux-runner.md) を見てください。

## ライセンス

Copyright (C) 2027 SABLE contributors

SABLEは [GNU General Public License version 3](LICENSE)（GPL-3.0-only）で提供します。無保証です。`runtime/patch` はPocketNT 0.6.1（GPL-3.0）への変更で、[名称とアイコンの追加条項](runtime/patch/ADDITIONAL-TERMS.md) も適用されます。Windows、およびSABLEで解析するプログラムには、それぞれの条件が適用されます。第三者の成果物は [licenses/THIRD_PARTY.md](licenses/THIRD_PARTY.md) にあります。

SABLEはPocketNT、CAPE Sandbox、Microsoftの公認や支援を受けたものではありません。
