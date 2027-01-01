# 第三者の成果物

SABLE本体はGPL-3.0-onlyです（全文は [LICENSE](../LICENSE)）。PocketNTの派生物である `runtime/patch` が同じ条件を必要とし、本体にも同じものを選びました。Python依存は、いずれもGPL-3.0と組み合わせられる条件です。

| 名称 | 固定した版 | ライセンス | 使い方 |
|---|---|---|---|
| PocketNT | 0.6.1 / 8b2bb724510b | GPL-3.0-only + 追加条項（名称とアイコンの制限） | `runtime/patch` の観測機能を加え、`sable-runtime` という別名で利用者の手元でビルドする。VM内で別プログラムとして実行し、バイナリは同梱しない |
| `runtime/patch`（SABLEの変更分） | 2027-01-01 | GPL-3.0-only + 追加条項（PocketNTの派生物） | based on PocketNT。改造版をPocketNTとは名乗らない。全文は `runtime/patch/LICENSE` と `runtime/patch/ADDITIONAL-TERMS.md` |
| CAPEv2 | 5ded5e0dad3e | GPL-3.0（ルールには別の作者のものがあり、条件が異なる可能性がある） | レポート形状の参照と、`data/yara/CAPE` のYARAルール。ルールは導入時に利用者の手元で取得し、リポジトリにも配布物にも含めない |
| CAPE-parsers | 0.1.77 | MIT（一部のファイルはGPL-3.0-or-laterの表示） | 設定の抽出。導入時に取得し、隔離ワーカーの中だけで動かす |
| capa / capa-rules | 10.0.0 / 805f9eaccfb6 | Apache-2.0 | 導入時に取得する |
| FLOSS | 3.2.0 | Apache-2.0 | 導入時に取得する |
| Suricata | 7.0.10で確認 | GPL-2.0 | 任意。別プロセスとして起動し、同梱しない |
| pyzipper / pycryptodomex | 0.4.0 / 3.24.2 | MIT / BSD-2-ClauseとPublic Domain | 暗号化ZIPの展開 |
| stix2 | 3.0.2 | BSD-3-Clause | 試験だけで使う。配布物には含まない |
| zlib | Debian trixie | Zlib | ゲストのinitに静的リンクされる |
| OpenSSL / Zstandard | Debian trixie | Apache-2.0 / BSD-3-Clause | ゲストのinitに静的リンクされ、模擬の相手のTLSに使う |
| LLVM libc++ / glibc | Debian trixie | Apache-2.0 WITH LLVM-exception / LGPL-2.1 | `sable-runtime` に静的リンクされる |
| llvm-mingw | イメージのダイジェストで固定 | Apache-2.0 WITH LLVM-exception ほか | fixtureのビルドのみ |
| Linux / e2fsprogs / glibc | Debian trixie | GPL-2.0 / LGPL-2.1 | ゲストに含まれる。配布時はソース提供の義務がある |
| Windows | 26300.10251 | Microsoftの条件 | 利用者が用意する。同梱しない |

配布物の導入時に取得するPython依存のライセンスは次のとおりです。配布物には含みません。

| ライセンス | パッケージ |
|---|---|
| MIT | annotated-doc、annotated-types、anyio、binary2strings、CAPE-parsers、dnfile、fastapi、h11、halo、humanize、ida-hcli、idapro、log-symbols、markdown-it-py、mdurl、pefile、pip、platformdirs、pydantic、pydantic-core、PyYAML、pyzipper、questionary、rat-king-parser、rich、rich-click、ruamel.yaml、six、spinners、tabulate、termcolor、truststore、typing-inspection、wcwidth、xmltodict |
| BSD系 | click、colorama、cxxfilt、funcy、httpcore、httpx、idna、msgspec、networkx、prompt-toolkit、protobuf、pyasn1、pyasn1-modules、pycparser、pygments、semantic-version、starlette、unicorn、uvicorn、yara-x、zstandard |
| BSD-2-ClauseとPublic Domain | pycryptodomex |
| Apache-2.0 | dncil、flare-capa、flare-floss、ida-netnode、intervaltree、msgpack、opentelemetry-api、python-flirt、sortedcontainers、tenacity、viv-utils、vivisect、yara-python |
| Apache-2.0またはBSD-2-Clause | packaging |
| MPL-2.0 | certifi、tqdm（MITとの併用） |
| PSF-2.0 | typing-extensions |
| Public Domain | pyelftools |
| 表示が曖昧 | ida-settings（ライセンスの記載なし）、ida-packs（「Other/Proprietary」と表示）。capaが依存として指定しているもので、SABLEは使わない |

Python依存の版とハッシュは `packaging/requirements*.lock` にあります。
