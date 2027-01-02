# 導入、更新、削除

対応するのはLinux x86_64だけです。macOSとLinux ARM64のランナーはまだありません。WSL2、コンテナの中、rootでは導入を拒否します。

必要なもの: Python 3.12、Docker、QEMU、bubblewrap、`mksquashfs`、利用者が使える `/dev/kvm`。Ubuntu系では `sudo apt install qemu-system-x86 bubblewrap squashfs-tools docker.io python3-venv` で入ります。Ubuntu 23.10以降は非特権の名前空間をAppArmorで制限しているため、QEMUの囲いを作れず、VMでの実行が無効になることがあります。その場合は `sable health` が理由を表示します。

## 導入

```bash
sha256sum -c SHA256SUMS
tar -xzf sable-0.8.1-linux-x64.tar.gz
bash sable-0.8.1/packaging/install.sh install
bash sable-0.8.1/packaging/install.sh windows   # VMで実行する場合。約14GBの空きが必要
sable health
```

`install` は、中身のチェックサムの照合、ゲストのビルド、ハッシュを固定したPython依存（capa、FLOSS、CAPE-parsersを含む）と、固定したコミットの解析ルールの取得、検体なしの隔離診断の順に進みます。どれかに失敗すると、使う版は変わりません。初回はDockerイメージとPython依存の取得に通信が要ります。

自動にしていないのは、Windowsの取得とライセンスへの同意です。`windows` の途中の質問に利用者自身が答えます。

| 環境変数 | 既定 | 置くもの |
|---|---|---|
| `SABLE_PREFIX` | `~/.local/opt/sable` | 版ごとのプログラムと、今使う版へのリンク |
| `SABLE_BIN` | `~/.local/bin` | `sable` コマンド |
| `SABLE_HOME` | `~/.local/share/sable` | 解析結果、Windowsの基底イメージ |

## 更新と巻き戻し

新しい版のアーカイブで `install` を実行すると、解析結果を `SABLE_HOME/backups` に複製してから切り替えます。問題があれば `install.sh rollback` で一つ前の版に戻せます。観測機能が変わった版では、基底イメージの作り直しが必要になり、`sable health` が理由を表示します。`windows` をもう一度実行してください。Windowsの再取得は不要です。

## 削除

`install.sh uninstall` はプログラムだけを消し、解析結果は残します。`--purge` を付けると、解析結果とWindowsの基底イメージも消します。Dockerのイメージは消しません。

## 保存データ

```bash
sable backup DIR          # 整合の取れた複製
sable verify              # DBと保存したファイルの照合
sable restore DIR         # 空の保存先へ戻す。今のデータは上書きしない
sable prune --days 30     # 30日より前に終わった解析を消す
```

保存量の上限は4GiBです。超えると新しい解析は失敗し、古い結果を自動で消すことはありません。

## アーカイブを作る

```bash
python fixtures/build.py
python packaging/build.py
```

同じソースからは同じバイト列ができます。`sbom.cdx.json` がPython依存、ビルドに使うコンテナイメージ、検体の一覧です。`SABLE_SIGN_KEY` にSSHの秘密鍵を指定すると `SHA256SUMS` に署名します。署名に使う鍵と公開鍵の配り方はまだ決めていません。Windows、PocketNT、ゲストのカーネル、capaとCAPEのルールは含みません。
