# 解析エンジン（capa、FLOSS、CAPE-parsers）と、そのルール。導入時に利用者の手元で取得し、配布物には含めない。
#   docker build -f packaging/engines.Dockerfile --target build    ... setup.shが /site と /rules を取り出す
#   docker build -f packaging/engines.Dockerfile --target analysis ... 開発用
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS rules
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates
RUN git init -q /capa && cd /capa \
 && git fetch -q --depth 1 https://github.com/mandiant/capa-rules 805f9eaccfb6a4e1ddffc809d71d1e2b5ccc15e5 \
 && git checkout -q FETCH_HEAD && rm -rf .git
# 必要なのはYARAルールだけ。リポジトリのほかのファイルは取得しない
RUN git init -q /cape && cd /cape && git remote add origin https://github.com/kevoreilly/CAPEv2 \
 && git sparse-checkout set --no-cone /data/yara/CAPE/ /LICENSE \
 && git fetch -q --depth 1 --filter=blob:none origin 5ded5e0dad3efa0f562be9c1de498da1e1540894 \
 && git checkout -q FETCH_HEAD && mkdir -p /rules \
 && mv /cape/data/yara/CAPE /rules/cape && mv /cape/LICENSE /rules/cape/LICENSE && mv /capa /rules/capa
# CAPEの挙動シグネチャ。許可一覧に載せたものだけを残す
COPY sable/compatibility/cape/allowlist.json /allowlist.json
RUN git init -q /community && cd /community && git remote add origin https://github.com/CAPEsandbox/community \
 && git sparse-checkout set --no-cone /modules/signatures/ /data/rmm_domains.txt /data/malicioustlds.txt \
 && git fetch -q --depth 1 --filter=blob:none origin 9ee1a60c6a4caee0fce52710d6ede74089f4cf35 \
 && git checkout -q FETCH_HEAD && mkdir -p /rules/cape-signatures && mv data /rules/cape-signatures/ \
 && python -c "import json; print('\0'.join(json.load(open('/allowlist.json'))['files']), end='')" \
  | xargs -0 cp --parents -t /rules/cape-signatures

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS build
ARG LOCK=requirements-runtime.lock
# wheelのない依存 (binary2strings、haloなど) はここでビルドし、コンパイラは残さない。版とハッシュは固定だが、ビルド用のsetuptoolsは固定していない
RUN apt-get update && apt-get install -y --no-install-recommends g++
COPY packaging/$LOCK /tmp/requirements.lock
RUN pip install --no-cache-dir --disable-pip-version-check --require-hashes \
      --target /site -r /tmp/requirements.lock
COPY --from=rules /rules /rules

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS analysis
RUN useradd -m -u 1000 sable
COPY --from=build /site /usr/local/lib/python3.12/site-packages
COPY --from=build /rules /opt/rules
ENV PYTHONPATH=/work PYTHONDONTWRITEBYTECODE=1 SABLE_CAPA_RULES=/opt/rules/capa SABLE_CAPE_RULES=/opt/rules/cape \
    SABLE_CAPE_SIGNATURES=/opt/rules/cape-signatures
USER sable
WORKDIR /work
