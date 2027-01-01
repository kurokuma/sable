# 管理コア・静的解析・試験用。検体の動的実行には使わない（spec.md 3章）。
#   docker build --target core     ... 日常の試験（軽量）
#   docker build --target analysis ... capa / FLOSS を含む
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS base
ENV PYTHONPATH=/work PYTHONDONTWRITEBYTECODE=1
RUN useradd -m -u 1000 sable
WORKDIR /work

FROM base AS core
COPY packaging/requirements-core.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock
USER sable

# wheelのない依存 (binary2strings) のためのコンパイラは最終イメージに残さない
FROM base AS builder
RUN apt-get update && apt-get install -y --no-install-recommends g++ git ca-certificates
RUN git init -q /opt/capa-rules && cd /opt/capa-rules \
 && git fetch -q --depth 1 https://github.com/mandiant/capa-rules 805f9eaccfb6a4e1ddffc809d71d1e2b5ccc15e5 \
 && git checkout -q FETCH_HEAD && rm -rf .git
COPY packaging/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes --prefix=/install -r /tmp/requirements.lock

FROM base AS analysis
COPY --from=builder /install /usr/local
COPY --from=builder /opt/capa-rules /opt/capa-rules
ENV SABLE_CAPA_RULES=/opt/capa-rules
USER sable

# Suricataによる記録済みパケットの解析を試すための環境
FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS network
ENV PYTHONPATH=/work PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends suricata && rm -rf /var/lib/apt/lists/* && useradd -m -u 1000 sable
COPY packaging/requirements-core.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock
USER sable
WORKDIR /work
