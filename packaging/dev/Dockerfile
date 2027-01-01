# 管理コア・静的解析・試験用。検体の動的実行には使わない（spec.md 3章）。
#   docker build --target core ... 日常の試験（軽量）。capa、FLOSS、CAPE-parsersは packaging/engines.Dockerfile
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS base
ENV PYTHONPATH=/work PYTHONDONTWRITEBYTECODE=1
RUN useradd -m -u 1000 sable
WORKDIR /work

FROM base AS core
COPY packaging/requirements-core.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock
USER sable

# Suricataによる記録済みパケットの解析を試すための環境
FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS network
ENV PYTHONPATH=/work PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends suricata && rm -rf /var/lib/apt/lists/* && useradd -m -u 1000 sable
COPY packaging/requirements-core.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock
USER sable
WORKDIR /work
