"""ローカル専用のAPIと最小の確認画面。127.0.0.1にだけ待ち受け、全APIで認証を求める。"""

from __future__ import annotations

import os
import secrets
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import unquote

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi import Path as PathParam
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import Field, ValidationError

from ..app import data_dir
from ..compatibility.cape.report import convert
from ..core.controller import Controller, Rejected
from ..core.fixtures import MAX_UPLOAD_BYTES, RunOptions
from ..core.models import Model, Profile
from ..core.store import StoreError
from ..integrations import llm
from ..reporting.compare import MAX_REPORTS, MIN_REPORTS, compare
from ..reporting.html import render
from ..reporting.misp import to_event
from ..reporting.similar import DEFAULT_THRESHOLD, similar
from ..reporting.similar import MAX_REPORTS as MAX_SIMILAR
from ..reporting.stix import to_bundle

STATIC = Path(__file__).with_name("static")
MAX_BODY = 16 << 10
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src blob:; "
    "base-uri 'none'; frame-ancestors 'none'"
)

Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0)]


class Submission(Model):
    fixture_id: str
    variant: str | None = None
    profile: Profile = Profile.static
    points: Annotated[list[Annotated[str, Field(max_length=256)]], Field(max_length=16)] | None = None


class Comparison(Model):
    job_ids: Annotated[list[str], Field(min_length=MIN_REPORTS, max_length=MAX_REPORTS)]


class Similarity(Model):
    job_ids: Annotated[list[str], Field(min_length=MIN_REPORTS, max_length=MAX_SIMILAR)]
    threshold: Annotated[float, Field(gt=0, le=1)] = DEFAULT_THRESHOLD


class SummaryRequest(Model):
    lang: llm.Lang = "ja"
    approval: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None
    again: bool = False


class UrlSubmission(Model):
    url: Annotated[str, Field(max_length=4096)]
    password: Annotated[str, Field(max_length=1024)] = ""
    execute: bool = False
    options: RunOptions = RunOptions()


def create_app(c: Controller, token: str, hosts: set[str]) -> FastAPI:
    api = FastAPI(title="SABLE", version="1", docs_url=None, redoc_url=None, openapi_url=None)

    @api.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        response: Response
        if request.headers.get("host", "") not in hosts:  # DNSリバインディング対策
            response = JSONResponse({"detail": "許可されないHost"}, 421)
        elif request.method == "POST" and not 0 <= _length(request) <= (
            MAX_UPLOAD_BYTES if request.url.path == "/api/v1/uploads" else MAX_BODY
        ):
            response = JSONResponse({"detail": "本文が大きすぎる、または長さが不明"}, 413)
        else:
            response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def _length(request: Request) -> int:
        try:
            return int(request.headers.get("content-length", "-1"))
        except ValueError:
            return -1

    def auth(request: Request) -> None:
        given = request.headers.get("authorization", "").encode()
        if not secrets.compare_digest(given, b"Bearer " + token.encode()):
            raise HTTPException(401, "認証が必要")

    def report_of(job_id: str) -> Any:
        try:
            return c.store.get_report(job_id)
        except KeyError:
            raise HTTPException(404, "レポートがない") from None

    private = [Depends(auth)]

    @api.get("/")
    def page() -> Response:
        return Response((STATIC / "index.html").read_bytes(), media_type="text/html; charset=utf-8")

    def serve(name: str, kind: str) -> None:
        @api.get(f"/{name}")
        def asset() -> Response:
            return Response((STATIC / name).read_bytes(), media_type=f"{kind}; charset=utf-8")

    for name in ("theme.js", "app.js", "charts.js", "traces.js"):
        serve(name, "text/javascript")
    for name in ("app.css", "charts.css"):
        serve(name, "text/css")

    @api.get("/api/v1/health", dependencies=private)
    def health() -> Any:
        return c.health()

    @api.get("/api/v1/capabilities", dependencies=private)
    def capabilities() -> Any:
        return c.capabilities()

    @api.get("/api/v1/fixtures", dependencies=private)
    def fixtures() -> Any:
        return [{"fixture_id": f.fixture_id, "name": f.name, "kind": f.fixture_kind, "variants": f.variants,
                 "profiles": f.profiles, "points": f.points} for f in c.allowlist.catalog.fixtures]  # fmt: skip

    @api.get("/api/v1/jobs", dependencies=private)
    def jobs(
        limit: Limit = 50, offset: Offset = 0, q: Annotated[str | None, Query(min_length=1, max_length=256)] = None
    ) -> Any:
        return c.store.search(q, limit, offset) if q else c.store.list_jobs(limit, offset)

    @api.post("/api/v1/compare", dependencies=private)
    def compare_reports(body: Comparison) -> Any:
        return compare([report_of(j) for j in body.job_ids])

    @api.post("/api/v1/similar", dependencies=private)
    def similar_reports(body: Similarity) -> Any:
        if len(set(body.job_ids)) != len(body.job_ids):
            raise HTTPException(422, "同じ解析が重なっている")
        return similar([report_of(j) for j in body.job_ids], body.threshold)

    @api.post("/api/v1/jobs", status_code=202, dependencies=private)
    def submit(body: Submission) -> Any:
        try:
            return c.submit(body.fixture_id, body.variant, body.profile, body.points)
        except Rejected as e:
            raise HTTPException(422, str(e)) from None

    @api.post("/api/v1/uploads", status_code=202, dependencies=private)
    async def upload(request: Request) -> Any:
        """本文が検体そのもの。名前とZIPのパスワードは、URLに残らないようヘッダーで受け取る（パーセント符号化）。"""
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_UPLOAD_BYTES:
                raise HTTPException(413, "大きさが上限を超える")
        name = unquote(request.headers.get("x-sable-name", ""))[:512]
        password = unquote(request.headers.get("x-sable-password", ""))
        execute = request.headers.get("x-sable-execute") == "1"
        try:
            options = RunOptions.model_validate_json(unquote(request.headers.get("x-sable-options", "")) or "{}")
        except ValidationError as e:
            raise HTTPException(422, f"実行の指定が不正: {e.errors()[0]['msg']}") from None
        try:
            return await run_in_threadpool(
                c.submit_bytes, name, bytes(body), password, execute=execute, options=options
            )
        except Rejected as e:
            raise HTTPException(422, str(e)) from None

    @api.post("/api/v1/urls", status_code=202, dependencies=private)
    def submit_url(body: UrlSubmission) -> Any:
        try:
            return c.submit_url(body.url.strip(), body.password, body.execute, body.options)
        except Rejected as e:
            raise HTTPException(422, str(e)) from None

    @api.delete("/api/v1/jobs/{job_id}", status_code=204, dependencies=private)
    def delete(job_id: str) -> None:
        try:
            c.store.delete_job(job_id)
        except KeyError:
            raise HTTPException(404, "ジョブがない") from None
        except StoreError as e:
            raise HTTPException(409, str(e)) from None

    @api.get("/api/v1/jobs/{job_id}", dependencies=private)
    def job(job_id: str) -> Any:
        try:
            return c.store.get_job(job_id)
        except KeyError:
            raise HTTPException(404, "ジョブがない") from None

    @api.post("/api/v1/jobs/{job_id}/cancel", status_code=202, dependencies=private)
    def cancel(job_id: str) -> Any:
        try:
            return c.cancel(job_id)
        except KeyError:
            raise HTTPException(404, "ジョブがない") from None

    @api.get("/api/v1/jobs/{job_id}/report", dependencies=private)
    def report(
        job_id: str, format: Literal["json", "cape", "html", "stix", "misp"] = "json", lang: Literal["ja", "en"] = "ja"
    ) -> Any:
        r = report_of(job_id)
        if format == "html":
            policy = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox"
            return HTMLResponse(render(r, lang, c.store.screens(r)), headers={"Content-Security-Policy": policy})
        made = {"cape": convert, "stix": to_bundle, "misp": to_event}
        return made[format](r) if format in made else r

    @api.get("/api/v1/jobs/{job_id}/events", dependencies=private)
    def events(job_id: str, category: str | None = None, limit: Limit = 100, offset: Offset = 0) -> Any:
        job(job_id)
        return c.store.events(job_id, category, limit, offset)

    @api.get("/api/v1/jobs/{job_id}/artifacts", dependencies=private)
    def artifacts(job_id: str) -> Any:  # メタデータだけ。内容は配信しない
        return report_of(job_id).artifacts

    @api.get("/api/v1/jobs/{job_id}/screenshots/{number}", dependencies=private)
    def screenshot(job_id: str, number: Annotated[int, PathParam(ge=1)]) -> Response:
        """画面だけは内容も返す。画素からSABLEが作り直したPNGであり、ゲストが作ったファイルではない。"""
        shots = report_of(job_id).screenshots
        if number > len(shots):
            raise HTTPException(404, "画面がない")
        return Response(c.store.get_blob(shots[number - 1].sha256), media_type="image/png")

    @api.get("/api/v1/jobs/{job_id}/configs", dependencies=private)
    def configs(job_id: str) -> Any:
        return report_of(job_id).configs

    @api.get("/api/v1/reports/{job_id}/summary", dependencies=private)
    def summary(job_id: str, lang: llm.Lang = "ja") -> Any:
        return llm.overview(c.store, report_of(job_id), data_dir(), lang)

    @api.post("/api/v1/reports/{job_id}/summary", dependencies=private)
    def make_summary(job_id: str, body: SummaryRequest) -> Any:
        """LLMを使う唯一の経路。失敗しても、LLMを使わない要約は返る。"""
        return llm.assist(c.store, report_of(job_id), data_dir(), body.lang, body.approval, body.again)

    return api


def serve(c: Controller, port: int) -> None:
    import uvicorn

    path = data_dir() / "token"
    if not path.exists():
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
            f.write(secrets.token_urlsafe(32))
    token = path.read_text().strip()
    print(f"http://127.0.0.1:{port}/#{token}", flush=True)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    uvicorn.run(create_app(c, token, hosts), host="127.0.0.1", port=port, log_level="warning", server_header=False)
