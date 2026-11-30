"""FastAPI layer for the demo UI: JSON API, static assets and whitelisted PDF files.

Run with ``pqc-pdf ui``. Binds to 127.0.0.1 by default; the page makes no external requests.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, File, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from pypdf.errors import PyPdfError

from pqc_sign import results_view
from pqc_sign.algorithms import ALGORITHMS, FAMILY_COLORS
from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.slhdsa_trace import PARAMS
from pqc_sign.web import session as session_mod
from pqc_sign.web.limits import BodyLimit
from pqc_sign.web.session import ROLES, DemoSession, StepError, UploadTooLarge

STATIC_DIR = Path(__file__).parent / "static"
MAX_JSON_BODY_BYTES = 64 * 1024
# Package-relative default (repo checkout layout), never the current directory; PQC_RESULTS_DIR
# overrides it, e.g. for an installed package whose results live elsewhere.
DEFAULT_RESULTS_DIR = Path(__file__).resolve().parents[3] / "results"


class KeygenBody(BaseModel):
    algorithm: str


class SignBody(BaseModel):
    encoding: str = "base64"


class VerifyBody(BaseModel):
    document: str


class MldsaLabBody(BaseModel):
    algorithm: str
    message: str


class SlhdsaLabBody(MldsaLabBody):
    flip: str | None = None


def _algorithm_rows() -> list[dict]:
    rows = []
    for a in ALGORITHMS:
        with UnifiedSigner(a.name) as s:
            sizes = s.sizes()
        rows.append(
            {
                "name": a.name,
                "family": a.family,
                "nist_level": a.nist_level,
                "core": a.core,
                "pk_bytes": sizes["pk_bytes"],
                "sig_bytes": sizes["sig_bytes"],
                "sig_is_upper_bound": a.signature_size_is_upper_bound,
                "hypertree_layers": PARAMS[a.name].d if a.name in PARAMS else None,
            }
        )
    return rows


def _body_limit(method: str, path: str) -> tuple[int, str] | None:
    """Body-size rule for POST routes: uploads get the file limit, other API calls 64 KiB."""
    if method != "POST" or not path.startswith("/api/"):
        return None
    if path == "/api/upload":
        mb = session_mod.MAX_UPLOAD_BYTES // (1024 * 1024)
        return session_mod.MAX_UPLOAD_BYTES + 64 * 1024, f"file too large: limit is {mb} MB"
    return MAX_JSON_BODY_BYTES, f"request too large: limit is {MAX_JSON_BODY_BYTES // 1024} KiB"


def create_app(
    workdir: Path | None = None, recording: bool = False, results_dir: Path | None = None
) -> FastAPI:
    workdir = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="pqc-notary-"))
    results_dir = Path(results_dir or os.environ.get("PQC_RESULTS_DIR") or DEFAULT_RESULTS_DIR)
    session = DemoSession(workdir, recording=recording)
    app = FastAPI(title="PQC Notary", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.session = session
    algorithm_rows: list[dict] = []

    @app.middleware("http")
    async def _guard(request: Request, call_next):
        # Cross-site requests: a page on another origin must not drive the demo (CSRF).
        origin = request.headers.get("origin")
        if request.method != "GET" and origin:
            if urlparse(origin).netloc != request.headers.get("host", ""):
                return JSONResponse({"error": "cross-origin request refused"}, status_code=403)
        response = await call_next(request)
        if request.url.path.startswith("/static/"):
            # always revalidate: after an update the browser must not run a stale app.js
            response.headers["Cache-Control"] = "no-cache"
        return response

    @app.exception_handler(PyPdfError)
    async def _pdf(_: Request, exc: PyPdfError) -> JSONResponse:
        return JSONResponse({"error": f"this PDF cannot be processed ({exc})"}, status_code=400)

    @app.exception_handler(StepError)
    async def _step(_: Request, exc: StepError) -> JSONResponse:
        return JSONResponse({"error": str(exc)}, status_code=409)

    @app.exception_handler(UploadTooLarge)
    async def _too_large(_: Request, exc: UploadTooLarge) -> JSONResponse:
        return JSONResponse({"error": str(exc)}, status_code=413)

    @app.exception_handler(RequestValidationError)
    async def _invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0]
        field = ".".join(str(p) for p in first["loc"] if p != "body" and not isinstance(p, int))
        return JSONResponse({"error": f"{field or 'request body'}: {first['msg']}"}, 400)

    @app.exception_handler(OSError)
    async def _disk(_: Request, exc: OSError) -> JSONResponse:
        return JSONResponse({"error": f"file system error: {exc.strerror or exc}"}, 500)

    @app.exception_handler(ValueError)
    async def _value(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse({"error": str(exc)}, status_code=400)

    @app.exception_handler(KeyError)
    async def _key(_: Request, exc: KeyError) -> JSONResponse:
        return JSONResponse({"error": str(exc.args[0]) if exc.args else "unknown"}, 400)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-store"})

    @app.get("/api/state")
    def state() -> dict:
        return session.state()

    @app.get("/api/algorithms")
    def algorithms() -> dict:
        if not algorithm_rows:
            algorithm_rows.extend(_algorithm_rows())
        return {"algorithms": algorithm_rows, "families": dict(FAMILY_COLORS)}

    @app.get("/api/results/runs")
    def results_runs() -> dict:
        return {"runs": results_view.list_runs(results_dir)}

    @app.get("/api/results")
    def results(run: str | None = None):
        try:
            return results_view.load_run(results_dir, run)
        except results_view.UnknownRun as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        except results_view.RunDataError as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)

    @app.post("/api/reset")
    def reset() -> dict:
        return session.reset()

    @app.post("/api/contract")
    def contract() -> dict:
        return session.create_contract()

    @app.get("/api/samples")
    def samples() -> dict:
        return {"samples": session.samples()}

    @app.post("/api/sample/{sample_id}")
    def sample(sample_id: str):
        if sample_id not in session_mod.SAMPLES:
            return JSONResponse({"error": "not found"}, status_code=404)
        return session.load_sample(sample_id)

    @app.post("/api/upload")
    async def upload(file: UploadFile = File(...)) -> dict:  # noqa: B008
        data = await file.read(session_mod.MAX_UPLOAD_BYTES + 1)
        return session.upload(file.filename or "upload.pdf", data)

    @app.post("/api/keygen")
    def keygen(body: KeygenBody) -> dict:
        return session.keygen(body.algorithm)

    @app.post("/api/sign")
    def sign(body: SignBody) -> dict:
        return session.sign(body.encoding)

    @app.post("/api/verify")
    def verify(body: VerifyBody) -> dict:
        return session.verify(body.document)

    @app.post("/api/tamper")
    def tamper() -> dict:
        return session.tamper()

    @app.post("/api/forge")
    def forge() -> dict:
        return session.forge()

    @app.post("/api/compare")
    def compare() -> dict:
        return {"rows": session.compare()}

    @app.get("/api/text/{role}")
    def text(role: str):
        try:
            return session.document_text(role)
        except KeyError:
            return JSONResponse({"error": "not found"}, status_code=404)

    @app.post("/api/lab/mldsa")
    def lab_mldsa(body: MldsaLabBody) -> dict:
        return session.lab_mldsa(body.algorithm, body.message)

    @app.post("/api/lab/slhdsa")
    def lab_slhdsa(body: SlhdsaLabBody) -> dict:
        return session.lab_slhdsa(body.algorithm, body.message, body.flip)

    @app.get("/api/anatomy/{role}")
    def anatomy(role: str):
        try:
            return session.anatomy(role)
        except KeyError:
            return JSONResponse({"error": "not found"}, status_code=404)

    @app.post("/api/shadow")
    def shadow() -> dict:
        return session.shadow()

    @app.post("/api/fault")
    def fault() -> dict:
        return session.fault()

    @app.get("/files/{name}", include_in_schema=False)
    def files(name: str):
        role = name.removesuffix(".pdf")
        if name != f"{role}.pdf" or role not in ROLES:
            return JSONResponse({"error": "not found"}, status_code=404)
        try:
            path = session.path_for(role)
        except KeyError:
            return JSONResponse({"error": "not found"}, status_code=404)
        return FileResponse(
            path,
            media_type="application/pdf",
            headers={
                "Cache-Control": "no-store",
                "Content-Disposition": f'inline; filename="{name}"',
            },
        )

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    app.add_middleware(BodyLimit, rule=_body_limit)
    return app
