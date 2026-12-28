"""Local web panel for the oral defence. It listens on this computer only and refuses requests from other web pages."""

import csv
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from fedids.config import PROJECT_ROOT
from fedids.data.dataset import DataPackage
from fedids.evaluate_csv import UnusableCsv, score
from fedids.panel.controller import Busy, Controller, NotReady, model_choices

STATIC = Path(__file__).with_name("static")
ASSETS = {"panel.css": "text/css", "panel.js": "text/javascript"}
PREDICTIONS = PROJECT_ROOT / "results" / "_demo" / "predictions"
MAX_UPLOAD = 300 * 1024 * 1024
PANEL_HEADER = "x-fedids-panel"
SUMMARY = PROJECT_ROOT / "results" / "summary_all.csv"
PAGE_POLICY = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src data:"


class TrainingRequest(BaseModel):
    rounds: int = Field(ge=1, le=30)
    local_epochs: int = Field(ge=1, le=20)
    aggregation: str = Field(pattern="^(fedavg|median|clip)$")
    poison_rate: float = Field(ge=0, le=1)
    attack_scale: float = Field(ge=1, le=10)
    seed: int = Field(ge=0, le=2**31 - 1)


def comparison(path: Path = SUMMARY) -> dict[str, dict]:
    """Mean test results of the reported experiments, keyed by run."""
    if not path.exists():
        return {}
    with open(path, encoding="utf-8", newline="") as f:
        return {row["run"]: {key: float(row[f"{key}_mean"]) for key in ("accuracy", "precision", "attack_recall", "f1", "fpr", "loss")}
                for row in csv.DictReader(f) if row["split"] == "test"}


def create_app(controller: Controller, package: DataPackage, port: int, predictions: Path = PREDICTIONS) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    tests = {"certificate": controller.test_certificate, "unregistered": controller.test_unregistered,
             "self_register": controller.test_self_register, "wrong_key": controller.test_wrong_key,
             "rogue_server": controller.test_rogue_server, "revoked": controller.test_revoked, "all": controller.test_all}

    @app.middleware("http")
    async def only_this_page(request: Request, call_next):
        # The host check stops DNS rebinding; a custom header cannot be sent by another site without a refused preflight.
        if request.headers.get("host") not in allowed_hosts:
            return JSONResponse({"detail": "unknown host"}, status_code=403)
        if request.method != "GET" and PANEL_HEADER not in request.headers:
            return JSONResponse({"detail": "missing panel header"}, status_code=403)
        return await call_next(request)

    def submit(name: str, work, needs_system: bool = True) -> dict:
        try:
            controller.submit(name, work, needs_system)
        except Busy as error:
            raise HTTPException(409, "Önceki işlem sürüyor") from error
        except NotReady as error:
            raise HTTPException(409, "Önce sistemi başlat") from error
        return {"started": name}

    @app.get("/")
    def page() -> HTMLResponse:
        return HTMLResponse((STATIC / "index.html").read_text(encoding="utf-8"), headers={"Content-Security-Policy": PAGE_POLICY, "Cache-Control": "no-store"})

    @app.get("/static/{name}")
    def asset(name: str) -> FileResponse:
        if name not in ASSETS:
            raise HTTPException(404, "Dosya yok")
        return FileResponse(STATIC / name, media_type=ASSETS[name], headers={"Cache-Control": "no-store"})

    @app.get("/api/setup")
    def setup() -> dict:
        federated = package.config["federated"]
        return {"rounds": int(federated["num_rounds"]), "local_epochs": int(federated["local_epochs"]),
                "seed": int(package.config["seeds"]["default"]), "flip_rates": package.config["poisoning"]["flip_rates"],
                "scale": len(package.client_ids), "features": package.input_dim,
                "records_per_client": package.config["partitioning"]["iid"].get("records_per_client"), "comparison": comparison()}

    @app.get("/api/models")
    def models() -> list[dict]:
        return [{"key": key, "label": label} for key, (label, _) in model_choices().items()]

    @app.get("/api/state")
    def state(after: int = 0) -> dict:
        return controller.state(after)

    @app.post("/api/start")
    def start() -> dict:
        return submit("start", controller.start, needs_system=False)

    @app.post("/api/stop")
    def stop() -> dict:
        return submit("stop", controller.stop, needs_system=False)

    @app.post("/api/train")
    def train(body: TrainingRequest) -> dict:
        return submit("train", lambda: controller.train(**body.model_dump()))

    @app.post("/api/cancel")
    def cancel() -> dict:
        try:
            controller.cancel()
        except NotReady as error:
            raise HTTPException(409, "Süren bir eğitim yok") from error
        return {"cancelled": True}

    @app.post("/api/test/{name}")
    def security_test(name: str) -> dict:
        if name not in tests:
            raise HTTPException(404, "Bilinmeyen deneme")
        return submit(f"test:{name}", tests[name])

    @app.post("/api/evaluate")
    async def evaluate_file(request: Request, model: str, name: str = "veri.csv") -> dict:
        choices = model_choices()
        if model not in choices:
            raise HTTPException(404, "Bilinmeyen model")
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > MAX_UPLOAD:
                raise HTTPException(413, "Dosya 300 MB sınırını aşıyor")
        label, path = choices[model]
        stem = "".join(c if c.isascii() and (c.isalnum() or c in "-_") else "_" for c in Path(name).stem)[:60] or "veri"
        out = predictions / f"{stem}.csv"
        try:
            result = await run_in_threadpool(score, bytes(raw), path, package, out)
        except UnusableCsv as error:
            raise HTTPException(422, {"reason": error.reason, "message": str(error), "details": error.details}) from error
        return {"file": name, "model": label, "predictions": out.name, **result}

    @app.get("/api/predictions/{name}")
    def download(name: str) -> FileResponse:
        path = predictions / name
        if path.parent != predictions or path.suffix != ".csv" or not path.is_file():
            raise HTTPException(404, "Dosya yok")
        return FileResponse(path, filename=f"tahmin_{name}", media_type="text/csv")

    return app
