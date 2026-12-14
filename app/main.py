"""VIP Shield v2: application assembly (FastAPI)."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app import config, db
from app.deps import ApiError
from app.i18n import t
from app.routers import auth, feedback, insights, modules, scans

STATIC = Path(__file__).resolve().parent / "static"
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
       "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    from app.services import phishing
    phishing.get_model()  # load (or train on first run) so the first request is fast
    yield


app = FastAPI(
    title="VIP Shield",
    version=config.VERSION,
    description="AI + cybersecurity + mobile-security assessment platform. Academic prototype; authorized use only.",
    lifespan=lifespan,
)


@app.exception_handler(ApiError)
async def api_error_handler(request: Request, exc: ApiError):
    lang = request.query_params.get("lang") or ("ar" if request.headers.get("accept-language", "").startswith("ar") else "en")
    return JSONResponse(status_code=exc.status, content={"code": exc.code, "detail": t(exc.code, lang, **exc.params)})


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store" if request.url.path.startswith("/api") else "no-cache")
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi")):
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Frame-Options", "DENY")
    return response


for r in (auth.router, scans.router, modules.router, insights.router, feedback.router):
    app.include_router(r)


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(STATIC / "index.html")


@app.get("/manifest.webmanifest", include_in_schema=False)
def manifest():
    return FileResponse(STATIC / "manifest.webmanifest", media_type="application/manifest+json")


@app.get("/sw.js", include_in_schema=False)
def service_worker():
    return FileResponse(STATIC / "sw.js", media_type="application/javascript")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
