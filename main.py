"""
main.py – punkt startowy aplikacji Helpdesk.

Rejestruje:
  - globalny handler 500 (bez stack trace w odpowiedzi)
  - rate limiter (slowapi)
  - router logowania
  - serwowanie szablonów Jinja2
"""

import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from router import router as auth_router
from db import init_db

# ── Logging – nigdy nie loguj haseł ani treści użytkownika ──────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("helpdesk.main")


# ── Lifespan – inicjalizacja bazy przy starcie ───────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    logger.info("Baza danych zainicjalizowana.")
    yield


# ── Rate limiter (slowapi) – klucz to IP, nie konto ─────────────────────────
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title="Helpdesk",
    docs_url=None,   # wyłącz /docs w produkcji
    redoc_url=None,
    lifespan=lifespan,
)

app.state.limiter = limiter

# Obsługa 429 – slowapi produkuje nagłówek Retry-After automatycznie
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ── Globalny handler 500 – NIGDY nie zwracaj stack trace ────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception("Nieobsłużony wyjątek: %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )


# ── Nagłówki bezpieczeństwa – middleware ──────────────────────────────────────
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]         = "DENY"
    response.headers["Referrer-Policy"]         = "strict-origin"
    response.headers["Permissions-Policy"]      = "geolocation=(), camera=(), microphone=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self'; "
        "script-src 'none'; "
        "img-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'"
    )
    return response


# ── Pliki statyczne (CSS) ─────────────────────────────────────────────────────
Path("static").mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")

# ── Szablony i router ─────────────────────────────────────────────────────────
templates = Jinja2Templates(directory="templates")

app.include_router(auth_router)
