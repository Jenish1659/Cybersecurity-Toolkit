from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from pathlib import Path
import os

from app.core.config import APP_DIR, BASE_DIR, RATE_LIMIT_PER_MINUTE
from app.middleware import (
    SlidingWindowRateLimiterMiddleware,
    SecurityHeadersMiddleware,
    RequestLoggingMiddleware,
    OptionalAPIKeyMiddleware,
)
from app.db.database import init_db
from app.api.router import api_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize SQLite database on startup
    init_db()
    yield

# Initialize FastAPI application
app = FastAPI(
    title="Cybersecurity Toolkit API",
    description="A multi-module cybersecurity operations toolkit & SOC intelligence platform.",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# Enable CORS for cross-origin integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Enable Sliding Window Rate Limiting Middleware
app.add_middleware(SlidingWindowRateLimiterMiddleware, requests_per_minute=RATE_LIMIT_PER_MINUTE)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestLoggingMiddleware)
app.add_middleware(OptionalAPIKeyMiddleware)

@app.middleware("http")
async def add_no_cache_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/static") or request.url.path == "/":
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

# Include Central API Router
app.include_router(api_router)

# Mount Static & Samples Files
static_path = APP_DIR / "static"
if static_path.exists():
    app.mount("/static", StaticFiles(directory=str(static_path)), name="static")

samples_path = BASE_DIR / "samples"
if samples_path.exists():
    app.mount("/samples", StaticFiles(directory=str(samples_path)), name="samples")

@app.get("/", include_in_schema=False)
async def serve_index():
    index_file = APP_DIR / "static" / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return JSONResponse({"message": "Cybersecurity Toolkit API is running. Visit /docs for API schema."})
