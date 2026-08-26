from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from pathlib import Path
import os

from app.core.config import APP_DIR, BASE_DIR
from app.db.database import init_db
from app.api import ports, hasher, password, ipinfo, headers, logs, ai_advisor, history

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

# Include Module Routers
app.include_router(ports.router)
app.include_router(hasher.router)
app.include_router(password.router)
app.include_router(ipinfo.router)
app.include_router(headers.router)
app.include_router(logs.router)
app.include_router(ai_advisor.router)
app.include_router(history.router)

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

@app.get("/health", tags=["System"])
async def health_check():
    return {
        "status": "healthy",
        "service": "Cybersecurity Toolkit",
        "version": "1.0.0",
        "modules_active": 6
    }
