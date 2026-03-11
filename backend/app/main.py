"""
main.py - FastAPI Application Entry Point
==========================================
Creates the FastAPI application, includes routes,
mounts static files, and creates database tables on startup.
"""

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
import os

from .database import engine, Base
from .routes import router


# ─── Create FastAPI Application ──────────────────────────────

app = FastAPI(
    title="Intelligent API Threat Detection System",
    description=(
        "A security monitoring system that collects API request logs, "
        "analyzes them for suspicious behavior using rule-based detection "
        "and machine learning (Isolation Forest), and displays security "
        "alerts on a dashboard."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)


# ─── CORS Middleware ─────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── Include API Routes ─────────────────────────────────────

app.include_router(router)


# ─── Mount Static Files (Frontend) ──────────────────────────

frontend_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")
if os.path.exists(frontend_dir):
    app.mount("/static", StaticFiles(directory=frontend_dir), name="static")


# ─── Startup Event ───────────────────────────────────────────

@app.on_event("startup")
def startup_event():
    """Create database tables on application startup."""
    Base.metadata.create_all(bind=engine)
    print("✅ Database tables created successfully")
    print("🚀 Intelligent API Threat Detection System is running!")
    print("📊 Dashboard: http://localhost:8000/")
    print("📄 API Docs: http://localhost:8000/docs")


# ─── Serve Frontend ──────────────────────────────────────────

@app.get("/", include_in_schema=False)
def serve_dashboard():
    """Serve the frontend dashboard."""
    index_path = os.path.join(frontend_dir, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return {"message": "Dashboard not found. Place frontend files in /frontend directory."}


@app.get("/health")
def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "Intelligent API Threat Detection System"}
