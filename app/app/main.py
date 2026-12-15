"""FastAPI target application with PostgreSQL persistence and Prometheus metrics."""

from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
import time

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import Base, engine, get_db
from app.models import SecurityAsset

REQUEST_COUNT = Counter(
    "devsecops_app_http_requests_total",
    "Total HTTP requests processed by the target API",
    ["method", "path", "status"],
)
REQUEST_LATENCY = Histogram(
    "devsecops_app_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["path"],
)
DB_UP = Gauge("devsecops_app_db_up", "Database connectivity status (1=up, 0=down)")
ASSETS_TOTAL = Gauge("devsecops_app_assets_total", "Number of registered security assets")


class AssetCreate(BaseModel):
    """Schema for registering a new workload/asset."""

    name: str = Field(..., min_length=2, max_length=120, pattern=r"^[a-zA-Z0-9._-]+$")
    environment: str = Field(default="staging", pattern=r"^(dev|staging|prod)$")
    owner: str = Field(default="platform-team", min_length=2, max_length=80)
    compliance_status: str = Field(default="verified", pattern=r"^(verified|pending|non-compliant)$")


class AssetOut(BaseModel):
    """Serialized representation of a registered asset."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    environment: str
    owner: str
    compliance_status: str
    created_at: datetime


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize database schema on startup."""
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Secure Infra Target API",
    version="1.0.0",
    description="Hardened FastAPI + PostgreSQL workload deployed through the DevSecOps pipeline.",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_and_metrics_middleware(request: Request, call_next):
    """Attach baseline security headers and record Prometheus request metrics."""
    start = time.perf_counter()
    response = await call_next(request)
    elapsed = time.perf_counter() - start

    path = request.url.path
    if path != "/metrics":
        REQUEST_COUNT.labels(request.method, path, str(response.status_code)).inc()
        REQUEST_LATENCY.labels(path).observe(elapsed)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index() -> HTMLResponse:
    """Serve the lightweight asset & compliance dashboard UI."""
    static_file = Path(__file__).parent / "static" / "index.html"
    return HTMLResponse(content=static_file.read_text(encoding="utf-8"))


@app.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness probe endpoint."""
    return {"status": "ok"}


@app.get("/readyz")
def readyz(db: Session = Depends(get_db)) -> dict[str, str]:
    """Readiness probe verifying database connectivity."""
    try:
        db.execute(text("SELECT 1"))
        DB_UP.set(1)
        return {"status": "ready", "database": "connected"}
    except Exception as exc:  # pragma: no cover - defensive probe error path
        DB_UP.set(0)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        ) from exc


@app.get("/metrics", include_in_schema=False)
def metrics(db: Session = Depends(get_db)) -> Response:
    """Expose Prometheus metrics."""
    try:
        count = db.query(SecurityAsset).count()
        ASSETS_TOTAL.set(count)
        DB_UP.set(1)
    except Exception:  # pragma: no cover
        DB_UP.set(0)
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/api/assets", response_model=list[AssetOut])
def list_assets(db: Session = Depends(get_db)) -> list[SecurityAsset]:
    """List all registered workloads/assets."""
    return db.query(SecurityAsset).order_by(SecurityAsset.id.asc()).all()


@app.post("/api/assets", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(payload: AssetCreate, db: Session = Depends(get_db)) -> SecurityAsset:
    """Register a new workload/asset in PostgreSQL."""
    asset = SecurityAsset(
        name=payload.name,
        environment=payload.environment,
        owner=payload.owner,
        compliance_status=payload.compliance_status,
    )
    db.add(asset)
    try:
        db.commit()
        db.refresh(asset)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Asset '{payload.name}' already exists",
        ) from exc
    ASSETS_TOTAL.set(db.query(SecurityAsset).count())
    return asset


@app.delete("/api/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: int, db: Session = Depends(get_db)) -> None:
    """Remove an asset by ID."""
    asset = db.query(SecurityAsset).filter(SecurityAsset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    db.delete(asset)
    db.commit()
    ASSETS_TOTAL.set(db.query(SecurityAsset).count())
