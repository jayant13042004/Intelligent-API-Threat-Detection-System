"""
routes.py - API Endpoints
==========================
Defines all FastAPI routes for log ingestion, querying,
alert retrieval, statistics, and attack simulation.
"""

import random
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func, distinct, case

from .database import get_db
from .models import Log, Alert, AnomalyScore
from .schemas import (
    LogCreate, LogResponse, AlertResponse,
    StatsResponse, IPStats, SimulationResponse
)
from .logger import create_log_entry, get_logs
from .analyzer import analyze_logs
from .ml_model import train_and_predict


# Create API router
router = APIRouter(prefix="/api", tags=["API"])


# ─── Log Endpoints ───────────────────────────────────────────

@router.post("/logs", response_model=LogResponse, status_code=201)
def ingest_log(log_data: LogCreate, db: Session = Depends(get_db)):
    """
    Ingest a new API request log entry.
    
    After storing the log, automatically runs rule-based threat
    detection to check for any new security violations.
    """
    # Create log entry
    log_entry = create_log_entry(
        db=db,
        ip_address=log_data.ip_address,
        endpoint=log_data.endpoint,
        http_method=log_data.http_method,
        status_code=log_data.status_code,
        response_time=log_data.response_time,
        username=log_data.username
    )
    
    # Run rule-based analysis after each log
    analyze_logs(db)
    
    return log_entry


@router.get("/logs", response_model=list[LogResponse])
def query_logs(
    ip: Optional[str] = Query(None, description="Filter by IP address"),
    endpoint: Optional[str] = Query(None, description="Filter by endpoint"),
    start_time: Optional[datetime] = Query(None, description="Filter logs after this time"),
    end_time: Optional[datetime] = Query(None, description="Filter logs before this time"),
    limit: int = Query(100, ge=1, le=1000, description="Max results"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    db: Session = Depends(get_db)
):
    """
    Query stored logs with optional filters.
    
    Supports filtering by IP address, endpoint, and time range.
    Results are ordered by timestamp (newest first).
    """
    logs = get_logs(
        db=db,
        ip_address=ip,
        endpoint=endpoint,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset
    )
    return logs


# ─── Alert Endpoints ─────────────────────────────────────────

@router.get("/alerts", response_model=list[AlertResponse])
def get_alerts(
    severity: Optional[str] = Query(None, description="Filter by severity"),
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db)
):
    """
    Retrieve security alerts.
    
    Returns all detected threats sorted by timestamp (newest first).
    Optionally filter by severity level.
    """
    query = db.query(Alert)
    
    if severity:
        query = query.filter(Alert.severity == severity)
    
    return query.order_by(Alert.timestamp.desc()).limit(limit).all()


# ─── Statistics Endpoint ─────────────────────────────────────

@router.get("/stats", response_model=StatsResponse)
def get_stats(db: Session = Depends(get_db)):
    """
    Return dashboard statistics including:
    - Total logs, alerts, and unique IPs
    - Top IP addresses by request count
    - Recent alerts
    - Request volume per hour
    """
    # Total counts
    total_logs = db.query(Log).count()
    total_alerts = db.query(Alert).count()
    total_unique_ips = db.query(func.count(distinct(Log.ip_address))).scalar() or 0
    
    # Top IPs by request count
    top_ip_results = (
        db.query(
            Log.ip_address,
            func.count(Log.id).label("request_count"),
            func.sum(case((Log.status_code >= 400, 1), else_=0)).label("failed_requests"),
            func.count(distinct(Log.endpoint)).label("unique_endpoints"),
            func.avg(Log.response_time).label("avg_response_time")
        )
        .group_by(Log.ip_address)
        .order_by(func.count(Log.id).desc())
        .limit(10)
        .all()
    )
    
    top_ips = [
        IPStats(
            ip_address=row.ip_address,
            request_count=int(row.request_count),
            failed_requests=int(row.failed_requests or 0),
            unique_endpoints=int(row.unique_endpoints),
            avg_response_time=round(float(row.avg_response_time or 0), 2)
        )
        for row in top_ip_results
    ]
    
    # Recent alerts (last 10)
    recent_alerts = (
        db.query(Alert)
        .order_by(Alert.timestamp.desc())
        .limit(10)
        .all()
    )
    
    # Requests per hour (last 24 hours)
    now = datetime.now(timezone.utc)
    requests_per_hour = {}
    for i in range(24):
        hour_start = now - timedelta(hours=i + 1)
        hour_end = now - timedelta(hours=i)
        count = (
            db.query(func.count(Log.id))
            .filter(Log.timestamp >= hour_start, Log.timestamp < hour_end)
            .scalar() or 0
        )
        hour_label = hour_end.strftime("%H:00")
        requests_per_hour[hour_label] = count
    
    return StatsResponse(
        total_logs=total_logs,
        total_alerts=total_alerts,
        total_unique_ips=total_unique_ips,
        top_ips=top_ips,
        recent_alerts=recent_alerts,
        requests_per_hour=requests_per_hour
    )


# ─── Analysis Endpoints ──────────────────────────────────────

@router.post("/analyze")
def run_analysis(db: Session = Depends(get_db)):
    """
    Manually trigger ML-based anomaly detection.
    
    Runs Isolation Forest on collected logs and generates
    alerts for anomalous IP addresses.
    """
    # Run rule-based analysis first
    rule_alerts = analyze_logs(db)
    
    # Run ML-based analysis
    ml_results = train_and_predict(db)
    
    return {
        "rule_based_alerts": len(rule_alerts),
        "ml_results": ml_results
    }


# ─── Simulation Endpoint ─────────────────────────────────────

@router.post("/simulate", response_model=SimulationResponse)
def simulate_attack(db: Session = Depends(get_db)):
    """
    Generate simulated attack data for demonstration purposes.
    
    Creates a mix of:
    - Normal traffic from various IPs
    - Brute force attempts (many 401s from one IP)
    - Traffic spike (burst requests from one IP)
    - Endpoint probing (sensitive endpoint access)
    """
    logs_created = 0
    now = datetime.now(timezone.utc)
    
    # ── Normal Traffic ──
    normal_ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "172.16.0.1", "172.16.0.2"]
    normal_endpoints = ["/api/users", "/api/products", "/api/health", "/api/data", "/home"]
    
    for ip in normal_ips:
        for i in range(random.randint(3, 8)):
            create_log_entry(
                db=db,
                ip_address=ip,
                endpoint=random.choice(normal_endpoints),
                http_method=random.choice(["GET", "POST"]),
                status_code=200,
                response_time=round(random.uniform(50, 200), 2),
                username=f"user_{random.randint(1, 10)}"
            )
            logs_created += 1
    
    # ── Brute Force Attack ──
    attacker_ip = "192.168.1.100"
    for i in range(8):
        create_log_entry(
            db=db,
            ip_address=attacker_ip,
            endpoint="/login",
            http_method="POST",
            status_code=401,
            response_time=round(random.uniform(80, 150), 2),
            username=f"admin"
        )
        logs_created += 1
    
    # ── Traffic Spike ──
    spike_ip = "203.0.113.42"
    for i in range(60):
        create_log_entry(
            db=db,
            ip_address=spike_ip,
            endpoint=random.choice(["/api/data", "/api/users", "/api/search"]),
            http_method="GET",
            status_code=random.choice([200, 200, 200, 429]),
            response_time=round(random.uniform(20, 500), 2)
        )
        logs_created += 1
    
    # ── Endpoint Probing ──
    prober_ip = "198.51.100.23"
    sensitive = ["/admin", "/config", "/admin", "/login", "/debug", "/settings",
                 "/admin", "/config", "/admin", "/admin", "/config", "/admin"]
    for ep in sensitive:
        create_log_entry(
            db=db,
            ip_address=prober_ip,
            endpoint=ep,
            http_method="GET",
            status_code=random.choice([403, 404, 401]),
            response_time=round(random.uniform(30, 100), 2)
        )
        logs_created += 1
    
    # Run analysis on the simulated data
    rule_alerts = analyze_logs(db)
    ml_results = train_and_predict(db)
    
    alerts_generated = len(rule_alerts) + ml_results.get("anomalies_detected", 0)
    
    return SimulationResponse(
        message="Attack simulation completed successfully",
        logs_created=logs_created,
        alerts_generated=alerts_generated
    )


