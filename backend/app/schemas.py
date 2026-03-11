"""
schemas.py - Pydantic Schemas
==============================
Defines request/response schemas for API validation and serialization.
"""

from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime


# ─── Log Schemas ─────────────────────────────────────────────

class LogCreate(BaseModel):
    """Schema for creating a new log entry via POST /api/logs"""
    ip_address: str = Field(..., example="192.168.1.12", description="Client IP address")
    endpoint: str = Field(..., example="/login", description="API endpoint accessed")
    http_method: str = Field(..., example="POST", description="HTTP method used")
    status_code: int = Field(..., example=401, description="HTTP response status code")
    response_time: float = Field(..., example=120.5, description="Response time in ms")
    username: Optional[str] = Field(None, example="john_doe", description="Username if authenticated")


class LogResponse(BaseModel):
    """Schema for returning a log entry"""
    id: int
    timestamp: datetime
    ip_address: str
    endpoint: str
    http_method: str
    status_code: int
    response_time: float
    username: Optional[str] = None

    class Config:
        from_attributes = True


# ─── Alert Schemas ───────────────────────────────────────────

class AlertResponse(BaseModel):
    """Schema for returning a security alert"""
    id: int
    ip_address: str
    alert_type: str
    severity: str
    timestamp: datetime
    description: Optional[str] = None

    class Config:
        from_attributes = True


# ─── Anomaly Score Schemas ───────────────────────────────────

class AnomalyScoreResponse(BaseModel):
    """Schema for returning an anomaly score"""
    id: int
    log_id: int
    anomaly_score: float

    class Config:
        from_attributes = True


# ─── Statistics Schemas ──────────────────────────────────────

class IPStats(BaseModel):
    """Statistics for a single IP address"""
    ip_address: str
    request_count: int
    failed_requests: int
    unique_endpoints: int
    avg_response_time: float


class StatsResponse(BaseModel):
    """Schema for the /api/stats endpoint response"""
    total_logs: int
    total_alerts: int
    total_unique_ips: int
    top_ips: List[IPStats]
    recent_alerts: List[AlertResponse]
    requests_per_hour: dict  # hour -> count mapping


# ─── Simulation Schema ──────────────────────────────────────

class SimulationResponse(BaseModel):
    """Schema for simulation endpoint response"""
    message: str
    logs_created: int
    alerts_generated: int
