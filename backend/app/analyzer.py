"""
analyzer.py - Rule-Based Threat Detection
==========================================
Implements rule-based security analysis to detect:
- Brute force login attempts
- Traffic spikes from single IPs
- Suspicious endpoint probing
"""

from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from sqlalchemy import func
from .models import Log, Alert


# ─── Configuration ───────────────────────────────────────────────

# Sensitive endpoints to monitor
SENSITIVE_ENDPOINTS = ["/admin", "/login", "/config", "/api/admin", "/settings", "/debug"]

# Detection thresholds
BRUTE_FORCE_THRESHOLD = 5          # Failed login attempts
BRUTE_FORCE_WINDOW_MINUTES = 5     # Time window for brute force detection

TRAFFIC_SPIKE_THRESHOLD = 50       # Requests from same IP
TRAFFIC_SPIKE_WINDOW_MINUTES = 1   # Time window for spike detection

ENDPOINT_PROBE_THRESHOLD = 10      # Hits to sensitive endpoints
ENDPOINT_PROBE_WINDOW_MINUTES = 5  # Time window for probe detection


# ─── Detection Functions ─────────────────────────────────────────

def detect_brute_force(db: Session) -> list:
    """
    Detect brute force login attempts.
    
    Logic: If the same IP has >= BRUTE_FORCE_THRESHOLD failed login
    attempts (status code 401) within BRUTE_FORCE_WINDOW_MINUTES,
    flag it as a brute force attack.
    
    Returns:
        List of Alert objects created
    """
    time_window = datetime.now(timezone.utc) - timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
    alerts_created = []
    
    # Find IPs with too many failed login attempts
    results = (
        db.query(
            Log.ip_address,
            func.count(Log.id).label("failed_count")
        )
        .filter(
            Log.status_code == 401,
            Log.timestamp >= time_window,
            Log.endpoint.in_(["/login", "/api/login", "/auth/login"])
        )
        .group_by(Log.ip_address)
        .having(func.count(Log.id) >= BRUTE_FORCE_THRESHOLD)
        .all()
    )
    
    for ip, failed_count in results:
        # Check if alert already exists for this IP recently
        existing = (
            db.query(Alert)
            .filter(
                Alert.ip_address == ip,
                Alert.alert_type == "Brute Force Attempt",
                Alert.timestamp >= time_window
            )
            .first()
        )
        
        if not existing:
            alert = Alert(
                ip_address=ip,
                alert_type="Brute Force Attempt",
                severity="High",
                description=f"Detected {failed_count} failed login attempts in "
                           f"{BRUTE_FORCE_WINDOW_MINUTES} minutes"
            )
            db.add(alert)
            alerts_created.append(alert)
    
    return alerts_created


def detect_traffic_spike(db: Session) -> list:
    """
    Detect abnormal traffic spikes from individual IPs.
    
    Logic: If an IP sends >= TRAFFIC_SPIKE_THRESHOLD requests
    within TRAFFIC_SPIKE_WINDOW_MINUTES, flag it.
    
    Returns:
        List of Alert objects created
    """
    time_window = datetime.now(timezone.utc) - timedelta(minutes=TRAFFIC_SPIKE_WINDOW_MINUTES)
    alerts_created = []
    
    results = (
        db.query(
            Log.ip_address,
            func.count(Log.id).label("request_count")
        )
        .filter(Log.timestamp >= time_window)
        .group_by(Log.ip_address)
        .having(func.count(Log.id) >= TRAFFIC_SPIKE_THRESHOLD)
        .all()
    )
    
    for ip, request_count in results:
        existing = (
            db.query(Alert)
            .filter(
                Alert.ip_address == ip,
                Alert.alert_type == "Traffic Spike",
                Alert.timestamp >= time_window
            )
            .first()
        )
        
        if not existing:
            alert = Alert(
                ip_address=ip,
                alert_type="Traffic Spike",
                severity="Medium",
                description=f"Detected {request_count} requests in "
                           f"{TRAFFIC_SPIKE_WINDOW_MINUTES} minute(s)"
            )
            db.add(alert)
            alerts_created.append(alert)
    
    return alerts_created


def detect_endpoint_probing(db: Session) -> list:
    """
    Detect suspicious endpoint probing activity.
    
    Logic: If an IP accesses sensitive endpoints >= ENDPOINT_PROBE_THRESHOLD
    times within ENDPOINT_PROBE_WINDOW_MINUTES, flag it.
    
    Returns:
        List of Alert objects created
    """
    time_window = datetime.now(timezone.utc) - timedelta(minutes=ENDPOINT_PROBE_WINDOW_MINUTES)
    alerts_created = []
    
    results = (
        db.query(
            Log.ip_address,
            func.count(Log.id).label("probe_count")
        )
        .filter(
            Log.timestamp >= time_window,
            Log.endpoint.in_(SENSITIVE_ENDPOINTS)
        )
        .group_by(Log.ip_address)
        .having(func.count(Log.id) >= ENDPOINT_PROBE_THRESHOLD)
        .all()
    )
    
    for ip, probe_count in results:
        existing = (
            db.query(Alert)
            .filter(
                Alert.ip_address == ip,
                Alert.alert_type == "Endpoint Probing",
                Alert.timestamp >= time_window
            )
            .first()
        )
        
        if not existing:
            alert = Alert(
                ip_address=ip,
                alert_type="Endpoint Probing",
                severity="High",
                description=f"Detected {probe_count} accesses to sensitive endpoints "
                           f"in {ENDPOINT_PROBE_WINDOW_MINUTES} minutes"
            )
            db.add(alert)
            alerts_created.append(alert)
    
    return alerts_created


def analyze_logs(db: Session) -> list:
    """
    Run all detection rules and return generated alerts.
    
    This is the main entry point for the rule-based detection engine.
    It runs each detector in sequence and commits all new alerts.
    
    Returns:
        List of all Alert objects created during this analysis run
    """
    all_alerts = []
    
    # Run each detection rule
    all_alerts.extend(detect_brute_force(db))
    all_alerts.extend(detect_traffic_spike(db))
    all_alerts.extend(detect_endpoint_probing(db))
    
    # Commit all alerts at once
    if all_alerts:
        db.commit()
    
    return all_alerts
