"""
ml_model.py - Machine Learning Anomaly Detection
==================================================
Uses Isolation Forest from scikit-learn to detect abnormal
traffic patterns based on log features.

Features used:
- request_count: Total requests from an IP
- failed_login_count: Number of 401 responses
- unique_endpoints: Number of distinct endpoints accessed
- avg_response_time: Average response time in ms
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sqlalchemy.orm import Session
from sqlalchemy import func, case, Integer
from datetime import datetime, timezone

from .models import Log, Alert, AnomalyScore


def extract_features(db: Session) -> pd.DataFrame:
    """
    Extract features from logs grouped by IP address.
    
    For each unique IP, computes:
    - request_count: Total number of requests
    - failed_login_count: Number of 401 status codes
    - unique_endpoints: Count of distinct endpoints accessed
    - avg_response_time: Average response time in ms
    
    Returns:
        DataFrame with IP-level features
    """
    # Query aggregated features per IP
    results = (
        db.query(
            Log.ip_address,
            func.count(Log.id).label("request_count"),
            func.sum(
                case((Log.status_code == 401, 1), else_=0)
            ).label("failed_login_count"),
            func.count(func.distinct(Log.endpoint)).label("unique_endpoints"),
            func.avg(Log.response_time).label("avg_response_time")
        )
        .group_by(Log.ip_address)
        .all()
    )
    
    if not results:
        return pd.DataFrame()
    
    # Convert to DataFrame
    data = []
    for row in results:
        data.append({
            "ip_address": row.ip_address,
            "request_count": int(row.request_count),
            "failed_login_count": int(row.failed_login_count or 0),
            "unique_endpoints": int(row.unique_endpoints),
            "avg_response_time": float(row.avg_response_time or 0)
        })
    
    return pd.DataFrame(data)


def train_and_predict(db: Session) -> dict:
    """
    Train Isolation Forest model and predict anomalies.
    
    Steps:
    1. Extract features from logs
    2. Train Isolation Forest with contamination=0.1
    3. Predict anomaly scores for each IP
    4. Store scores in the database
    5. Create alerts for anomalous IPs
    
    Returns:
        Dictionary with model results summary
    """
    # Extract features
    df = extract_features(db)
    
    if df.empty or len(df) < 3:
        return {
            "status": "insufficient_data",
            "message": "Need at least 3 unique IPs to run anomaly detection",
            "anomalies_detected": 0
        }
    
    # Prepare feature matrix (exclude ip_address column)
    feature_columns = ["request_count", "failed_login_count", "unique_endpoints", "avg_response_time"]
    X = df[feature_columns].values
    
    # Train Isolation Forest
    # contamination=0.1 means we expect ~10% of data to be anomalous
    model = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42
    )
    
    # Fit and predict
    # predictions: 1 = normal, -1 = anomaly
    predictions = model.fit_predict(X)
    
    # Get anomaly scores (lower = more anomalous)
    scores = model.decision_function(X)
    
    # Add predictions to DataFrame
    df["prediction"] = predictions
    df["anomaly_score"] = scores
    
    # Process results
    anomalies_detected = 0
    alerts_created = []
    
    for _, row in df.iterrows():
        ip = row["ip_address"]
        score = float(row["anomaly_score"])
        is_anomaly = row["prediction"] == -1
        
        # Store anomaly score for each log from this IP
        logs = db.query(Log).filter(Log.ip_address == ip).all()
        for log in logs:
            # Check if score already exists for this log
            existing_score = (
                db.query(AnomalyScore)
                .filter(AnomalyScore.log_id == log.id)
                .first()
            )
            
            if not existing_score:
                anomaly_entry = AnomalyScore(
                    log_id=log.id,
                    anomaly_score=score
                )
                db.add(anomaly_entry)
        
        # Create alert for anomalous IPs
        if is_anomaly:
            anomalies_detected += 1
            
            # Check for existing ML alert
            existing_alert = (
                db.query(Alert)
                .filter(
                    Alert.ip_address == ip,
                    Alert.alert_type == "ML Anomaly Detected"
                )
                .first()
            )
            
            if not existing_alert:
                alert = Alert(
                    ip_address=ip,
                    alert_type="ML Anomaly Detected",
                    severity="Critical" if score < -0.3 else "High",
                    description=(
                        f"Isolation Forest flagged anomalous behavior. "
                        f"Score: {score:.4f}. "
                        f"Requests: {int(row['request_count'])}, "
                        f"Failed logins: {int(row['failed_login_count'])}, "
                        f"Unique endpoints: {int(row['unique_endpoints'])}"
                    )
                )
                db.add(alert)
                alerts_created.append(ip)
    
    db.commit()
    
    return {
        "status": "success",
        "total_ips_analyzed": len(df),
        "anomalies_detected": anomalies_detected,
        "anomalous_ips": alerts_created,
        "model_params": {
            "algorithm": "Isolation Forest",
            "n_estimators": 100,
            "contamination": 0.1
        }
    }
