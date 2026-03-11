"""
logger.py - Request Logging
=============================
Handles logging of API requests to the database.
Provides both manual logging and automatic middleware logging.
"""

from datetime import datetime, timezone
from sqlalchemy.orm import Session
from .models import Log


def create_log_entry(
    db: Session,
    ip_address: str,
    endpoint: str,
    http_method: str,
    status_code: int,
    response_time: float,
    username: str = None
) -> Log:
    """
    Create a new log entry in the database.
    
    Args:
        db: Database session
        ip_address: Client IP address
        endpoint: API endpoint accessed
        http_method: HTTP method (GET, POST, etc.)
        status_code: HTTP response status code
        response_time: Response time in milliseconds
        username: Optional username if authenticated
    
    Returns:
        The created Log object
    """
    log_entry = Log(
        timestamp=datetime.now(timezone.utc),
        ip_address=ip_address,
        endpoint=endpoint,
        http_method=http_method,
        status_code=status_code,
        response_time=response_time,
        username=username
    )
    
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)
    
    return log_entry


def get_logs(
    db: Session,
    ip_address: str = None,
    endpoint: str = None,
    start_time: datetime = None,
    end_time: datetime = None,
    limit: int = 100,
    offset: int = 0
) -> list:
    """
    Query logs with optional filters.
    
    Args:
        db: Database session
        ip_address: Filter by IP address
        endpoint: Filter by endpoint
        start_time: Filter logs after this time
        end_time: Filter logs before this time
        limit: Maximum number of results
        offset: Pagination offset
    
    Returns:
        List of Log objects matching the filters
    """
    query = db.query(Log)
    
    if ip_address:
        query = query.filter(Log.ip_address == ip_address)
    if endpoint:
        query = query.filter(Log.endpoint == endpoint)
    if start_time:
        query = query.filter(Log.timestamp >= start_time)
    if end_time:
        query = query.filter(Log.timestamp <= end_time)
    
    return query.order_by(Log.timestamp.desc()).offset(offset).limit(limit).all()


def get_log_count(db: Session) -> int:
    """Return total number of log entries."""
    return db.query(Log).count()
