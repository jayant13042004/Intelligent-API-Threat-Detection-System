"""
database.py - Database Configuration
=====================================
Sets up SQLAlchemy engine, session factory, and base class.
Uses DATABASE_URL from environment variables.
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# Database URL from environment variable (with fallback for local development)
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://admin:securepassword123@localhost:5432/threat_detection"
)

# Create SQLAlchemy engine
engine = create_engine(DATABASE_URL, pool_pre_ping=True)

# Session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base class for models
Base = declarative_base()


def get_db():
    """
    Dependency that provides a database session.
    Yields a session and ensures it is closed after use.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
