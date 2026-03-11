# 🛡️ Intelligent API Threat Detection System

A backend security monitoring system that collects API request logs, analyzes them for suspicious behavior using **rule-based detection** and **machine learning (Isolation Forest)**, and displays security alerts on an interactive dashboard.

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-0.104-green?logo=fastapi)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15-blue?logo=postgresql)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3-orange?logo=scikit-learn)
![Docker](https://img.shields.io/badge/Docker-Compose-blue?logo=docker)

---

## 📋 Table of Contents

1. [Project Overview](#project-overview)
2. [System Architecture](#system-architecture)
3. [Threat Detection Logic](#threat-detection-logic)
4. [Machine Learning Approach](#machine-learning-approach)
5. [API Documentation](#api-documentation)
6. [Dashboard](#dashboard)
7. [Setup Instructions](#setup-instructions)
8. [How to Run with Docker](#how-to-run-with-docker)
9. [Example API Requests](#example-api-requests)
10. [Project Structure](#project-structure)

---

## 🔍 Project Overview

This project simulates how security platforms detect abnormal traffic patterns in APIs. It demonstrates core cybersecurity monitoring concepts including:

- **Request Logging** — Every API request is captured with timestamp, IP, endpoint, method, status code, and response time
- **IP Tracking** — Monitor request activity per IP address including request counts, failure rates, and endpoint diversity
- **Brute Force Detection** — Detect repeated failed login attempts from the same source
- **Traffic Spike Detection** — Identify abnormally high request rates suggesting DDoS or scraping
- **Endpoint Probing Detection** — Flag excessive access to sensitive endpoints like `/admin` or `/config`
- **ML Anomaly Detection** — Use Isolation Forest to identify statistically abnormal behavior patterns

---

## 🏗️ System Architecture

```
┌──────────────┐     ┌──────────────────────┐     ┌──────────────┐
│   Clients    │────▶│   FastAPI Backend     │────▶│  PostgreSQL  │
│  (API calls) │     │                      │     │   Database   │
└──────────────┘     │  ┌────────────────┐  │     └──────────────┘
                     │  │  Logger        │  │            │
                     │  │  (request log) │  │            │
                     │  └────────────────┘  │            ▼
                     │  ┌────────────────┐  │     ┌──────────────┐
                     │  │  Analyzer      │  │     │   logs       │
                     │  │  (rule-based)  │  │     │   alerts     │
                     │  └────────────────┘  │     │   anomaly_   │
                     │  ┌────────────────┐  │     │   scores     │
                     │  │  ML Model      │  │     └──────────────┘
                     │  │  (Isolation    │  │
                     │  │   Forest)      │  │
                     │  └────────────────┘  │
                     └──────────┬───────────┘
                                │
                     ┌──────────▼───────────┐
                     │  Frontend Dashboard  │
                     │  (HTML/CSS/JS +      │
                     │   Chart.js)          │
                     └──────────────────────┘
```

### Workflow

1. Clients send API requests (or logs are ingested via `POST /api/logs`)
2. The backend logs each request to PostgreSQL
3. Rule-based analyzers check for brute force, traffic spikes, and endpoint probing
4. Isolation Forest ML model detects statistically anomalous IPs
5. Suspicious behavior is flagged as alerts with severity levels
6. The dashboard visualizes all security insights in real-time

---

## 🔐 Threat Detection Logic

### Rule-Based Detection (`analyzer.py`)

| Detection Type | Condition | Severity |
|---|---|---|
| **Brute Force** | ≥ 5 failed logins (401) from same IP within 5 minutes | High |
| **Traffic Spike** | ≥ 50 requests from same IP within 1 minute | Medium |
| **Endpoint Probing** | ≥ 10 accesses to sensitive endpoints within 5 minutes | High |

#### Sensitive Endpoints Monitored
- `/admin`, `/login`, `/config`, `/settings`, `/debug`, `/api/admin`

---

## 🧠 Machine Learning Approach

### Isolation Forest (`ml_model.py`)

**Algorithm**: Isolation Forest from scikit-learn

**Why Isolation Forest?**
- Designed for anomaly detection (identifies outliers, not clusters)
- Works well with unlabeled data (unsupervised)
- Efficient with small to medium datasets
- Easy to understand and explain

**Features Extracted (per IP)**:

| Feature | Description |
|---|---|
| `request_count` | Total number of requests from the IP |
| `failed_login_count` | Number of 401 status responses |
| `unique_endpoints` | Count of distinct endpoints accessed |
| `avg_response_time` | Average response time in milliseconds |

**Model Configuration**:
- `n_estimators`: 100 (number of trees)
- `contamination`: 0.1 (expect ~10% anomalous data)
- `random_state`: 42 (reproducibility)

**Output**: Anomaly scores stored in `anomaly_scores` table. IPs flagged as anomalous generate `"ML Anomaly Detected"` alerts with Critical or High severity.

---

## 📡 API Documentation

### Base URL: `http://localhost:8000`

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/logs` | Ingest a new request log entry |
| `GET` | `/api/logs` | Query logs with filters (ip, endpoint, time range) |
| `GET` | `/api/alerts` | Retrieve all security alerts |
| `GET` | `/api/stats` | Get dashboard statistics |
| `POST` | `/api/analyze` | Trigger ML anomaly detection |
| `POST` | `/api/simulate` | Generate simulated attack data |
| `GET` | `/docs` | Interactive Swagger API docs |
| `GET` | `/health` | Health check endpoint |

### Query Parameters for `GET /api/logs`

| Parameter | Type | Description |
|-----------|------|-------------|
| `ip` | string | Filter by IP address |
| `endpoint` | string | Filter by endpoint |
| `start_time` | datetime | Filter logs after this time |
| `end_time` | datetime | Filter logs before this time |
| `limit` | int | Max results (default: 100) |
| `offset` | int | Pagination offset |

---

## 📊 Dashboard

The web dashboard at `http://localhost:8000/` displays:

1. **Stats Cards** — Total logs, active alerts, unique IPs, and threat level
2. **Traffic Volume Chart** — Line chart showing request volume over the last 24 hours
3. **Top IPs Bar Chart** — Horizontal bar chart of the most active IP addresses
4. **Alert Type Distribution** — Doughnut chart of alert categories
5. **Severity Breakdown** — Polar area chart of alert severities
6. **Security Alerts Table** — Detailed list with timestamps, IPs, types, and severity badges
7. **IP Activity Table** — Per-IP metrics with status indicators (Normal/Suspicious/Malicious)

### Dashboard Features
- **Simulate Attack** button — Generates realistic attack traffic for demonstration
- **Run ML Analysis** button — Triggers Isolation Forest anomaly detection
- **Auto-refresh** — Dashboard updates automatically every 30 seconds
- **Animated counters** — Stat values animate when updated

---

## ⚙️ Setup Instructions

### Prerequisites
- [Docker](https://docs.docker.com/get-docker/) and Docker Compose installed
- Git (optional, for cloning)

### Quick Start

```bash
# Clone or navigate to the project
cd "Intelligent API Threat Detection System"

# Build and start all services
docker-compose up --build

# The application will be available at:
# Dashboard: http://localhost:8000/
# API Docs:  http://localhost:8000/docs
```

---

## 🐳 How to Run with Docker

### Start the System

```bash
docker-compose up --build
```

This starts:
- **FastAPI application** on port `8000`
- **PostgreSQL database** on port `5432`

### Stop the System

```bash
docker-compose down
```

### Stop and Remove Data

```bash
docker-compose down -v
```

### View Logs

```bash
docker-compose logs -f web
```

---

## 📝 Example API Requests

### 1. Ingest a Log Entry

```bash
curl -X POST http://localhost:8000/api/logs \
  -H "Content-Type: application/json" \
  -d '{
    "ip_address": "192.168.1.12",
    "endpoint": "/login",
    "http_method": "POST",
    "status_code": 401,
    "response_time": 120
  }'
```

**Response** (201 Created):
```json
{
  "id": 1,
  "timestamp": "2024-01-15T10:30:00.000Z",
  "ip_address": "192.168.1.12",
  "endpoint": "/login",
  "http_method": "POST",
  "status_code": 401,
  "response_time": 120.0,
  "username": null
}
```

### 2. Query Logs

```bash
curl "http://localhost:8000/api/logs?ip=192.168.1.12&limit=10"
```

### 3. Get Security Alerts

```bash
curl http://localhost:8000/api/alerts
```

**Example Alert Response**:
```json
[
  {
    "id": 1,
    "ip_address": "192.168.1.100",
    "alert_type": "Brute Force Attempt",
    "severity": "High",
    "timestamp": "2024-01-15T10:35:00.000Z",
    "description": "Detected 8 failed login attempts in 5 minutes"
  }
]
```

### 4. Get Dashboard Statistics

```bash
curl http://localhost:8000/api/stats
```

### 5. Simulate an Attack

```bash
curl -X POST http://localhost:8000/api/simulate
```

**Response**:
```json
{
  "message": "Attack simulation completed successfully",
  "logs_created": 105,
  "alerts_generated": 4
}
```

### 6. Run ML Analysis

```bash
curl -X POST http://localhost:8000/api/analyze
```

---

## 📁 Project Structure

```
Intelligent API Threat Detection System/
├── backend/
│   ├── app/
│   │   ├── __init__.py        # Package init
│   │   ├── main.py            # FastAPI app entry point
│   │   ├── database.py        # SQLAlchemy engine & session
│   │   ├── models.py          # ORM models (Log, Alert, AnomalyScore)
│   │   ├── schemas.py         # Pydantic request/response schemas
│   │   ├── routes.py          # API endpoints
│   │   ├── logger.py          # Request logging functions
│   │   ├── analyzer.py        # Rule-based threat detection
│   │   └── ml_model.py        # Isolation Forest anomaly detection
│   └── requirements.txt       # Python dependencies
│
├── frontend/
│   ├── index.html             # Dashboard HTML
│   ├── style.css              # Dark-themed CSS
│   └── dashboard.js           # Chart.js visualizations & API calls
│
├── docker-compose.yml         # Docker Compose (web + db)
├── Dockerfile                 # Python container build
└── README.md                  # This file
```

### Module Descriptions

| Module | Purpose |
|--------|---------|
| `main.py` | Creates FastAPI app, includes routes, mounts frontend, creates DB tables on startup |
| `database.py` | SQLAlchemy engine, session factory, and `get_db` dependency |
| `models.py` | ORM models for `logs`, `alerts`, and `anomaly_scores` tables |
| `schemas.py` | Pydantic models for API request validation and response serialization |
| `routes.py` | All API endpoints: log CRUD, alerts, stats, simulation, ML analysis |
| `logger.py` | Functions to create and query log entries |
| `analyzer.py` | Rule-based detectors for brute force, traffic spikes, endpoint probing |
| `ml_model.py` | Feature extraction, Isolation Forest training, anomaly scoring |

---

## 🗄️ Database Schema

### `logs` Table
| Column | Type | Description |
|--------|------|-------------|
| id | Integer (PK) | Auto-increment ID |
| timestamp | DateTime | UTC timestamp |
| ip_address | String(45) | Client IP (supports IPv6) |
| endpoint | String(255) | API endpoint accessed |
| http_method | String(10) | GET, POST, PUT, DELETE |
| status_code | Integer | HTTP response code |
| response_time | Float | Response time in ms |
| username | String(100) | Optional authenticated user |

### `alerts` Table
| Column | Type | Description |
|--------|------|-------------|
| id | Integer (PK) | Auto-increment ID |
| ip_address | String(45) | Flagged IP address |
| alert_type | String(100) | Type of threat detected |
| severity | String(20) | Low, Medium, High, Critical |
| timestamp | DateTime | When the alert was created |
| description | Text | Detailed alert description |

### `anomaly_scores` Table
| Column | Type | Description |
|--------|------|-------------|
| id | Integer (PK) | Auto-increment ID |
| log_id | Integer (FK) | References logs.id |
| anomaly_score | Float | Isolation Forest score |

---

## 📄 License

This project is built for educational purposes.
