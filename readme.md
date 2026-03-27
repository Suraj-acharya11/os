# Selective File Integrity Monitoring System (SFIMS)
### College OS Project — Python Implementation

---

## 📌 Project Overview

A **Selective File Integrity Monitoring** system that classifies files into
**HIGH / MEDIUM / LOW** sensitivity tiers and applies different monitoring
strategies to each tier — maximizing security while minimizing resource usage.

---

## 🏗️ Architecture

```
sfims/
│
├── fim_core.py       ← Core modules (Scanner, Classifier, Hasher, Store, Alerts)
├── fim_monitor.py    ← Monitoring Engine (real-time + scheduled)
├── fim_dashboard.py  ← Interactive CLI dashboard
├── fim_demo.py       ← Automated end-to-end demonstration
├── fim_tests.py      ← Unit test suite (30+ tests)
└── requirements.txt  ← Optional dependencies
```

---

## 🔧 Modules

### 1. `FileScanner`
- Recursively walks directories
- Returns sorted list of all file paths

### 2. `FileClassifier`
- **HIGH**: `.env`, `.db`, `.conf`, `.pem`, `/etc/` paths, `.ssh/` paths
- **MEDIUM**: `.py`, `.js`, `.html`, `.csv`, `.pdf`, source code
- **LOW**: `.tmp`, `.pyc`, `.cache`, `.bak`, lock files

### 3. `HashGenerator`
- SHA-256 fingerprinting using 64KB streaming chunks
- Handles large files and unreadable files gracefully

### 4. `HashStore`
- JSON-based persistent baseline database
- Records hash, sensitivity, size, mtime, timestamp

### 5. `AlertSystem`
- Severity levels: CRITICAL / WARNING / INFO / NEW / DELETED
- Writes all alerts to `fim_alerts.log`

### 6. `MonitoringEngine`
- **HIGH**   → Real-time (watchdog) or polling fallback
- **MEDIUM** → Every 60 seconds (configurable)
- **LOW**    → Every 300 seconds (configurable)

---

## 🚀 How to Run

### Install dependencies (optional — for real-time + colors)
```bash
pip install watchdog colorama
```

### Run automated demo
```bash
python fim_demo.py
```

### Run interactive dashboard
```bash
python fim_dashboard.py
```

### Run unit tests
```bash
python fim_tests.py
```

---

## 📊 Alert Levels

| Level    | Trigger                           | File Type |
|----------|-----------------------------------|-----------|
| CRITICAL | Hash mismatch detected            | HIGH      |
| WARNING  | Hash mismatch detected            | MEDIUM    |
| INFO     | Hash mismatch detected            | LOW       |
| NEW      | New file appeared in directory    | Any       |
| DELETED  | Monitored file removed            | Any       |

---

## 🧪 Test Coverage

```
TestFileClassifier   — 10 tests  (extension rules, path patterns)
TestHashGenerator    — 6 tests   (SHA-256 correctness, change detection)
TestFileScanner      — 4 tests   (recursive scan, error handling)
TestHashStore        — 4 tests   (persistence, save/reload)
TestAlertSystem      — 4 tests   (logging, summary, collection)
TestMonitoringEngine — 6 tests   (baseline, detection, statistics)
```

---

## 📚 Technologies

| Tool        | Purpose                     |
|-------------|-----------------------------|
| `os`        | File system traversal       |
| `hashlib`   | SHA-256 hash generation     |
| `watchdog`  | Real-time FS events (HIGH)  |
| `threading` | Concurrent monitoring tiers |
| `json`      | Baseline persistence        |
| `unittest`  | Test framework              |
| `colorama`  | Terminal colors             |

---

## 🔮 Future Enhancements

- Machine learning classifier (scikit-learn)
- SIEM integration (Splunk, ELK)
- Web dashboard (Flask + WebSockets)
- Email / SMS alert notifications
- Cloud deployment (AWS Lambda / GCP)
- AI-based anomaly detection

---

*College OS Project | Selective File Integrity Monitoring System*