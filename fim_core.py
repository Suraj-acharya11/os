"""
=============================================================
  Selective File Integrity Monitoring System (SFIMS)
  Core Module — fim_core.py
=============================================================
  Modules:
    - FileScanner     : Scans directories and collects file paths
    - FileClassifier  : Classifies files into HIGH / MEDIUM / LOW
    - HashGenerator   : Computes and stores SHA-256 hashes
    - AlertSystem     : Generates and logs alerts
=============================================================
"""

import os
import hashlib
import json
import datetime
import re
from enum import Enum
from pathlib import Path


# ──────────────────────────────────────────────
#  Sensitivity Levels
# ──────────────────────────────────────────────
class Sensitivity(str, Enum):
    HIGH   = "HIGH"
    MEDIUM = "MEDIUM"
    LOW    = "LOW"


# ──────────────────────────────────────────────
#  Classification Rules
# ──────────────────────────────────────────────
HIGH_EXTENSIONS = {
    ".conf", ".cfg", ".ini", ".env", ".pem", ".key", ".crt",
    ".db", ".sqlite", ".sqlite3", ".mdb",
    ".sys", ".dll", ".so", ".exe", ".sh", ".bat",
    ".passwd", ".shadow", ".htpasswd",
    ".xml", ".json", ".yaml", ".yml",   # config-like
}

HIGH_PATH_PATTERNS = [
    r"(^|[/\\])(etc|system32|windows|boot|grub)[/\\]",
    r"(^|[/\\])(passwd|shadow|sudoers|hosts|fstab)$",
    r"\.ssh[/\\]",
    r"(private|secret|credential|password)",
]

MEDIUM_EXTENSIONS = {
    ".py", ".js", ".ts", ".php", ".java", ".c", ".cpp",
    ".html", ".css", ".sql",
    ".docx", ".xlsx", ".pdf", ".csv",
    ".log",  # important logs
}

LOW_EXTENSIONS = {
    ".tmp", ".temp", ".bak", ".swp", ".cache",
    ".pyc", ".pyo", ".class",
    ".thumbs", ".ds_store",
    ".lock", ".pid",
}

HIGH_PATH_RE = [re.compile(p, re.IGNORECASE) for p in HIGH_PATH_PATTERNS]


# ──────────────────────────────────────────────
#  1. File Scanner
# ──────────────────────────────────────────────
class FileScanner:
    """Scans directories and returns all file paths."""

    def scan(self, directory: str, recursive: bool = True) -> list[str]:
        """Return list of absolute file paths under `directory`."""
        directory = os.path.abspath(directory)
        if not os.path.isdir(directory):
            raise NotADirectoryError(f"Not a directory: {directory}")

        paths = []
        if recursive:
            for root, _, files in os.walk(directory):
                for f in files:
                    paths.append(os.path.join(root, f))
        else:
            paths = [
                os.path.join(directory, f)
                for f in os.listdir(directory)
                if os.path.isfile(os.path.join(directory, f))
            ]
        return sorted(paths)


# ──────────────────────────────────────────────
#  2. File Classifier
# ──────────────────────────────────────────────
class FileClassifier:
    """
    Classifies files into HIGH / MEDIUM / LOW sensitivity
    using rule-based logic (extension + path patterns).
    """

    def classify(self, filepath: str) -> Sensitivity:
        p    = Path(filepath)
        name = p.name.lower()
        # For dotfiles like ".env", suffix="" but the whole name IS the extension
        ext  = p.suffix.lower() if p.suffix else (name if name.startswith(".") else "")
        path = filepath.lower()

        # HIGH: path pattern match
        for pattern in HIGH_PATH_RE:
            if pattern.search(path):
                return Sensitivity.HIGH

        # HIGH: extension match
        if ext in HIGH_EXTENSIONS:
            return Sensitivity.HIGH

        # Special HIGH filenames (no extension)
        high_names = {"makefile", "dockerfile", "jenkinsfile", ".gitconfig"}
        if name in high_names:
            return Sensitivity.HIGH

        # LOW: extension match
        if ext in LOW_EXTENSIONS:
            return Sensitivity.LOW

        # MEDIUM: extension match
        if ext in MEDIUM_EXTENSIONS:
            return Sensitivity.MEDIUM

        # Default: MEDIUM for unknown
        return Sensitivity.MEDIUM

    def classify_batch(self, filepaths: list[str]) -> dict[str, Sensitivity]:
        return {fp: self.classify(fp) for fp in filepaths}


# ──────────────────────────────────────────────
#  3. Hash Generator (Integrity Checker)
# ──────────────────────────────────────────────
class HashGenerator:
    """Computes SHA-256 hash fingerprints for files."""

    CHUNK_SIZE = 65536  # 64 KB chunks for large files

    def compute(self, filepath: str) -> str | None:
        """Return hex-encoded SHA-256 hash or None if unreadable."""
        h = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                while chunk := f.read(self.CHUNK_SIZE):
                    h.update(chunk)
            return h.hexdigest()
        except (PermissionError, FileNotFoundError, OSError):
            return None

    def compute_batch(self, filepaths: list[str]) -> dict[str, str | None]:
        return {fp: self.compute(fp) for fp in filepaths}


# ──────────────────────────────────────────────
#  4. Hash Store (Baseline Database)
# ──────────────────────────────────────────────
class HashStore:
    """
    Persists baseline hashes + metadata to a JSON file.
    Schema: { filepath: { "hash": str, "sensitivity": str,
                           "size": int, "mtime": float,
                           "recorded_at": str } }
    """

    def __init__(self, store_path: str = "fim_baseline.json"):
        self.store_path = store_path
        self._data: dict = {}
        self._load()

    def _load(self):
        if os.path.exists(self.store_path):
            try:
                with open(self.store_path, "r") as f:
                    self._data = json.load(f)
            except (json.JSONDecodeError, OSError):
                self._data = {}

    def save(self):
        with open(self.store_path, "w") as f:
            json.dump(self._data, f, indent=2)

    def record(self, filepath: str, file_hash: str, sensitivity: Sensitivity):
        stat = os.stat(filepath) if os.path.exists(filepath) else None
        # Multi-attribute integrity check — store ALL file properties
        self._data[filepath] = {
            "hash":        file_hash,
            "sensitivity": sensitivity.value,
            "size":        stat.st_size         if stat else 0,
            "mtime":       stat.st_mtime        if stat else 0,
            "permissions": oct(stat.st_mode)[-3:] if stat else "000",
            "owner_uid":   stat.st_uid          if stat else 0,
            "recorded_at": datetime.datetime.now().isoformat(),
        }

    def get(self, filepath: str) -> dict | None:
        return self._data.get(filepath)

    def remove(self, filepath: str):
        self._data.pop(filepath, None)

    def all_paths(self) -> list[str]:
        return list(self._data.keys())

    def __len__(self):
        return len(self._data)


# ──────────────────────────────────────────────
#  5. Alert System
# ──────────────────────────────────────────────
class AlertLevel(str, Enum):
    CRITICAL = "CRITICAL"   # HIGH file changed
    WARNING  = "WARNING"    # MEDIUM file changed
    INFO     = "INFO"       # LOW file changed
    NEW      = "NEW"        # New file detected
    DELETED  = "DELETED"    # File removed


SENSITIVITY_TO_ALERT = {
    Sensitivity.HIGH:   AlertLevel.CRITICAL,
    Sensitivity.MEDIUM: AlertLevel.WARNING,
    Sensitivity.LOW:    AlertLevel.INFO,
}


class Alert:
    def __init__(self, level: AlertLevel, filepath: str,
                 message: str, old_hash: str = "", new_hash: str = ""):
        self.level     = level
        self.filepath  = filepath
        self.message   = message
        self.old_hash  = old_hash
        self.new_hash  = new_hash
        self.timestamp = datetime.datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "level":     self.level.value,
            "filepath":  self.filepath,
            "message":   self.message,
            "old_hash":  self.old_hash,
            "new_hash":  self.new_hash,
        }

    def __str__(self):
        ts = self.timestamp[:19]
        return (f"[{ts}] [{self.level.value:<8}] {self.message}\n"
                f"           File: {self.filepath}")


class AlertSystem:
    """Collects alerts and writes them to a log file."""

    def __init__(self, log_path: str = "fim_alerts.log"):
        self.log_path = log_path
        self.alerts: list[Alert] = []

    def raise_alert(self, level: AlertLevel, filepath: str,
                    message: str, old_hash: str = "", new_hash: str = "") -> Alert:
        alert = Alert(level, filepath, message, old_hash, new_hash)
        self.alerts.append(alert)
        self._write_to_log(alert)
        return alert

    def _write_to_log(self, alert: Alert):
        with open(self.log_path, "a") as f:
            f.write(str(alert) + "\n")
            if alert.old_hash:
                f.write(f"           Old Hash: {alert.old_hash}\n")
            if alert.new_hash:
                f.write(f"           New Hash: {alert.new_hash}\n")
            f.write("\n")

    def summary(self) -> dict:
        counts = {lvl.value: 0 for lvl in AlertLevel}
        for a in self.alerts:
            counts[a.level.value] += 1
        return counts

    def clear(self):
        self.alerts.clear()

# ──────────────────────────────────────────────
#  6. Multi-Attribute Integrity Checker
# ──────────────────────────────────────────────
class MultiAttributeChecker:
    """
    Checks file integrity across MULTIPLE attributes:
      - Hash        (content changed?)
      - Size        (file size changed?)
      - Timestamp   (modification time changed?)
      - Permissions (read/write/execute changed?)
      - Owner UID   (ownership changed?)

    Returns a list of which attributes changed.
    """

    def check(self, filepath: str, baseline: dict) -> list:
        """
        Compare current file attributes against baseline.
        Returns list of changes found. Empty list = no changes.
        """
        if not os.path.exists(filepath):
            return [{"attribute": "EXISTS", "before": "present", "after": "DELETED", "severity": "HIGH"}]

        changes = []
        stat    = os.stat(filepath)

        # 1. HASH — content integrity
        hasher       = HashGenerator()
        current_hash = hasher.compute(filepath)
        if current_hash and current_hash != baseline.get("hash", ""):
            changes.append({
                "attribute": "CONTENT (hash)",
                "before":    baseline.get("hash", "")[:24] + "...",
                "after":     current_hash[:24] + "...",
                "severity":  "HIGH",
            })

        # 2. SIZE — file size
        current_size  = stat.st_size
        baseline_size = baseline.get("size", 0)
        if current_size != baseline_size:
            changes.append({
                "attribute": "SIZE",
                "before":    f"{baseline_size} bytes",
                "after":     f"{current_size} bytes",
                "severity":  "MEDIUM",
            })

        # 3. TIMESTAMP — last modified time
        current_mtime  = round(stat.st_mtime, 1)
        baseline_mtime = round(baseline.get("mtime", 0), 1)
        if current_mtime != baseline_mtime:
            before_t = datetime.datetime.fromtimestamp(baseline_mtime).strftime("%Y-%m-%d %H:%M:%S")
            after_t  = datetime.datetime.fromtimestamp(current_mtime).strftime("%Y-%m-%d %H:%M:%S")
            changes.append({
                "attribute": "TIMESTAMP",
                "before":    before_t,
                "after":     after_t,
                "severity":  "LOW",
            })

        # 4. PERMISSIONS — read/write/execute bits
        current_perms  = oct(stat.st_mode)[-3:]
        baseline_perms = baseline.get("permissions", "000")
        if current_perms != baseline_perms:
            changes.append({
                "attribute": "PERMISSIONS",
                "before":    baseline_perms,
                "after":     current_perms,
                "severity":  "HIGH",
            })

        # 5. OWNER UID — who owns the file (Linux/Mac; always 0 on Windows)
        current_uid  = stat.st_uid
        baseline_uid = baseline.get("owner_uid", 0)
        if current_uid != baseline_uid:
            changes.append({
                "attribute": "OWNER (uid)",
                "before":    str(baseline_uid),
                "after":     str(current_uid),
                "severity":  "HIGH",
            })

        return changes