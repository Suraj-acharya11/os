"""
=============================================================
  Selective File Integrity Monitoring System (SFIMS)
  Monitoring Engine — fim_monitor.py
=============================================================
  Implements:
    - Real-time monitoring for HIGH sensitivity files (watchdog)
    - Scheduled periodic checks for MEDIUM (daily) and LOW (weekly)
    - MonitoringEngine: orchestrates all tiers
    - Popup notifications ONLY for HIGH sensitivity files
=============================================================
"""

import os
import time
import threading
import datetime
from pathlib import Path
from collections import defaultdict

from fim_core import (
    Sensitivity, FileClassifier, HashGenerator,
    HashStore, AlertSystem, AlertLevel, SENSITIVITY_TO_ALERT,
    MultiAttributeChecker,
)

# Import popup notification system
try:
    from fim_notify import show_popup
    NOTIFY_AVAILABLE = True
except ImportError:
    NOTIFY_AVAILABLE = False

# ──────────────────────────────────────────────────────────
#  Try importing watchdog (optional real-time monitoring)
# ──────────────────────────────────────────────────────────
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False


# ──────────────────────────────────────────────────────────
#  Notification Batcher — Collects HIGH changes for single popup
# ──────────────────────────────────────────────────────────
class NotificationBatcher:
    """
    Collects HIGH-sensitivity file changes and sends a single
    consolidated popup notification after a brief delay.
    """
    
    def __init__(self, delay_seconds: float = 2.0):
        self.delay = delay_seconds
        self.changes = []
        self.lock = threading.Lock()
        self.timer = None
    
    def add_change(self, filepath: str, change_type: str, old_hash: str = "", new_hash: str = ""):
        """Add a HIGH file change to the batch."""
        with self.lock:
            self.changes.append({
                "filepath": filepath,
                "type": change_type,
                "old_hash": old_hash,
                "new_hash": new_hash,
                "timestamp": datetime.datetime.now(),
            })
            
            # Reset timer — wait for more changes
            if self.timer:
                self.timer.cancel()
            self.timer = threading.Timer(self.delay, self._send_batch)
            self.timer.daemon = True
            self.timer.start()
    
    def _send_batch(self):
        """Send consolidated popup for all collected changes."""
        with self.lock:
            if not self.changes:
                return
            
            changes_copy = self.changes.copy()
            self.changes.clear()
        
        if not NOTIFY_AVAILABLE:
            return
        
        # Build consolidated message
        if len(changes_copy) == 1:
            # Single change
            change = changes_copy[0]
            filename = Path(change["filepath"]).name
            
            if change["type"] == "modified":
                title = f"CRITICAL: {filename} was modified!"
                message = f"File: {change['filepath']}\n"
                message += f"Old Hash: {change['old_hash'][:16]}...\n"
                message += f"New Hash: {change['new_hash'][:16]}..."
            elif change["type"] == "created":
                title = f"NEW HIGH-RISK FILE: {filename}"
                message = f"File: {change['filepath']}\n"
                message += f"Hash: {change['new_hash'][:16]}..."
            elif change["type"] == "deleted":
                title = f"HIGH-RISK FILE DELETED: {filename}"
                message = f"File: {change['filepath']}"
            else:
                title = f"HIGH-RISK FILE ALERT: {filename}"
                message = f"File: {change['filepath']}"
            
            show_popup(title, message, level="CRITICAL")
        
        else:
            # Multiple changes — consolidated view
            title = f"⚠️ {len(changes_copy)} HIGH-RISK Files Changed!"
            
            message_parts = []
            modified_count = sum(1 for c in changes_copy if c["type"] == "modified")
            created_count = sum(1 for c in changes_copy if c["type"] == "created")
            deleted_count = sum(1 for c in changes_copy if c["type"] == "deleted")
            
            if modified_count:
                message_parts.append(f"Modified: {modified_count}")
            if created_count:
                message_parts.append(f"New: {created_count}")
            if deleted_count:
                message_parts.append(f"Deleted: {deleted_count}")
            
            message = " | ".join(message_parts) + "\n\nAffected files:\n"
            
            # List up to 5 files
            for i, change in enumerate(changes_copy[:5]):
                filename = Path(change["filepath"]).name
                type_symbol = {"modified": "✏️", "created": "➕", "deleted": "❌"}.get(change["type"], "•")
                message += f"{type_symbol} {filename}\n"
            
            if len(changes_copy) > 5:
                message += f"\n... and {len(changes_copy) - 5} more files"
            
            show_popup(title, message, level="CRITICAL")


# Global batcher instance
_notification_batcher = NotificationBatcher(delay_seconds=2.0)


# ──────────────────────────────────────────────────────────
#  Real-time Event Handler (HIGH sensitivity)
# ──────────────────────────────────────────────────────────
class FIMEventHandler(FileSystemEventHandler if WATCHDOG_AVAILABLE else object):
    """
    Handles filesystem events for HIGH-sensitivity files.
    Triggers hash comparison on every modification event.
    NOW: Only sends popups for HIGH files.
    """

    def __init__(self, store: HashStore, hasher: HashGenerator,
                 classifier: FileClassifier, alert_sys: AlertSystem,
                 callback=None):
        if WATCHDOG_AVAILABLE:
            super().__init__()
        self.store      = store
        self.hasher     = hasher
        self.classifier = classifier
        self.alert_sys  = alert_sys
        self.callback   = callback  # UI refresh callback

    def on_modified(self, event):
        if event.is_directory:
            return
        self._check_file(event.src_path, "modified")

    def on_created(self, event):
        if event.is_directory:
            return
        self._check_file(event.src_path, "created")

    def on_deleted(self, event):
        if event.is_directory:
            return
        filepath = event.src_path
        record = self.store.get(filepath)
        
        if record:
            sensitivity = Sensitivity(record.get("sensitivity", "LOW"))
            
            alert = self.alert_sys.raise_alert(
                AlertLevel.DELETED,
                filepath,
                f"FILE DELETED: {Path(filepath).name}",
            )
            
            # ONLY popup for HIGH files
            if sensitivity == Sensitivity.HIGH:
                _notification_batcher.add_change(
                    filepath, "deleted"
                )
            
            self.store.remove(filepath)
            self.store.save()
            
            if self.callback:
                self.callback(alert)

    def _check_file(self, filepath: str, event_type: str):
        sensitivity = self.classifier.classify(filepath)
        if sensitivity != Sensitivity.HIGH:
            return  # Only handle HIGH in real-time

        new_hash = self.hasher.compute(filepath)
        if new_hash is None:
            return

        record = self.store.get(filepath)
        if record is None:
            # New HIGH file appeared
            self.store.record(filepath, new_hash, sensitivity)
            self.store.save()
            alert = self.alert_sys.raise_alert(
                AlertLevel.NEW,
                filepath,
                f"NEW HIGH-SENSITIVITY file detected: {Path(filepath).name}",
                new_hash=new_hash,
            )
            
            # POPUP notification for new HIGH file
            _notification_batcher.add_change(
                filepath, "created", new_hash=new_hash
            )
            
            if self.callback:
                self.callback(alert)
        else:
            old_hash = record["hash"]
            if old_hash != new_hash:
                self.store.record(filepath, new_hash, sensitivity)
                self.store.save()
                alert = self.alert_sys.raise_alert(
                    AlertLevel.CRITICAL,
                    filepath,
                    f"CRITICAL: HIGH-sensitivity file {event_type}! {Path(filepath).name}",
                    old_hash=old_hash,
                    new_hash=new_hash,
                )
                
                # POPUP notification for modified HIGH file
                _notification_batcher.add_change(
                    filepath, "modified", old_hash=old_hash, new_hash=new_hash
                )
                
                if self.callback:
                    self.callback(alert)


# ──────────────────────────────────────────────────────────
#  Periodic Checker (MEDIUM + LOW)
# ──────────────────────────────────────────────────────────
class PeriodicChecker:
    """
    Runs hash checks on MEDIUM and LOW files at scheduled intervals.
    MEDIUM → every `medium_interval` seconds (default 60 for demo)
    LOW    → every `low_interval` seconds    (default 300 for demo)
    In production: MEDIUM=86400 (daily), LOW=604800 (weekly)
    
    NO POPUPS for MEDIUM/LOW changes — only terminal alerts.
    """

    def __init__(self, store: HashStore, hasher: HashGenerator,
                 classifier: FileClassifier, alert_sys: AlertSystem,
                 medium_interval: int = 60,
                 low_interval: int    = 300,
                 callback=None):
        self.store           = store
        self.hasher          = hasher
        self.classifier      = classifier
        self.alert_sys       = alert_sys
        self.medium_interval = medium_interval
        self.low_interval    = low_interval
        self.callback        = callback
        self._stop_event     = threading.Event()
        self._thread         = None
        self._last_medium    = 0.0
        self._last_low       = 0.0

    def start(self):
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()

    def _run(self):
        while not self._stop_event.is_set():
            now = time.time()
            if now - self._last_medium >= self.medium_interval:
                self._check_tier(Sensitivity.MEDIUM)
                self._last_medium = now
            if now - self._last_low >= self.low_interval:
                self._check_tier(Sensitivity.LOW)
                self._last_low = now
            self._stop_event.wait(timeout=10)

    def _check_tier(self, sensitivity: Sensitivity):
        """
        Check files in a specific sensitivity tier.
        NO POPUPS — only terminal alerts and log files.
        """
        paths = [
            fp for fp in self.store.all_paths()
            if self.store.get(fp) and
               self.store.get(fp).get("sensitivity") == sensitivity.value
        ]
        for filepath in paths:
            if not os.path.exists(filepath):
                self.alert_sys.raise_alert(
                    AlertLevel.DELETED, filepath,
                    f"File no longer exists: {Path(filepath).name}",
                )
                self.store.remove(filepath)
                # NO popup for MEDIUM/LOW deletions
                continue

            new_hash = self.hasher.compute(filepath)
            if new_hash is None:
                continue
            record   = self.store.get(filepath)
            old_hash = record["hash"]

            if old_hash != new_hash:
                level = SENSITIVITY_TO_ALERT[sensitivity]
                self.store.record(filepath, new_hash, sensitivity)
                self.store.save()
                alert = self.alert_sys.raise_alert(
                    level, filepath,
                    f"{sensitivity.value} file changed: {Path(filepath).name}",
                    old_hash=old_hash,
                    new_hash=new_hash,
                )
                # NO popup for MEDIUM/LOW changes — only terminal/log
                if self.callback:
                    self.callback(alert)

    def run_now(self, sensitivity: Sensitivity):
        """Force an immediate check (used by CLI)."""
        self._check_tier(sensitivity)


# ──────────────────────────────────────────────────────────
#  Monitoring Engine  (orchestrator)
# ──────────────────────────────────────────────────────────
class MonitoringEngine:
    """
    Top-level orchestrator.
    Call `initialize()` to build baseline, then `start()` to monitor.
    """

    def __init__(self,
                 target_directory: str,
                 baseline_path: str  = "fim_baseline.json",
                 alert_log_path: str = "fim_alerts.log",
                 medium_interval: int = 60,
                 low_interval: int    = 300,
                 alert_callback=None):

        self.target_dir      = os.path.abspath(target_directory)
        self.alert_callback  = alert_callback

        # Core components
        from fim_core import FileScanner
        self.scanner    = FileScanner()
        self.classifier = FileClassifier()
        self.hasher     = HashGenerator()
        self.store      = HashStore(baseline_path)
        self.alert_sys  = AlertSystem(alert_log_path)

        # Monitoring sub-systems
        self._observer       = None
        self._periodic       = PeriodicChecker(
            self.store, self.hasher, self.classifier, self.alert_sys,
            medium_interval=medium_interval,
            low_interval=low_interval,
            callback=alert_callback,
        )
        self._running = False

    # ── Baseline ──────────────────────────────
    def initialize(self, progress_callback=None) -> dict:
        """
        Scans target dir, classifies all files, records baseline hashes.
        Returns summary dict.
        """
        files = self.scanner.scan(self.target_dir)
        total = len(files)
        stats = {s.value: 0 for s in Sensitivity}
        stats["unreadable"] = 0

        for idx, fp in enumerate(files):
            sensitivity = self.classifier.classify(fp)
            file_hash   = self.hasher.compute(fp)
            if file_hash:
                self.store.record(fp, file_hash, sensitivity)
                stats[sensitivity.value] += 1
            else:
                stats["unreadable"] += 1

            if progress_callback:
                progress_callback(idx + 1, total, fp)

        self.store.save()
        stats["total"] = total
        return stats

    # ── Start / Stop ──────────────────────────
    def start(self):
        if self._running:
            return
        self._running = True

        # Real-time monitoring for HIGH files
        if WATCHDOG_AVAILABLE:
            handler = FIMEventHandler(
                self.store, self.hasher, self.classifier,
                self.alert_sys, callback=self.alert_callback,
            )
            self._observer = Observer()
            self._observer.schedule(handler, self.target_dir, recursive=True)
            self._observer.start()

        # Periodic monitoring for MEDIUM + LOW
        self._periodic.start()

    def stop(self):
        if not self._running:
            return
        self._running = False
        if self._observer:
            self._observer.stop()
            self._observer.join()
        self._periodic.stop()

    # ── Manual check ──────────────────────────
    def check_all_now(self):
        """
        Force immediate check of all tiers (useful for testing).
        This is called when user selects option 2 in the menu.
        Popups ONLY for HIGH files.
        """
        # Collect HIGH changes for batched popup
        high_changes = []
        
        # Check HIGH tier manually if watchdog not available
        if not WATCHDOG_AVAILABLE:
            high_paths = [
                fp for fp in self.store.all_paths()
                if self.store.get(fp) and
                   self.store.get(fp).get("sensitivity") == Sensitivity.HIGH.value
            ]
            
            for filepath in high_paths:
                if not os.path.exists(filepath):
                    _notification_batcher.add_change(filepath, "deleted")
                    continue
                
                new_hash = self.hasher.compute(filepath)
                if new_hash is None:
                    continue
                    
                record = self.store.get(filepath)
                old_hash = record["hash"]
                
                if old_hash != new_hash:
                    self.store.record(filepath, new_hash, Sensitivity.HIGH)
                    self.store.save()
                    self.alert_sys.raise_alert(
                        AlertLevel.CRITICAL, filepath,
                        f"CRITICAL: HIGH-sensitivity file changed! {Path(filepath).name}",
                        old_hash=old_hash, new_hash=new_hash,
                    )
                    _notification_batcher.add_change(
                        filepath, "modified", old_hash=old_hash, new_hash=new_hash
                    )
        
        # Check MEDIUM and LOW (NO popups)
        self._periodic.run_now(Sensitivity.MEDIUM)
        self._periodic.run_now(Sensitivity.LOW)

    def get_statistics(self) -> dict:
        counts = {s.value: 0 for s in Sensitivity}
        for fp in self.store.all_paths():
            rec = self.store.get(fp)
            if rec:
                counts[rec["sensitivity"]] = counts.get(rec["sensitivity"], 0) + 1
        return {
            "directory":     self.target_dir,
            "total_files":   len(self.store),
            "by_sensitivity": counts,
            "alerts_raised": len(self.alert_sys.alerts),
            "alert_summary": self.alert_sys.summary(),
            "watchdog":      WATCHDOG_AVAILABLE,
        }