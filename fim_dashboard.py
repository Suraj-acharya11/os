"""
=============================================================
  Selective File Integrity Monitoring System (SFIMS)
  Interactive CLI Dashboard — fim_dashboard.py
=============================================================
  Provides a rich terminal UI using only stdlib + colorama.
  Run: python fim_dashboard.py
=============================================================
"""

import os
import sys
import time
import threading
import datetime
from pathlib import Path
from collections import deque

# ── Optional color support ────────────────────────────────
try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    # Fallback — no colors
    class _Dummy:
        def __getattr__(self, _):
            return ""
    Fore = Back = Style = _Dummy()
    HAS_COLOR = False

from fim_monitor import MonitoringEngine, WATCHDOG_AVAILABLE
from fim_core import Sensitivity, AlertLevel


# ──────────────────────────────────────────────────────────
#  Color helpers
# ──────────────────────────────────────────────────────────
SENS_COLOR = {
    Sensitivity.HIGH:   Fore.RED    + Style.BRIGHT,
    Sensitivity.MEDIUM: Fore.YELLOW + Style.BRIGHT,
    Sensitivity.LOW:    Fore.GREEN,
}
LEVEL_COLOR = {
    AlertLevel.CRITICAL: Fore.RED    + Style.BRIGHT,
    AlertLevel.WARNING:  Fore.YELLOW + Style.BRIGHT,
    AlertLevel.INFO:     Fore.CYAN,
    AlertLevel.NEW:      Fore.BLUE   + Style.BRIGHT,
    AlertLevel.DELETED:  Fore.MAGENTA+ Style.BRIGHT,
}

def c(text, color):
    return color + str(text) + Style.RESET_ALL


def banner():
    line = "=" * 65
    print(Fore.CYAN + Style.BRIGHT + line)
    print("   SELECTIVE FILE INTEGRITY MONITORING SYSTEM  (SFIMS)")
    print("   College OS Project  |  Python Implementation")
    print(line + Style.RESET_ALL)


def section(title: str):
    print(Fore.CYAN + f"\n{'─'*65}")
    print(f"  {title}")
    print(f"{'─'*65}" + Style.RESET_ALL)


# ──────────────────────────────────────────────────────────
#  Live alert feed (thread-safe queue)
# ──────────────────────────────────────────────────────────
_alert_feed: deque = deque(maxlen=50)
_alert_lock = threading.Lock()


def _on_alert(alert):
    with _alert_lock:
        _alert_feed.appendleft(alert)
    color = LEVEL_COLOR.get(alert.level, "")
    print(c(f"\n[ALERT] {alert}", color))


# ──────────────────────────────────────────────────────────
#  Step 1 — Choose directory
# ──────────────────────────────────────────────────────────
def choose_directory() -> str:
    section("STEP 1 — Select Target Directory")
    default = os.path.abspath("./demo_files")
    print(f"  Default: {default}")
    user = input("  Enter path (or press Enter for default): ").strip()
    return user if user else default


# ──────────────────────────────────────────────────────────
#  Step 2 — Build baseline
# ──────────────────────────────────────────────────────────
def build_baseline(engine: MonitoringEngine):
    section("STEP 2 — Building Baseline")
    print("  Scanning and hashing files…\n")

    progress_data = {"last_pct": -1}

    def progress(done, total, filepath):
        pct = int(done / total * 100) if total else 100
        if pct != progress_data["last_pct"]:
            bar_len = 40
            filled  = int(bar_len * pct / 100)
            bar     = "█" * filled + "░" * (bar_len - filled)
            name    = Path(filepath).name[:30]
            print(f"\r  [{bar}] {pct:3d}%  {name:<30}", end="", flush=True)
            progress_data["last_pct"] = pct

    stats = engine.initialize(progress_callback=progress)
    print()  # newline after progress bar

    print(f"\n  {c('✔ Baseline complete', Fore.GREEN + Style.BRIGHT)}")
    print(f"\n  {'Total files scanned':<28}: {stats['total']}")
    for s in Sensitivity:
        color = SENS_COLOR[s]
        print(f"  {c(f'{s.value:<28}', color)}: {stats[s.value]}")
    print(f"  {'Unreadable':<28}: {stats['unreadable']}")

    return stats


# ──────────────────────────────────────────────────────────
#  Main monitoring loop
# ──────────────────────────────────────────────────────────
def monitoring_loop(engine: MonitoringEngine):
    section("STEP 3 — Monitoring Active")

    mode_str = (
        c("Real-time (watchdog)", Fore.GREEN + Style.BRIGHT)
        if WATCHDOG_AVAILABLE
        else c("Polling mode (watchdog not installed)", Fore.YELLOW)
    )
    print(f"  HIGH sensitivity  → {mode_str}")
    print(f"                      {c('↳ Popups enabled for HIGH files only', Fore.RED + Style.BRIGHT)}")
    print(f"  MEDIUM sensitivity→ {c('Periodic check every 60 s', Fore.YELLOW)}")
    print(f"                      {c('↳ Terminal alerts only (no popups)', Fore.YELLOW)}")
    print(f"  LOW sensitivity   → {c('Periodic check every 300 s', Fore.GREEN)}")
    print(f"                      {c('↳ Terminal alerts only (no popups)', Fore.GREEN)}")

    print(f"\n  {c('Commands:', Fore.CYAN + Style.BRIGHT)}")
    print("    [s] Show statistics    [c] Check all now (popups for HIGH only)")
    print("    [a] Show alerts        [r] Re-scan directory")
    print("    [q] Quit\n")

    engine.start()
    print(c("  ◉ Monitoring started. Watching for changes…", Fore.GREEN + Style.BRIGHT))
    print(c("  ◉ Popups will appear ONLY when HIGH files change", Fore.RED + Style.BRIGHT))

    try:
        while True:
            cmd = _get_input_nonblocking(timeout=2)
            if cmd is None:
                continue
            cmd = cmd.strip().lower()

            if cmd == "q":
                break
            elif cmd == "s":
                show_statistics(engine)
            elif cmd == "c":
                print(c("  ↻ Forcing immediate check on all tiers…", Fore.CYAN))
                print(c("  ℹ Note: Popups will appear only for HIGH file changes", Fore.YELLOW))
                engine.check_all_now()
                print(c("  ✔ Check complete.", Fore.GREEN))
            elif cmd == "a":
                show_alerts(engine)
            elif cmd == "r":
                print(c("  ↻ Re-scanning directory…", Fore.CYAN))
                engine.stop()
                build_baseline(engine)
                engine.start()
                print(c("  ✔ Re-scan complete. Monitoring resumed.", Fore.GREEN))
            else:
                print(c("  Unknown command. Use s / c / a / r / q", Fore.YELLOW))
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        print(c("\n  ◉ Monitoring stopped.", Fore.YELLOW))


def show_statistics(engine: MonitoringEngine):
    stats = engine.get_statistics()
    section("STATISTICS")
    print(f"  Directory    : {stats['directory']}")
    print(f"  Total tracked: {stats['total_files']}")
    for s in Sensitivity:
        color = SENS_COLOR[Sensitivity(s)]
        popup_note = " (popup alerts)" if s == "HIGH" else " (terminal only)"
        print(f"  {c(f'{s:<8}', color)}: {stats['by_sensitivity'].get(s, 0)} files{popup_note}")
    print(f"\n  Alerts raised this session: {stats['alerts_raised']}")
    for lvl, cnt in stats["alert_summary"].items():
        if cnt:
            color = LEVEL_COLOR.get(AlertLevel(lvl), "")
            print(f"    {c(f'{lvl:<10}', color)}: {cnt}")
    print(f"  Watchdog     : {'Available ✔' if stats['watchdog'] else 'Not installed'}")


def show_alerts(engine: MonitoringEngine):
    section("RECENT ALERTS")
    with _alert_lock:
        alerts = list(_alert_feed)[:20]
    if not alerts:
        print(c("  No alerts yet.", Fore.GREEN))
        return
    for a in alerts:
        color = LEVEL_COLOR.get(a.level, "")
        popup_marker = " 🔔" if a.level == AlertLevel.CRITICAL else ""
        print(c(f"  [{a.timestamp[:19]}] [{a.level.value:<8}]{popup_marker} {a.message}", color))
        print(f"    {Path(a.filepath).name}")


# ──────────────────────────────────────────────────────────
#  Non-blocking input helper
# ──────────────────────────────────────────────────────────
_input_queue: deque = deque()

def _input_reader():
    """Background thread: puts stdin lines into queue."""
    while True:
        try:
            line = input()
            _input_queue.append(line)
        except EOFError:
            break

def _get_input_nonblocking(timeout: float = 1.0) -> str | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _input_queue:
            return _input_queue.popleft()
        time.sleep(0.1)
    return None


# ──────────────────────────────────────────────────────────
#  Demo file setup
# ──────────────────────────────────────────────────────────
def create_demo_files(directory: str):
    """Creates a small directory of demo files for testing."""
    os.makedirs(directory, exist_ok=True)
    files = {
        "config.env":          "DB_PASSWORD=secret123\nAPI_KEY=abc\n",
        "database.db":         b"\x53\x51\x4c\x69\x74\x65",   # binary
        "app.py":              "# Main application\nprint('Hello')\n",
        "index.html":          "<html><body>Hello</body></html>\n",
        "README.md":           "# Project README\n",
        "notes.txt":           "Meeting notes: discuss FIM system\n",
        "temp_cache.tmp":      "temporary data\n",
        "build_output.pyc":    "compiled bytecode placeholder\n",
        "report.pdf":          "PDF placeholder content\n",
        "data.csv":            "id,name,value\n1,alpha,100\n2,beta,200\n",
    }
    # Sub-directory simulating /etc
    os.makedirs(os.path.join(directory, "etc"), exist_ok=True)
    files_etc = {
        "etc/hosts":           "127.0.0.1 localhost\n",
        "etc/nginx.conf":      "server { listen 80; }\n",
    }
    all_files = {**files, **files_etc}
    for name, content in all_files.items():
        fp = os.path.join(directory, name)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(fp, mode) as f:
            f.write(content)
    print(c(f"  ✔ Demo files created in: {directory}", Fore.GREEN))
    return directory


# ──────────────────────────────────────────────────────────
#  Entry Point
# ──────────────────────────────────────────────────────────
def main():
    banner()

    # Ask user about demo files
    section("SETUP")
    use_demo = input("  Create demo test files? [Y/n]: ").strip().lower()
    if use_demo != "n":
        demo_dir = os.path.abspath("./demo_files")
        target   = create_demo_files(demo_dir)
    else:
        target = choose_directory()

    if not os.path.isdir(target):
        print(c(f"  ERROR: Directory not found: {target}", Fore.RED))
        sys.exit(1)

    engine = MonitoringEngine(
        target_directory  = target,
        baseline_path     = "fim_baseline.json",
        alert_log_path    = "fim_alerts.log",
        medium_interval   = 60,
        low_interval      = 300,
        alert_callback    = _on_alert,
    )

    # Start stdin reader thread
    t = threading.Thread(target=_input_reader, daemon=True)
    t.start()

    build_baseline(engine)
    monitoring_loop(engine)

    print(c("\n  Alerts saved to: fim_alerts.log", Fore.CYAN))
    print(c("  Baseline saved to: fim_baseline.json", Fore.CYAN))
    print(c("  Goodbye!\n", Fore.CYAN + Style.BRIGHT))


if __name__ == "__main__":
    main()