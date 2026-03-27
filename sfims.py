"""
=============================================================
  Selective File Integrity Monitoring System (SFIMS)
  Main Entry Point — sfims.py
=============================================================

  FEATURES:
  1. Classifies files as HIGH / MEDIUM / LOW automatically
  2. SHA-256 hash fingerprinting (content integrity)
  3. Multi-attribute checking (size, timestamp, permissions, owner)
  4. Real-time popup notification for HIGH file changes
  5. Custom HIGH file selection — you choose which files are HIGH

  HOW TO RUN:
    python sfims.py                      # interactive menu
    python sfims.py --scan D:\myproject  # scan a folder directly
    python sfims.py --check              # check for changes
    python sfims.py --report             # show last report
=============================================================
"""

import os, sys, time, json, argparse, datetime, platform

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fim_core    import (FileScanner, FileClassifier, HashGenerator,
                          HashStore, Sensitivity, MultiAttributeChecker)
from fim_monitor import MonitoringEngine
from fim_notify  import show_popup

# ── Colors ───────────────────────────────────────────────
RED = "\033[91m"; YEL = "\033[93m"; GRN = "\033[92m"
CYA = "\033[96m"; BLD = "\033[1m";  RST = "\033[0m"; MAG = "\033[95m"

def red(t):  return f"{RED}{t}{RST}"
def yel(t):  return f"{YEL}{t}{RST}"
def grn(t):  return f"{GRN}{t}{RST}"
def cya(t):  return f"{CYA}{t}{RST}"
def bld(t):  return f"{BLD}{t}{RST}"
def mag(t):  return f"{MAG}{t}{RST}"
def line(c="=", n=60): print(cya(c * n))
def hdr(title):
    line()
    print(cya(bld(f"  {title}")))
    line()

# ── Storage paths (always OUTSIDE any watched folder) ────
SFIMS_DIR        = os.path.join(os.path.expanduser("~"), ".sfims")
BASELINE_FILE    = os.path.join(SFIMS_DIR, "baseline.json")
ALERT_LOG        = os.path.join(SFIMS_DIR, "alerts.log")
REPORT_FILE      = os.path.join(SFIMS_DIR, "report.txt")
CONFIG_FILE      = os.path.join(SFIMS_DIR, "config.json")
CUSTOM_HIGH_FILE = os.path.join(SFIMS_DIR, "custom_high.json")

os.makedirs(SFIMS_DIR, exist_ok=True)


# ─────────────────────────────────────────────────────────
#  Config helpers
# ─────────────────────────────────────────────────────────
def save_config(directory):
    with open(CONFIG_FILE, "w") as f:
        json.dump({"target_directory": directory,
                   "configured_at": datetime.datetime.now().isoformat()}, f, indent=2)

def load_config():
    if not os.path.exists(CONFIG_FILE):
        return None
    try:
        with open(CONFIG_FILE) as f:
            return json.load(f).get("target_directory")
    except Exception:
        return None


# ─────────────────────────────────────────────────────────
#  Feature 3 — Custom HIGH file list
# ─────────────────────────────────────────────────────────
def load_custom_high():
    if not os.path.exists(CUSTOM_HIGH_FILE):
        return []
    try:
        with open(CUSTOM_HIGH_FILE) as f:
            return json.load(f).get("custom_high", [])
    except Exception:
        return []

def save_custom_high(paths):
    with open(CUSTOM_HIGH_FILE, "w") as f:
        json.dump({"custom_high": paths,
                   "updated_at": datetime.datetime.now().isoformat()}, f, indent=2)

def is_custom_high(filepath):
    custom = load_custom_high()
    abs_fp = os.path.abspath(filepath)
    return any(os.path.abspath(p) == abs_fp for p in custom)


# ─────────────────────────────────────────────────────────
#  Smart classifier — respects user-defined HIGH files
# ─────────────────────────────────────────────────────────
class SmartClassifier(FileClassifier):
    def classify(self, filepath):
        if is_custom_high(filepath):
            return Sensitivity.HIGH
        return super().classify(filepath)


# ─────────────────────────────────────────────────────────
#  Feature 1 — Popup alert callback
# ─────────────────────────────────────────────────────────
def on_alert_with_popup(alert):
    level = alert.level.value
    fname = os.path.basename(alert.filepath)
    color = red if level == "CRITICAL" else yel if level == "WARNING" else mag if level == "NEW" else grn
    print(f"\n  {color(f'[{level}]')}  {alert.message}")

    if level in ("CRITICAL", "NEW", "DELETED"):
        if level == "CRITICAL":
            msg = f"File: {alert.filepath}\nBefore: {alert.old_hash[:20]}...\nAfter : {alert.new_hash[:20]}..."
        elif level == "NEW":
            msg = f"New file appeared!\nFile: {alert.filepath}"
        else:
            msg = f"File was deleted!\nFile: {alert.filepath}"
        show_popup(title=f"SFIMS {level}: {fname}", message=msg, level=level)


# ─────────────────────────────────────────────────────────
#  Ask which directory to monitor
# ─────────────────────────────────────────────────────────
def ask_for_directory():
    hdr("WHICH FOLDER DO YOU WANT TO MONITOR?")
    saved = load_config()
    if saved:
        print(f"\n  Last monitored : {yel(saved)}")
        if input("  Use same folder? [Y/n]: ").strip().lower() != "n":
            return saved
    print(f"\n  Examples:")
    print(f"    Windows : {cya('C:\\Users\\suraj\\myproject')}")
    print(f"    Current : {cya(os.getcwd())}")
    print()
    while True:
        path = input("  Enter folder path: ").strip().strip('"').strip("'")
        if not path:
            path = os.getcwd()
        if os.path.isdir(path):
            save_config(path)
            return os.path.abspath(path)
        print(red(f"  Folder not found: {path}. Try again.\n"))


# ─────────────────────────────────────────────────────────
#  Scan and show classifications
# ─────────────────────────────────────────────────────────
def scan_and_show(directory):
    hdr("SCANNING FOLDER — CLASSIFYING FILES")
    print(f"\n  Folder : {yel(directory)}\n")

    files      = FileScanner().scan(directory)
    classifier = SmartClassifier()

    if not files:
        print(red("  No files found."))
        return []

    counts = {s: [] for s in Sensitivity}
    for fp in files:
        counts[classifier.classify(fp)].append(fp)

    print(f"  {'SENSITIVITY':<10}  {'COUNT':<8}  MONITORING METHOD")
    print(f"  {'-'*56}")
    print(f"  {red('HIGH'):<20}  {len(counts[Sensitivity.HIGH]):<8}  Popup + real-time watch")
    print(f"  {yel('MEDIUM'):<20}  {len(counts[Sensitivity.MEDIUM]):<8}  Checked every 60 seconds")
    print(f"  {grn('LOW'):<20}  {len(counts[Sensitivity.LOW]):<8}  Checked weekly")
    print(f"  {'─'*56}")
    print(f"  {'TOTAL':<10}  {len(files)}")

    custom_abs = [os.path.abspath(p) for p in load_custom_high()]

    for sens, color_fn, label in [
        (Sensitivity.HIGH,   red, "HIGH — real-time + popup:"),
        (Sensitivity.MEDIUM, yel, "MEDIUM — every 60 seconds:"),
        (Sensitivity.LOW,    grn, "LOW — weekly:"),
    ]:
        if counts[sens]:
            print(f"\n  {color_fn(label)}")
            for fp in counts[sens][:15]:
                rel = os.path.relpath(fp, directory)
                tag = f" {mag('[★ custom HIGH]')}" if os.path.abspath(fp) in custom_abs else ""
                print(f"    {rel}{tag}")
            if len(counts[sens]) > 15:
                print(f"    ... and {len(counts[sens]) - 15} more")
    return files


# ─────────────────────────────────────────────────────────
#  Build baseline
# ─────────────────────────────────────────────────────────
def build_baseline(directory):
    hdr("BUILDING BASELINE — MULTI-ATTRIBUTE FINGERPRINTING")
    print(f"\n  Recording for each file:")
    print(f"    {grn('✔')} SHA-256 hash      (content fingerprint)")
    print(f"    {grn('✔')} File size")
    print(f"    {grn('✔')} Last modified timestamp")
    print(f"    {grn('✔')} Permissions       (read/write/execute)")
    print(f"    {grn('✔')} Owner UID")
    print(f"\n  Saving baseline to: {cya(BASELINE_FILE)}\n")

    engine            = MonitoringEngine(
        target_directory = directory,
        baseline_path    = BASELINE_FILE,
        alert_log_path   = ALERT_LOG,
        medium_interval  = 60,
        low_interval     = 604800,
        alert_callback   = on_alert_with_popup,
    )
    engine.classifier = SmartClassifier()

    state = {"last": -1}
    def progress(done, total, fp):
        pct = int(done / total * 100) if total else 100
        if pct != state["last"]:
            bar = "█" * (pct // 5) + "░" * (20 - pct // 5)
            print(f"\r  [{bar}] {pct:3d}%  {os.path.basename(fp):<28}", end="", flush=True)
            state["last"] = pct

    stats = engine.initialize(progress_callback=progress)
    print()
    print(f"\n  {grn(bld('✔ Baseline complete!'))}")
    print(f"    {red('HIGH'):<22}: {stats['HIGH']}")
    print(f"    {yel('MEDIUM'):<22}: {stats['MEDIUM']}")
    print(f"    {grn('LOW'):<22}: {stats['LOW']}")
    print(f"    Total             : {stats['total']}")


# ─────────────────────────────────────────────────────────
#  Feature 2 — Multi-attribute check for changes
# ─────────────────────────────────────────────────────────
def check_for_changes(directory):
    hdr("CHECKING FOR CHANGES — MULTI-ATTRIBUTE SCAN")

    if not os.path.exists(BASELINE_FILE):
        print(red("  No baseline found. Run option [1] first."))
        return

    print(f"\n  Folder   : {yel(directory)}")
    print(f"  Checking : hash · size · timestamp · permissions · owner\n")

    store   = HashStore(BASELINE_FILE)
    checker = MultiAttributeChecker()
    files   = FileScanner().scan(directory)

    current_abs  = {os.path.abspath(f) for f in files}
    baseline_abs = {os.path.abspath(f) for f in store.all_paths()}

    all_changes  = []
    new_files    = []
    deleted_files= list(baseline_abs - current_abs)

    for fp in current_abs:
        record = store.get(fp)
        if record is None:
            new_files.append(fp)
            continue
        changes = checker.check(fp, record)
        if changes:
            all_changes.append((fp, changes, record.get("sensitivity", "MEDIUM")))

    # ── Report ────────────────────────────────────────────
    if not all_changes and not new_files and not deleted_files:
        print(grn(bld("  ✔  No changes detected. All attributes match baseline.")))
        return

    total = len(all_changes) + len(new_files) + len(deleted_files)
    print(red(bld(f"  ⚠  {total} issue(s) detected!\n")))

    for fp, changes, sensitivity in all_changes:
        rel   = os.path.relpath(fp, directory)
        level = "CRITICAL" if sensitivity == "HIGH" else "WARNING"
        color = red if level == "CRITICAL" else yel
        print(f"  {color(f'[{level}]')}  {rel}")
        for ch in changes:
            sc = red if ch["severity"] == "HIGH" else yel if ch["severity"] == "MEDIUM" else grn
            print(f"          {sc('►')} {ch['attribute']:<22} {ch['before']}  →  {ch['after']}")
        if level == "CRITICAL":
            show_popup(
                title   = f"CRITICAL: {os.path.basename(fp)} changed!",
                message = f"Changed: {', '.join(c['attribute'] for c in changes)}\nFile: {fp}",
                level   = "CRITICAL"
            )
        print()

    for fp in new_files:
        rel = os.path.relpath(fp, directory)
        print(f"  {mag('[NEW]')}      {rel}")
        show_popup(title=f"NEW FILE: {os.path.basename(fp)}",
                   message=f"New file appeared!\nFile: {fp}", level="NEW")

    for fp in deleted_files:
        print(f"  {red('[DELETED]')}  {fp}")
        show_popup(title=f"DELETED: {os.path.basename(fp)}",
                   message=f"Monitored file was deleted!\nFile: {fp}", level="DELETED")

    write_report(all_changes, new_files, deleted_files, directory)
    print(f"\n  Report saved → {cya(REPORT_FILE)}")


# ─────────────────────────────────────────────────────────
#  Feature 3 — Manage custom HIGH files
# ─────────────────────────────────────────────────────────
def manage_custom_high(directory):
    hdr("MARK FILES AS HIGH SENSITIVITY")
    print(f"""
  Any file you mark as HIGH gets:
    {red('►')} Real-time monitoring  (detected instantly)
    {red('►')} Desktop popup alert   (notification window)
    {red('►')} CRITICAL alert level  (highest priority)
""")
    current_custom = load_custom_high()
    current_abs    = [os.path.abspath(p) for p in current_custom]

    if current_custom:
        print(f"  {bld('Currently custom HIGH:')}")
        for i, p in enumerate(current_custom, 1):
            rel = os.path.relpath(p, directory) if os.path.exists(p) else p
            print(f"    [{i}] {mag(rel)}")
        print()

    print(f"  [A] Add files to HIGH")
    print(f"  [R] Remove files from HIGH")
    print(f"  [C] Clear all custom HIGH")
    print(f"  [B] Back")
    print()
    choice = input("  Enter [A/R/C/B]: ").strip().upper()

    if choice == "A":
        files      = FileScanner().scan(directory)
        classifier = FileClassifier()
        print(f"\n  {'#':<5} {'CURRENT':<10} FILE")
        print(f"  {'-'*55}")
        for i, fp in enumerate(files[:50], 1):
            rel  = os.path.relpath(fp, directory)
            sens = classifier.classify(fp)
            tag  = red("[HIGH]") if sens == Sensitivity.HIGH else yel("[MED] ") if sens == Sensitivity.MEDIUM else grn("[LOW] ")
            mark = mag(" ★") if os.path.abspath(fp) in current_abs else ""
            print(f"  [{i:>2}] {tag}  {rel}{mark}")
        if len(files) > 50:
            print(f"  ... and {len(files)-50} more files")

        print()
        raw = input("  Enter number(s) to mark as HIGH (e.g. 2 5 8): ").strip()
        added = []
        for part in raw.split():
            try:
                idx = int(part) - 1
                if 0 <= idx < len(files):
                    abs_fp = os.path.abspath(files[idx])
                    if abs_fp not in current_abs:
                        current_custom.append(abs_fp)
                        current_abs.append(abs_fp)
                        added.append(files[idx])
            except ValueError:
                pass

        if added:
            save_custom_high(current_custom)
            print()
            for fp in added:
                print(f"  {grn('✔')} {red('[HIGH]')} {os.path.relpath(fp, directory)}")
            print(grn(f"\n  ✔ {len(added)} file(s) marked as HIGH."))
            print(yel("  Run option [1] again to rebuild baseline with new settings."))
        else:
            print(yel("  No files selected."))

    elif choice == "R":
        if not current_custom:
            print(yel("  No custom HIGH files to remove."))
            return
        for i, p in enumerate(current_custom, 1):
            rel = os.path.relpath(p, directory) if os.path.exists(p) else p
            print(f"  [{i}] {rel}")
        raw = input("\n  Enter number(s) to remove: ").strip()
        to_remove = set()
        for part in raw.split():
            try:
                idx = int(part) - 1
                if 0 <= idx < len(current_custom):
                    to_remove.add(idx)
            except ValueError:
                pass
        new_list = [p for i, p in enumerate(current_custom) if i not in to_remove]
        save_custom_high(new_list)
        print(grn(f"  ✔ {len(to_remove)} file(s) removed from custom HIGH."))

    elif choice == "C":
        if input("  Clear ALL custom HIGH files? [y/N]: ").strip().lower() == "y":
            save_custom_high([])
            print(grn("  ✔ Cleared."))


# ─────────────────────────────────────────────────────────
#  Write report file
# ─────────────────────────────────────────────────────────
def write_report(all_changes, new_files, deleted_files, directory):
    lines = ["=" * 60,
             "  SFIMS — MULTI-ATTRIBUTE INTEGRITY REPORT",
             f"  Generated : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
             f"  Directory : {directory}",
             "=" * 60, "",
             f"Total issues: {len(all_changes)+len(new_files)+len(deleted_files)}", ""]

    if all_changes:
        lines += ["CHANGED FILES:", "-" * 40]
        for fp, changes, sens in all_changes:
            try:    rel = os.path.relpath(fp, directory)
            except: rel = fp
            level = "CRITICAL" if sens == "HIGH" else "WARNING"
            lines.append(f"[{level}] {rel}")
            for ch in changes:
                lines.append(f"   {ch['attribute']:<22}: {ch['before']}  →  {ch['after']}")
            lines.append("")

    if new_files:
        lines += ["NEW FILES:", "-" * 40]
        for fp in new_files:
            try:    rel = os.path.relpath(fp, directory)
            except: rel = fp
            lines.append(f"[NEW] {rel}")
        lines.append("")

    if deleted_files:
        lines += ["DELETED FILES:", "-" * 40]
        for fp in deleted_files:
            lines.append(f"[DELETED] {fp}")
        lines.append("")

    lines.append("=" * 60)
    with open(REPORT_FILE, "w") as f:
        f.write("\n".join(lines))


def show_report():
    if not os.path.exists(REPORT_FILE):
        print(yel("  No report yet. Run option [2] first."))
        return
    print()
    with open(REPORT_FILE) as f:
        print(f.read())


# ─────────────────────────────────────────────────────────
#  Interactive menu
# ─────────────────────────────────────────────────────────
def interactive_menu():
    hdr("SELECTIVE FILE INTEGRITY MONITORING SYSTEM")
    print(f"""
  {bld('What this project does:')}
  ─────────────────────────────────────────────────
  Monitors a folder. Classifies every file:

    {red('HIGH')}   → .env .key .db .conf .yml  → popup + real-time
    {yel('MEDIUM')} → .py .html .js .csv .pdf   → checked every 60s
    {grn('LOW')}    → .tmp .pyc .log .cache     → checked weekly

  Checks: hash · size · timestamp · permissions · owner
  ─────────────────────────────────────────────────
""")

    saved = load_config()
    if saved:
        print(f"  Monitoring : {yel(saved)}")
        custom = load_custom_high()
        if custom:
            print(f"  Custom HIGH: {mag(str(len(custom)) + ' file(s) manually set')}")
    else:
        print(f"  {yel('No folder configured yet.')}")

    print(f"""
  {bld('Options:')}
  [1] Choose folder & build baseline    ← start here first time
  [2] Check for changes now             ← multi-attribute scan
  [3] Show last report
  [4] Change monitored folder
  [5] Mark specific files as HIGH       ← you choose which files
  [6] Exit
""")

    choice = input("  Enter choice [1-6]: ").strip()

    if choice == "1":
        d = ask_for_directory()
        scan_and_show(d)
        if input("\n  Build baseline? [Y/n]: ").strip().lower() != "n":
            build_baseline(d)

    elif choice == "2":
        d = saved or ask_for_directory()
        check_for_changes(d)

    elif choice == "3":
        show_report()

    elif choice == "4":
        d = ask_for_directory()
        scan_and_show(d)
        if input("\n  Build new baseline? [Y/n]: ").strip().lower() != "n":
            build_baseline(d)

    elif choice == "5":
        d = saved or ask_for_directory()
        manage_custom_high(d)

    elif choice == "6":
        print(grn("  Goodbye!"))
        return

    else:
        print(yel("  Invalid choice."))

    if input("\n  Return to menu? [Y/n]: ").strip().lower() != "n":
        interactive_menu()


# ─────────────────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SFIMS")
    parser.add_argument("--scan",   metavar="DIR")
    parser.add_argument("--check",  action="store_true")
    parser.add_argument("--report", action="store_true")
    args = parser.parse_args()

    if args.scan:
        if not os.path.isdir(args.scan):
            print(red(f"Folder not found: {args.scan}")); sys.exit(1)
        save_config(args.scan)
        scan_and_show(args.scan)
        build_baseline(args.scan)
    elif args.check:
        d = load_config()
        if not d: print(red("No folder. Run --scan first.")); sys.exit(1)
        check_for_changes(d)
    elif args.report:
        show_report()
    else:
        interactive_menu()