"""
=============================================================
  SFIMS — Popup Notification System
  fim_notify.py
=============================================================
  Sends instant desktop popup alerts when HIGH files change.
  Works on Windows, Linux, and Mac automatically.
=============================================================
"""

import os
import sys
import threading
import platform

PLATFORM = platform.system()  # 'Windows', 'Linux', 'Darwin'


# ─────────────────────────────────────────────────────────
#  Try importing GUI libraries (all built into Python)
# ─────────────────────────────────────────────────────────
TKINTER_AVAILABLE = False
try:
    import tkinter as tk
    from tkinter import messagebox
    TKINTER_AVAILABLE = True
except ImportError:
    pass


# ─────────────────────────────────────────────────────────
#  Main Popup Function
# ─────────────────────────────────────────────────────────
def show_popup(title: str, message: str, level: str = "CRITICAL"):
    """
    Shows a desktop popup notification.
    Runs in a separate thread so it doesn't block monitoring.

    level:
      CRITICAL → red  popup  (HIGH file changed)
      WARNING  → yellow popup (MEDIUM file changed)
      NEW      → blue popup  (new file appeared)
      DELETED  → orange popup (file deleted)
    """
    def _show():
        if TKINTER_AVAILABLE:
            _tkinter_popup(title, message, level)
        elif PLATFORM == "Windows":
            _windows_toast(title, message)
        elif PLATFORM == "Linux":
            _linux_notify(title, message)
        elif PLATFORM == "Darwin":
            _mac_notify(title, message)
        else:
            # Fallback — just print to terminal
            print(f"\n🔔 ALERT [{level}]: {title}\n   {message}\n")

    # Run in background thread so monitoring is not blocked
    t = threading.Thread(target=_show, daemon=True)
    t.start()


# ─────────────────────────────────────────────────────────
#  Method 1 — Tkinter Popup (works on all platforms)
# ─────────────────────────────────────────────────────────
def _tkinter_popup(title: str, message: str, level: str):
    """
    Creates a styled popup window using Python's built-in tkinter.
    No external libraries needed.
    """
    try:
        root = tk.Tk()
        root.withdraw()  # hide the main blank window

        # Color scheme based on level
        colors = {
            "CRITICAL": {"bg": "#FF3B30", "fg": "white", "icon": "🔴"},
            "WARNING":  {"bg": "#FF9500", "fg": "white", "icon": "🟡"},
            "NEW":      {"bg": "#007AFF", "fg": "white", "icon": "🔵"},
            "DELETED":  {"bg": "#8E44AD", "fg": "white", "icon": "🟣"},
            "INFO":     {"bg": "#34C759", "fg": "white", "icon": "🟢"},
        }
        c = colors.get(level, colors["INFO"])

        # Build the popup window
        popup = tk.Toplevel(root)
        popup.title("SFIMS Security Alert")
        popup.geometry("480x280")
        popup.resizable(False, False)
        popup.configure(bg=c["bg"])

        # Always on top so it's visible
        popup.attributes("-topmost", True)

        # Center on screen
        popup.update_idletasks()
        x = (popup.winfo_screenwidth()  // 2) - 240
        y = (popup.winfo_screenheight() // 2) - 140
        popup.geometry(f"480x280+{x}+{y}")

        # Icon + Level label
        tk.Label(
            popup,
            text=f"{c['icon']}  {level} ALERT",
            bg=c["bg"], fg=c["fg"],
            font=("Arial", 14, "bold"),
            pady=10
        ).pack(fill="x")

        # Divider line
        tk.Frame(popup, bg="white", height=1).pack(fill="x")

        # Title
        tk.Label(
            popup,
            text=title,
            bg=c["bg"], fg=c["fg"],
            font=("Arial", 11, "bold"),
            wraplength=440,
            pady=8
        ).pack(fill="x", padx=10)

        # Message (with scrollbar for long messages)
        message_frame = tk.Frame(popup, bg=c["bg"])
        message_frame.pack(fill="both", expand=True, padx=10, pady=5)
        
        message_text = tk.Text(
            message_frame,
            bg=c["bg"], fg=c["fg"],
            font=("Courier", 9),
            wrap="word",
            height=8,
            relief="flat",
            highlightthickness=0
        )
        message_text.pack(side="left", fill="both", expand=True)
        message_text.insert("1.0", message)
        message_text.config(state="disabled")  # Read-only

        # Dismiss button
        tk.Button(
            popup,
            text="  DISMISS  ",
            command=lambda: (popup.destroy(), root.destroy()),
            bg="white",
            fg=c["bg"],
            font=("Arial", 10, "bold"),
            relief="flat",
            cursor="hand2",
            pady=4
        ).pack(pady=10)

        # Auto-close after 15 seconds
        popup.after(15000, lambda: (popup.destroy(), root.destroy()))

        root.mainloop()

    except Exception as e:
        # If tkinter fails for any reason, fall back to terminal
        print(f"\n🔔 [{level}] {title}: {message}")


# ─────────────────────────────────────────────────────────
#  Method 2 — Windows Toast (fallback if no tkinter)
# ─────────────────────────────────────────────────────────
def _windows_toast(title: str, message: str):
    """Uses Windows built-in PowerShell toast notification."""
    try:
        script = f"""
Add-Type -AssemblyName System.Windows.Forms
$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = [System.Drawing.SystemIcons]::Warning
$notify.Visible = $true
$notify.ShowBalloonTip(8000, '{title}', '{message}', [System.Windows.Forms.ToolTipIcon]::Warning)
Start-Sleep -s 9
$notify.Dispose()
"""
        import subprocess
        subprocess.Popen(
            ["powershell", "-WindowStyle", "Hidden", "-Command", script],
            creationflags=0x08000000  # CREATE_NO_WINDOW
        )
    except Exception:
        print(f"\n🔔 ALERT: {title}\n   {message}")


# ─────────────────────────────────────────────────────────
#  Method 3 — Linux notify-send (fallback)
# ─────────────────────────────────────────────────────────
def _linux_notify(title: str, message: str):
    """Uses Linux notify-send command."""
    try:
        import subprocess
        subprocess.Popen(["notify-send", "-u", "critical", title, message])
    except Exception:
        print(f"\n🔔 ALERT: {title}\n   {message}")


# ─────────────────────────────────────────────────────────
#  Method 4 — Mac osascript (fallback)
# ─────────────────────────────────────────────────────────
def _mac_notify(title: str, message: str):
    """Uses macOS osascript for notifications."""
    try:
        import subprocess
        script = f'display notification "{message}" with title "{title}"'
        subprocess.Popen(["osascript", "-e", script])
    except Exception:
        print(f"\n🔔 ALERT: {title}\n   {message}")


# ─────────────────────────────────────────────────────────
#  Test — run this file directly to test popup
# ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("Testing popup notification...")
    show_popup(
        title="CRITICAL: .env file was modified!",
        message="File: D:\\myproject\\.env\nBefore: a3f92b1c...\nAfter : 7d4e10f2...",
        level="CRITICAL"
    )
    import time
    time.sleep(12)
    print("Done.")