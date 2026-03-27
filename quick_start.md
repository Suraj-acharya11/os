# 🚀 Quick Start Guide - SFIMS with Popup Notifications

## Step 1: Install Dependencies (Optional)
```bash
pip install watchdog colorama
```
*Note: tkinter is usually included with Python*

---

## Step 2: Run the Dashboard
```bash
python fim_dashboard.py
```

---

## Step 3: Choose Demo Files
```
Create demo test files? [Y/n]: Y
```
Press Enter to use demo files (recommended for first run)

---

## Step 4: Wait for Monitoring to Start
You'll see:
```
═══════════════════════════════════════════════════════════
  STEP 3 — Monitoring Active
───────────────────────────────────────────────────────────
  HIGH sensitivity  → Real-time (watchdog)
                      ↳ Popups enabled for HIGH files only
  MEDIUM sensitivity→ Periodic check every 60 s
                      ↳ Terminal alerts only (no popups)
  LOW sensitivity   → Periodic check every 300 s
                      ↳ Terminal alerts only (no popups)

  Commands:
    [s] Show statistics    [c] Check all now (popups for HIGH only)
    [a] Show alerts        [r] Re-scan directory
    [q] Quit

  ◉ Monitoring started. Watching for changes…
  ◉ Popups will appear ONLY when HIGH files change
```

---

## Step 5: Test the Popup System

### Option A: Modify a HIGH file automatically
1. Open another terminal
2. Run: `echo "NEW_PASSWORD=test123" >> demo_files/config.env`
3. Watch a popup appear! 🔔

### Option B: Use manual check
1. Edit `demo_files/config.env` in any text editor
2. Save the file
3. Press `c` in the dashboard
4. Watch a popup appear! 🔔

### Option C: Edit MEDIUM file (no popup)
1. Edit `demo_files/app.py`
2. Save the file
3. NO popup - only terminal alert ✅

---

## Step 6: Test Batch Popups

Modify multiple HIGH files quickly:
```bash
# In another terminal
echo "change1" >> demo_files/config.env
echo "change2" >> demo_files/database.db
touch demo_files/new_secret.key
```

Wait 2 seconds → **ONE consolidated popup appears** showing all 3 changes!

---

## 🎯 What Triggers Popups?

### ✅ Popup Will Appear For:
- `.env` files (config.env, .env, production.env)
- `.db` files (database.db, users.sqlite)
- `.conf` files (nginx.conf, app.conf)
- `.pem`, `.key`, `.crt` files (SSL certificates)
- Files in `/etc/` directory
- Files in `/.ssh/` directory
- `.exe`, `.dll`, `.so` (executable files)

### ❌ NO Popup For:
- `.py` files (Python source code) → Terminal only
- `.js`, `.html`, `.css` files → Terminal only
- `.pdf`, `.docx`, `.csv` files → Terminal only
- `.tmp`, `.cache`, `.pyc` files → Terminal only

---

## 📋 Available Commands While Monitoring

| Command | Action | Popup Behavior |
|---------|--------|----------------|
| `s` | Show statistics | - |
| `c` | Check all files now | ✅ Popups for HIGH files only |
| `a` | Show recent alerts | - |
| `r` | Re-scan directory | ✅ Popups for new HIGH files |
| `q` | Quit monitoring | - |

---

## 🧪 Test the Popup System Directly

Run the test script:
```bash
python test_popup.py
```

This will show 4 different popup notifications:
1. Single HIGH file modified
2. Multiple HIGH files changed (consolidated)
3. New HIGH file created
4. HIGH file deleted

---

## 🔧 Customization

### Change batch delay (default: 2 seconds)
Edit `fim_monitor.py`, line 48:
```python
_notification_batcher = NotificationBatcher(delay_seconds=5.0)
```

### Change auto-dismiss time (default: 15 seconds)
Edit `fim_notify.py`, line 146:
```python
popup.after(20000, lambda: ...)  # 20 seconds
```

### Disable popups completely
Edit `fim_monitor.py`, line 16:
```python
NOTIFY_AVAILABLE = False
```

---

## 📊 What You'll See

### Popup Example (Single File):
```
┌───────────────────────────────────────────┐
│ 🔴 CRITICAL ALERT                         │
├───────────────────────────────────────────┤
│ CRITICAL: config.env was modified!        │
│                                           │
│ File: /path/to/demo_files/config.env      │
│ Old Hash: a3f92b1c4d8e...                 │
│ New Hash: 7d4e10f2ab1c...                 │
│                                           │
│              [  DISMISS  ]                │
└───────────────────────────────────────────┘
```

### Popup Example (Multiple Files):
```
┌───────────────────────────────────────────┐
│ 🔴 CRITICAL ALERT                         │
├───────────────────────────────────────────┤
│ ⚠️ 3 HIGH-RISK Files Changed!             │
│                                           │
│ Modified: 2 | New: 1                     │
│                                           │
│ Affected files:                           │
│ ✏️ config.env                             │
│ ✏️ database.db                            │
│ ➕ secret.key                             │
│                                           │
│              [  DISMISS  ]                │
└───────────────────────────────────────────┘
```

### Terminal (MEDIUM file - no popup):
```
[2026-03-27 12:34:56] [WARNING ] MEDIUM file changed: app.py
           File: /path/to/demo_files/app.py
```

---

## ✅ Expected Behavior Summary

| File Type | Real-time | Manual Check ('c') | Popup? |
|-----------|-----------|-------------------|--------|
| config.env | ✅ Yes | ✅ Yes | 🔔 YES |
| database.db | ✅ Yes | ✅ Yes | 🔔 YES |
| app.py | ⏱ 60s | ✅ Yes | ❌ No |
| index.html | ⏱ 60s | ✅ Yes | ❌ No |
| cache.tmp | ⏱ 300s | ✅ Yes | ❌ No |

---

## 🐛 Troubleshooting

**Problem: Popup not appearing**
```bash
# Check if tkinter is installed
python -c "import tkinter; print('OK')"

# Test popup directly
python fim_notify.py
```

**Problem: Multiple popups instead of one**
- Changes happened more than 2 seconds apart
- Increase batch delay in `fim_monitor.py`

**Problem: Popup for MEDIUM files**
- File might be misclassified
- Check `fim_baseline.json` for file sensitivity
- Verify file extension in `fim_core.py`

---

*Ready to monitor? Run `python fim_dashboard.py` and start protecting your files! 🛡️*