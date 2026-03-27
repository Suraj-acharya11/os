#!/usr/bin/env python3
"""
Quick test script for popup notifications
Run this to verify popup system is working
"""

import time
from fim_notify import show_popup

def test_single_high_file():
    """Test 1: Single HIGH file modification"""
    print("\n=== Test 1: Single HIGH file change ===")
    print("Showing popup for: config.env modified")
    show_popup(
        title="CRITICAL: config.env was modified!",
        message="File: /home/user/project/config.env\nOld Hash: a3f92b1c4d...\nNew Hash: 7d4e10f2ab...",
        level="CRITICAL"
    )
    print("✓ Popup sent (should appear on screen)")
    time.sleep(5)

def test_multiple_high_files():
    """Test 2: Multiple HIGH files changed"""
    print("\n=== Test 2: Multiple HIGH files changed ===")
    print("Showing consolidated popup for 3 files")
    show_popup(
        title="⚠️ 3 HIGH-RISK Files Changed!",
        message="""Modified: 2 | New: 1

Affected files:
✏️ config.env
✏️ database.db
➕ secrets.key""",
        level="CRITICAL"
    )
    print("✓ Popup sent (should show all 3 files in one popup)")
    time.sleep(5)

def test_new_high_file():
    """Test 3: New HIGH file created"""
    print("\n=== Test 3: New HIGH file detected ===")
    print("Showing popup for: new .env file")
    show_popup(
        title="NEW HIGH-RISK FILE: production.env",
        message="File: /home/user/project/production.env\nHash: 9a8b7c6d5e...",
        level="CRITICAL"
    )
    print("✓ Popup sent")
    time.sleep(5)

def test_deleted_high_file():
    """Test 4: HIGH file deleted"""
    print("\n=== Test 4: HIGH file deleted ===")
    print("Showing popup for: deleted .pem file")
    show_popup(
        title="HIGH-RISK FILE DELETED: server.pem",
        message="File: /home/user/certs/server.pem\nThis critical file has been removed!",
        level="CRITICAL"
    )
    print("✓ Popup sent")
    time.sleep(5)

def main():
    print("=" * 60)
    print("  SFIMS Popup Notification Test Suite")
    print("=" * 60)
    print("\nThis script will display 4 different popup notifications.")
    print("Each popup will auto-dismiss after 15 seconds.")
    print("You can also click DISMISS to close them manually.\n")
    
    input("Press Enter to start tests...")
    
    test_single_high_file()
    test_multiple_high_files()
    test_new_high_file()
    test_deleted_high_file()
    
    print("\n" + "=" * 60)
    print("All tests complete!")
    print("=" * 60)
    print("\nIf you saw 4 popups, the notification system is working correctly.")
    print("If not, check:")
    print("  1. Is tkinter installed? (usually comes with Python)")
    print("  2. Are you running in a GUI environment?")
    print("  3. Check terminal for any error messages")
    print("\nWaiting 5 seconds for popups to close...")
    time.sleep(5)

if __name__ == "__main__":
    main()