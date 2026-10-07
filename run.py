"""
ProcessDNA - Launch Script
Starts the FastAPI server and opens the browser.
"""

import sys
import time
import webbrowser
import threading
import uvicorn

def open_browser():
    time.sleep(1.2)
    print("\n[+] Opening ProcessDNA Dashboard in browser: http://localhost:8000")
    webbrowser.open("http://localhost:8000")

if __name__ == "__main__":
    print("=" * 65)
    print("  ProcessDNA: Behavioral Intrusion Detection at OS Level")
    print("  eBPF Sentinel Engine & Process Ancestry Graph Platform")
    print("=" * 65)
    print("[*] Starting backend server on http://localhost:8000 ...")

    # Open browser automatically in background thread
    threading.Thread(target=open_browser, daemon=True).start()

    # Run Uvicorn
    uvicorn.run("backend.server:app", host="0.0.0.0", port=8000, reload=False, log_level="info")
