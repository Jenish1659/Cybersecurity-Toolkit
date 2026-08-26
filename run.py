import uvicorn
import webbrowser
import threading
import time
import sys
import os

def open_browser():
    """Waits for the server to start, then automatically opens the dashboard in the default browser."""
    time.sleep(1.2)
    url = "http://127.0.0.1:8000"
    print(f"\n[*] Launching Cybersecurity Toolkit Dashboard: {url}\n")
    try:
        webbrowser.open(url)
    except Exception:
        pass

def main():
    print("=" * 68)
    print("      🛡️  CYBERSECURITY TOOLKIT // SOC COMMAND CENTER v1.0.0  🛡️      ")
    print("=" * 68)
    print(" [+] Architecture : FastAPI + SQLite + Async Networking Engine")
    print(" [+] Dashboard UI : http://127.0.0.1:8000")
    print(" [+] REST API Docs: http://127.0.0.1:8000/docs")
    print(" [+] Modules Armed: Port Scanner, Hasher, Password Auditor,")
    print("                    IP Intel, Header Auditor, Log Threat Analyzer")
    print("=" * 68 + "\n")

    # Start browser opener in background thread
    threading.Thread(target=open_browser, daemon=True).start()

    # Start Uvicorn Server
    uvicorn.run(
        "app.main:app",
        host="127.0.0.1",
        port=8000,
        reload=False,
        log_level="info"
    )

if __name__ == "__main__":
    main()
