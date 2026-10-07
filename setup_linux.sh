#!/usr/bin/env bash
# ==============================================================================
# ProcessDNA - Linux Setup & Launcher Script
# Automatically creates a virtual environment, installs dependencies,
# and verifies the system before launching.
# ==============================================================================

set -e

echo "======================================================================"
echo "  ProcessDNA: Behavioral Intrusion Detection Setup (Linux)"
echo "======================================================================"

# 1. Check Python version
if ! command -v python3 &> /dev/null; then
    echo "[!] Error: python3 is not installed. Please install python3 (>= 3.9)."
    exit 1
fi

PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "[+] Detected Python version: $PYTHON_VERSION"

# 2. Setup Virtual Environment (Optional, recommended)
if [ ! -d "venv" ]; then
    echo "[*] Creating Python virtual environment in ./venv ..."
    python3 -m venv venv || {
        echo "[!] Warning: python3-venv might be missing. Installing without venv or run: sudo apt install python3-venv"
    }
fi

if [ -f "venv/bin/activate" ]; then
    echo "[*] Activating virtual environment..."
    source venv/bin/activate
fi

# 3. Install Dependencies
echo "[*] Installing dependencies from requirements.txt ..."
pip install --upgrade pip
pip install -r requirements.txt

# 4. Verify Installation
echo "[*] Verifying module imports..."
python3 -c "import fastapi, uvicorn, websockets, psutil, networkx, pydantic; print('[+] All core dependencies verified successfully!')"

echo "======================================================================"
echo "  Setup Complete! Starting ProcessDNA on http://localhost:8000"
echo "======================================================================"

# 5. Launch Application
python3 run.py
