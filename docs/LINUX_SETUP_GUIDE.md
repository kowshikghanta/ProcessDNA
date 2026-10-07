# ProcessDNA — Linux Dual-Boot Setup & Stage Guide

This guide explains how to transfer, run, and present ProcessDNA from your **Linux dual-boot partition** for maximum visual impact on demo day.

---

## 🗂️ 1. How to Access the Code in Linux

You have three easy options to open this project inside your Linux dual-boot:

### Option A: Direct Access from Linux File Manager (Fastest)
1. Boot into Linux (Ubuntu, Fedora, Arch, etc.).
2. Open your Linux file manager (Nautilus, Dolphin, Thunar).
3. On the left sidebar, click on your **Windows drive / partition** (it will mount automatically).
4. Navigate to:
   ```
   /media/<your-user>/<Drive-Label>/HACKVIBE2.0
   ```
   or copy the `HACKVIBE2.0` folder to your Linux `~/Projects` or `~/Desktop` directory.

### Option B: Using a USB Flash Drive
1. On Windows, copy `d:\HACKVIBE2.0` onto a USB drive.
2. Boot into Linux and plug in the drive.
3. Copy `HACKVIBE2.0` to your Linux home directory (`~/HACKVIBE2.0`).

### Option C: Using Git / Local Archive
On Windows, zip the folder:
```powershell
Compress-Archive -Path D:\HACKVIBE2.0 -DestinationPath D:\ProcessDNA.zip
```
Move `ProcessDNA.zip` to Linux and unzip it:
```bash
unzip ProcessDNA.zip -d ~/ProcessDNA
```

---

## ⚡ 2. Starting the Application on Linux (One Command)

Open your Linux terminal, navigate into the folder, and run:

```bash
cd ~/HACKVIBE2.0
bash setup_linux.sh
```

`setup_linux.sh` will automatically:
1. Verify `python3` (>= 3.9).
2. Create and activate a virtual environment (`venv`).
3. Install all dependencies from `requirements.txt`.
4. Launch the server and automatically pop up your default browser at `http://localhost:8000`.

*Alternatively, without the script:*
```bash
pip install -r requirements.txt
python3 run.py
```

---

## 🎬 3. The Pro Presentation Setup on Stage

When connecting to the hackathon projector:

1. **Window 1 (Left 40%): The Linux Terminal**
   - Use a clean, dark-mode terminal (GNOME Terminal, Alacritty, Kitty).
   - Shows the live server logs:
     ```text
     [*] Starting backend server on http://localhost:8000 ...
     INFO:     Uvicorn running on http://0.0.0.0:8000 (Press CTRL+C to quit)
     INFO:     connection open to /ws/telemetry
     [+] Telemetry event: [sys_enter_execve] sh (PID: 2048)
     [!] CONTAINMENT TRIGGERED: PID 2048 isolated via SIGSTOP (2.84ms)
     ```

2. **Window 2 (Right 60%): The ProcessDNA Web Dashboard**
   - Open Chrome or Firefox to `http://localhost:8000`.
   - Press `F11` (or browser fullscreen) for a clean, distraction-free display.
   - Click **`Simulate Attack`** to trigger the real-time graph transition and audio chime alert.

---

## 🔧 4. Linux Troubleshooting & Quick Fixes

### Problem: `Port 8000 already in use`
If another service is using port 8000:
```bash
# Find and terminate the process holding port 8000
sudo fuser -k 8000/tcp
```
Or change the port in `backend/server.py` and `run.py` to `8080`.

### Problem: `python3-venv is missing`
On Debian/Ubuntu:
```bash
sudo apt update && sudo apt install -y python3-venv python3-pip
```

### Problem: HDMI Projector Resolution on Linux
If the venue projector resolution looks stretched or black:
1. Open Linux **Display Settings** (`Super` key $\rightarrow$ type `Displays`).
2. Set display mode to **Mirror Displays (Duplicate)** or **Join Displays**.
3. Choose `1920x1080` at `60Hz`.
