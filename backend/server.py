"""
ProcessDNA FastAPI & WebSocket Server
Serves the SOC dashboard, manages active WebSocket telemetry, and handles simulation triggers.
"""

import os
import json
import asyncio
from typing import Set
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.engine import BehavioralEngine
from backend.simulator import TelemetrySimulator

app = FastAPI(title="ProcessDNA Behavioral Security Platform", version="2.0.0")

engine = BehavioralEngine()
simulator = TelemetrySimulator(engine)
active_connections: Set[WebSocket] = set()

# Broadcast helper for WebSockets
async def broadcast(message: dict):
    disconnected = set()
    for ws in active_connections:
        try:
            await ws.send_text(json.dumps(message))
        except Exception:
            disconnected.add(ws)
    for ws in disconnected:
        active_connections.remove(ws)

@app.websocket("/ws/telemetry")
async def websocket_telemetry_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.add(websocket)
    try:
        # Send initial graph state
        init_state = {
            "type": "INITIAL_STATE",
            "graph_state": engine.get_state().model_dump()
        }
        await websocket.send_text(json.dumps(init_state))
        
        while True:
            # Keep socket alive
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        active_connections.remove(websocket)
    except Exception:
        if websocket in active_connections:
            active_connections.remove(websocket)

@app.get("/api/state")
async def get_state():
    return engine.get_state().model_dump()

@app.post("/api/simulate/attack")
async def trigger_attack():
    simulator.stop()
    asyncio.create_task(simulator.run_attack_scenario(broadcast))
    return {"status": "started", "scenario": "Remote Code Execution & Credential Exfiltration"}

@app.post("/api/simulate/benign")
async def trigger_benign():
    simulator.stop()
    asyncio.create_task(simulator.run_benign_scenario(broadcast))
    return {"status": "started", "scenario": "Benign System Workload"}

@app.post("/api/simulate/live")
async def trigger_live():
    simulator.stop()
    simulator.load_live_os_processes()
    state = engine.get_state().model_dump()
    await broadcast({
        "type": "GRAPH_RESET",
        "graph_state": state
    })
    return {"status": "loaded", "scenario": "Live Host Operating System Processes"}

@app.post("/api/reset")
async def trigger_reset():
    simulator.stop()
    engine.reset_baseline()
    state = engine.get_state().model_dump()
    await broadcast({
        "type": "GRAPH_RESET",
        "graph_state": state
    })
    return {"status": "reset", "graph_state": state}

@app.post("/api/toggle-containment")
async def toggle_containment():
    engine.auto_containment_active = not engine.auto_containment_active
    state = engine.get_state().model_dump()
    await broadcast({
        "type": "STATE_UPDATE",
        "graph_state": state
    })
    return {"auto_containment_active": engine.auto_containment_active}

@app.post("/api/contain/{pid}")
async def contain_process(pid: int):
    success = engine.isolate_process(pid)
    state = engine.get_state().model_dump()
    if success:
        await broadcast({
            "type": "CONTAINMENT_TRIGGERED",
            "pid": pid,
            "graph_state": state,
            "alert": f"MANUAL ISOLATE: PID {pid} suspended via SIGSTOP"
        })
        return {"success": True, "pid": pid}
    return JSONResponse(status_code=404, content={"success": False, "message": "PID not found in active graph"})

@app.get("/api/forensics/report")
async def get_forensic_report():
    return engine.generate_forensic_report()

# Serve static frontend directory
STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")
if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>ProcessDNA Frontend not found.</h1>"
