# ProcessDNA - Core Models
from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field
import time

class SyscallEvent(BaseModel):
    timestamp: float = Field(default_factory=time.time)
    hook: str  # e.g., 'sys_enter_execve', 'sys_enter_openat', 'sys_enter_connect'
    pid: int
    ppid: int
    comm: str
    target: str  # file path, command arg, or IP:port
    severity: str = "INFO"  # INFO, SUSPICIOUS, CRITICAL
    description: str

class MitreTechnique(BaseModel):
    id: str  # e.g., 'T1059.004'
    tactic: str  # Execution, Credential Access, Exfiltration
    name: str

class ProcessNode(BaseModel):
    id: str
    pid: int
    ppid: int
    comm: str
    cmdline: str
    user: str = "www-data"
    risk_score: float = 0.0
    status: str = "NORMAL"  # NORMAL, SUSPICIOUS, HIGH_RISK, COMPROMISED, CONTAINED
    mitre_tags: List[MitreTechnique] = []
    syscall_count: int = 0
    recent_events: List[str] = []
    anomaly_reasons: List[str] = []
    isolated: bool = False

class ProcessEdge(BaseModel):
    source: str
    target: str
    relation: str = "spawns"
    weight: float = 1.0

class AttackGraphState(BaseModel):
    nodes: List[ProcessNode]
    edges: List[ProcessEdge]
    system_risk_score: float
    active_threats: int
    contained_threats: int
    auto_containment_active: bool
    containment_latency_ms: Optional[float] = None
