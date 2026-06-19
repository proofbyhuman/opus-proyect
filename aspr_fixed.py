#!/usr/bin/env python3
"""
ASPR Live - Versión para la red de Ramiro
IPs detectadas: gateway 192.168.1.1, dispositivo 192.168.1.2
Laptop usa localhost (127.0.0.1) para evitar firewall.
"""

import hashlib
import json
import os
import subprocess
import threading
import time
import webbrowser
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ============================================================
# CONFIGURACIÓN MANUAL (IPs reales de tu red)
# ============================================================
GATEWAY_IP = "192.168.1.1"
LAPTOP_IP = "127.0.0.1"   # localhost siempre responde

# Asigná nombres a las IPs que viste en arp -a
FIXED_DEVICES = {
    "laptop":   LAPTOP_IP,
    "gateway":  GATEWAY_IP,
    "dispositivo1": "192.168.1.2",   # Podés renombrarlo a "tele", "ps4" o "celular" después
}

# Nombres bonitos para el dashboard
DEVICE_NAMES = {
    "laptop":   "💻 Laptop",
    "gateway":  "🌐 Modem Claro",
    "dispositivo1": "📡 Dispositivo 1 (¿Tele? ¿PS4?)",
}

# Pesos del karma (no los cambies)
W = {"memory":0.30, "cycles":0.25, "anchor":0.20, "efficiency":0.15, "correction":0.10}
WINDOW_SIZE = 60
OBSERVE_EVERY = 3   # segundos entre mediciones
PING_COUNT = 3
DASHBOARD_PORT = 7771
VAULT_DIR = "aspr_vault"

# ============================================================
# Funciones de ping (sin ventanas)
# ============================================================
def ping_host(ip: str, count: int = PING_COUNT) -> Tuple[float, float]:
    try:
        if os.name == "nt":
            cmd = ["ping", "-n", str(count), "-w", "1000", ip]
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10,
                                    startupinfo=startupinfo)
        else:
            cmd = ["ping", "-c", str(count), "-W", "1", ip]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        output = result.stdout + result.stderr
        latency = None
        loss = 100.0
        for line in output.splitlines():
            line_l = line.lower()
            if "average" in line_l or "avg" in line_l or "promedio" in line_l:
                for part in line.replace("=", " ").replace("/", " ").split():
                    try:
                        val = float(part.replace("ms", "").strip())
                        if 0 < val < 10000:
                            latency = val
                            break
                    except ValueError:
                        pass
            if "%" in line:
                for part in line.split():
                    if "%" in part:
                        try:
                            loss = float(part.replace("%", "").replace("(", "").strip())
                            break
                        except ValueError:
                            pass
        if latency is None:
            latency = 999.0
        return latency, loss
    except Exception:
        return 999.0, 100.0

# ============================================================
# LocIVault (simplificado pero funcional)
# ============================================================
class LocIVault:
    def __init__(self, vault_dir: str = VAULT_DIR):
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.chain_file = self.vault_dir / "chain.json"
        self._lock = threading.Lock()
        self._chain = self._load_safe()

    def _load_safe(self) -> List[Dict]:
        if self.chain_file.exists():
            try:
                with open(self.chain_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except:
                self.chain_file.unlink(missing_ok=True)
        return []

    def write(self, data: Dict) -> str:
        with self._lock:
            timestamp = datetime.now(timezone.utc).isoformat()
            nonce = os.urandom(8).hex()
            payload = json.dumps(data, sort_keys=True).encode()
            content_hash = hashlib.sha256(payload).hexdigest()
            prev_hash = self._chain[-1]["entry_hash"] if self._chain else "0"*64
            entry = {
                "index": len(self._chain),
                "timestamp": timestamp,
                "content_hash": content_hash,
                "prev_hash": prev_hash,
                "nonce": nonce,
                "data": data,
            }
            entry_str = json.dumps({k:v for k,v in entry.items() if k!="entry_hash"}, sort_keys=True)
            entry["entry_hash"] = hashlib.sha256(entry_str.encode()).hexdigest()
            self._chain.append(entry)
            if len(self._chain) % 10 == 0:
                self.flush()
            return entry["entry_hash"]

    def flush(self):
        with open(self.chain_file, "w", encoding="utf-8") as f:
            json.dump(self._chain, f, indent=2)

    def clear(self):
        with self._lock:
            self._chain = []
            self.flush()

    def count(self) -> int:
        return len(self._chain)

    def verify_integrity(self) -> bool:
        with self._lock:
            for i, e in enumerate(self._chain):
                copy = {k:v for k,v in e.items() if k!="entry_hash"}
                expected = hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest()
                if expected != e["entry_hash"]:
                    return False
                if i>0 and e["prev_hash"] != self._chain[i-1]["entry_hash"]:
                    return False
            return True

# ============================================================
# GhostBalancer
# ============================================================
@dataclass
class DeviceMetric:
    latency_ms: float
    packet_loss_pct: float
    timestamp: float
    is_reachable: bool
    anchor: bool = False

class GhostBalancer:
    def __init__(self):
        self.history: Dict[str, deque] = {}
        self._lock = threading.Lock()

    def record(self, device_id: str, metric: DeviceMetric):
        with self._lock:
            if device_id not in self.history:
                self.history[device_id] = deque(maxlen=WINDOW_SIZE)
            self.history[device_id].append(metric)

    def _memory(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        if len(h) < 4: return 0.5
        half = len(h)//2
        first = sum(1 for m in h[:half] if m.is_reachable)/half
        second = sum(1 for m in h[half:] if m.is_reachable)/(len(h)-half)
        mem = 1.0 - abs(second - first)
        if second > first: mem = min(1.0, mem + 0.15)
        return round(mem,4)

    def _cycles(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        if not h: return 0.0
        ok = sum(1 for m in h if m.is_reachable)
        return round(ok/len(h),4)

    def _anchor(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        if not h: return 0.0
        return round(sum(1 for m in h if m.anchor)/len(h),4)

    def _efficiency(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        reachable = [m for m in h if m.is_reachable]
        if not reachable: return 0.0
        avg_lat = sum(m.latency_ms for m in reachable)/len(reachable)
        avg_loss = sum(m.packet_loss_pct for m in reachable)/len(reachable)
        lat_score = max(0.0, 1.0 - (avg_lat/200.0))
        loss_score = max(0.0, 1.0 - (avg_loss/100.0))
        return round((lat_score+loss_score)/2,4)

    def _correction(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        if len(h) < 2: return 1.0
        recoveries = 0
        failures = 0
        for i in range(1, len(h)):
            if not h[i-1].is_reachable:
                failures += 1
                if h[i].is_reachable:
                    recoveries += 1
        if failures == 0: return 1.0
        return round(min(1.0, recoveries/failures),4)

    def karma(self, device_id: str) -> float:
        return round(
            self._memory(device_id)*W["memory"] +
            self._cycles(device_id)*W["cycles"] +
            self._anchor(device_id)*W["anchor"] +
            self._efficiency(device_id)*W["efficiency"] +
            self._correction(device_id)*W["correction"], 4)

    def components(self, device_id: str) -> Dict:
        return {k: getattr(self, f"_{k}")(device_id) for k in W.keys()}

    def latest(self, device_id: str) -> Optional[DeviceMetric]:
        h = self.history.get(device_id)
        return h[-1] if h else None

    def reset(self):
        with self._lock:
            self.history.clear()

# ============================================================
# ASPR Live
# ============================================================
class ASPRLive:
    def __init__(self):
        self.vault = LocIVault()
        self.balancer = GhostBalancer()
        self.devices = FIXED_DEVICES
        self.device_names = DEVICE_NAMES
        self.karma_history: Dict[str, List] = {}
        self.log = deque(maxlen=100)
        self.cycle = 0
        self._running = False
        self._lock = threading.Lock()
        print(f"🌿 ASPR Live v1.0 — Ramiro · moteroenchilado@gmail.com")
        print(f"   Gateway : {self.devices['gateway']}")
        print(f"   Laptop  : {self.devices['laptop']} (localhost)")
        print(f"   Dispositivos fijos: {list(self.devices.keys())}")
        print(f"   Dashboard: http://localhost:{DASHBOARD_PORT}")

    def _log(self, msg: str, kind: str = "info"):
        entry = {"t": datetime.now().strftime("%H:%M:%S"), "msg": msg, "kind": kind}
        self.log.appendleft(entry)
        icon = {"info":"·","ok":"✓","warn":"⚠","crisis":"🔴"}.get(kind,"·")
        print(f"  [{entry['t']}] {icon} {msg}")

    def _observe_cycle(self):
        self.cycle += 1
        gw_lat, gw_loss = ping_host(self.devices["gateway"])
        gateway_ok = gw_lat < 500

        for device_id, ip in self.devices.items():
            if device_id == "gateway":
                lat, loss = gw_lat, gw_loss
            else:
                lat, loss = ping_host(ip)
            is_reachable = lat < 500 and loss < 100
            metric = DeviceMetric(lat, loss, time.time(), is_reachable, anchor=gateway_ok)
            self.balancer.record(device_id, metric)

            if self.cycle % 5 == 0:
                kf = self.balancer.karma(device_id)
                self.vault.write({
                    "event": "observation",
                    "cycle": self.cycle,
                    "device_id": device_id,
                    "ip": ip,
                    "latency_ms": round(lat,2),
                    "packet_loss_pct": round(loss,2),
                    "is_reachable": is_reachable,
                    "karma": kf,
                })
                with self._lock:
                    if device_id not in self.karma_history:
                        self.karma_history[device_id] = []
                    self.karma_history[device_id].append({
                        "t": datetime.now().strftime("%H:%M:%S"),
                        "kf": kf,
                        "lat": round(lat,1),
                        "loss": round(loss,1),
                    })
                    if len(self.karma_history[device_id]) > 100:
                        self.karma_history[device_id] = self.karma_history[device_id][-100:]

            if not is_reachable:
                self._log(f"{self.device_names.get(device_id, device_id)} sin respuesta (lat:{lat:.0f}ms loss:{loss:.0f}%)", "crisis")
            elif loss > 20:
                self._log(f"{self.device_names.get(device_id, device_id)} pérdida alta: {loss:.0f}%", "warn")

    def get_state(self) -> Dict:
        with self._lock:
            devices = {}
            for device_id, ip in self.devices.items():
                latest = self.balancer.latest(device_id)
                kf = self.balancer.karma(device_id)
                comp = self.balancer.components(device_id)
                hist = self.karma_history.get(device_id, [])
                devices[device_id] = {
                    "id": device_id,
                    "name": self.device_names.get(device_id, device_id),
                    "ip": ip,
                    "karma": kf,
                    "components": comp,
                    "latency": latest.latency_ms if latest else None,
                    "loss": latest.packet_loss_pct if latest else None,
                    "online": latest.is_reachable if latest else False,
                    "history": hist[-50:],
                }
            return {
                "version": "1.0",
                "email": "moteroenchilado@gmail.com",
                "gateway": self.devices["gateway"],
                "cycle": self.cycle,
                "vault_entries": self.vault.count(),
                "vault_ok": self.vault.verify_integrity(),
                "devices": devices,
                "log": list(self.log)[:20],
            }

    def reset_simulation(self):
        self.balancer.reset()
        self.vault.clear()
        with self._lock:
            self.karma_history.clear()
            self.cycle = 0
            self.log.clear()
        self._log("Simulación reiniciada", "ok")

    def run_observer(self):
        self._running = True
        self._log("Observer iniciado", "ok")
        while self._running:
            try:
                self._observe_cycle()
            except Exception as e:
                self._log(f"Error: {e}", "warn")
            time.sleep(OBSERVE_EVERY)

    def stop(self):
        self._running = False
        self.vault.flush()
        self._log("Detenido. Vault guardado.", "ok")

# ============================================================
# Dashboard HTML (simplificado pero funcional)
# ============================================================
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><title>ASPR Live — Red Real</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
:root{--bg:#06090f;--s1:#0d1117;--text:#e6edf3;--muted:#8b949e;--green:#3fb950;--red:#f85149;--accent:#58a6ff}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui;background:var(--bg);color:var(--text);padding:1.5rem}
.wrap{max-width:1200px;margin:0 auto}
header{display:flex;justify-content:space-between;margin-bottom:1.5rem;border-bottom:1px solid #21262d;padding-bottom:1rem}
h1{font-size:1.5rem}
.devices-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:1rem}
.device-card{background:var(--s1);border-radius:12px;padding:1rem;border-left:3px solid var(--green)}
.device-card.offline{border-left-color:var(--red)}
.karma-bar{background:#21262d;height:8px;border-radius:4px;margin:0.5rem 0}
.karma-fill{height:8px;border-radius:4px;transition:width 0.3s}
.log-card{background:var(--s1);border-radius:12px;padding:1rem;margin-top:1rem}
.log-entry{font-family:monospace;font-size:0.7rem;padding:0.2rem 0}
.btn-reset{background:var(--accent);border:none;padding:0.5rem 1rem;border-radius:8px;color:white;cursor:pointer;margin-bottom:1rem}
</style>
</head>
<body>
<div class="wrap">
<header><h1>🌿 ASPR Live — Red Real</h1><div>by ramigardner · moteroenchilado@gmail.com</div></header>
<button class="btn-reset" id="resetBtn">🔄 Reiniciar simulación</button>
<div class="devices-grid" id="devicesGrid"></div>
<div class="log-card"><div id="logList"></div></div>
</div>
<script>
const COMP_KEYS = ['memory','cycles','anchor','efficiency','correction'];
const COMP_LABELS = ['Memoria','Ciclos','Anclaje','Efic.','Correc.'];
let charts = {};
function karmaColor(kf){if(kf>=0.75)return '#3fb950';if(kf>=0.5)return '#d29922';return '#f85149';}
function renderDevices(devices){
  const grid=document.getElementById('devicesGrid');
  grid.innerHTML='';
  Object.entries(devices).forEach(([id,d])=>{
    const kf=d.karma, kpc=Math.round(kf*100), kc=karmaColor(kf);
    const online=d.online;
    const lat=d.latency!=null?d.latency.toFixed(1)+' ms':'—';
    const loss=d.loss!=null?d.loss.toFixed(1)+'%':'—';
    const compRows=COMP_KEYS.map((k,i)=>{
      const v=d.components[k]||0;
      return `<div style="display:flex;justify-content:space-between;font-size:0.7rem"><span>${COMP_LABELS[i]}</span><span>${v.toFixed(2)}</span></div>`;
    }).join('');
    const card=document.createElement('div');
    card.className=`device-card ${online?'':'offline'}`;
    card.innerHTML=`
      <div style="display:flex;justify-content:space-between"><strong>${d.name}</strong><span>${online?'ONLINE':'OFFLINE'}</span></div>
      <div style="font-size:0.7rem;color:gray">${d.ip}</div>
      <div style="display:flex;gap:1rem;margin:0.5rem 0"><div>📡 ${lat}</div><div>📉 ${loss}</div></div>
      <div>Karma Factor <strong>${kf.toFixed(4)}</strong></div>
      <div class="karma-bar"><div class="karma-fill" style="width:${kpc}%;background:${kc}"></div></div>
      ${compRows}
    `;
    grid.appendChild(card);
  });
}
function renderLog(log){
  const el=document.getElementById('logList');
  el.innerHTML=log.map(l=>`<div class="log-entry">[${l.t}] ${l.msg}</div>`).join('');
}
async function fetchState(){
  try{
    const r=await fetch('/api/state');
    const d=await r.json();
    renderDevices(d.devices);
    renderLog(d.log||[]);
  }catch(e){console.error(e);}
}
document.getElementById('resetBtn').onclick=async()=>{await fetch('/api/reset',{method:'POST'});setTimeout(()=>location.reload(),500);};
fetchState();
setInterval(fetchState,3000);
</script>
</body>
</html>"""

def make_handler(aspr):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/state":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(aspr.get_state()).encode())
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(DASHBOARD_HTML.encode())
        def do_POST(self):
            if self.path == "/api/reset":
                aspr.reset_simulation()
                self.send_response(200)
                self.end_headers()
        def log_message(self, *args): pass
    return Handler

def main():
    aspr = ASPRLive()
    threading.Thread(target=aspr.run_observer, daemon=True).start()
    server = HTTPServer(("", DASHBOARD_PORT), make_handler(aspr))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    time.sleep(1.5)
    webbrowser.open(f"http://localhost:{DASHBOARD_PORT}")
    print(f"\n🌐 Dashboard: http://localhost:{DASHBOARD_PORT}")
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        aspr.stop()
        server.shutdown()
        print("✅ Finalizado.")

if __name__ == "__main__":
    main()