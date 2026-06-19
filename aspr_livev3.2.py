#!/usr/bin/env python3
"""
ASPR Live v3.2 - Monitoreo REAL de red (IPs reales)
"""

import hashlib
import json
import os
import re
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
# CONFIGURACIÓN (cámbiala según tu red)
# ============================================================
GATEWAY_IP = "192.168.1.1"
LAPTOP_IP  = "192.168.1.6"      # ← IP real de tu laptop
PS4_IP     = "192.168.1.8"      # ← IP de tu PS4

FIXED_DEVICES = {
    "laptop":  LAPTOP_IP,
    "gateway": GATEWAY_IP,
    "ps4":     PS4_IP,
}

DEVICE_NAMES = {
    "laptop":  "💻 Laptop",
    "gateway": "🌐 Modem Claro",
    "ps4":     "🎮 PS4",
}

# Pesos del sistema Karma
W = {"memory": 0.30, "cycles": 0.25, "anchor": 0.20, "efficiency": 0.15, "correction": 0.10}

WINDOW_SIZE   = 60
OBSERVE_EVERY = 3
PING_COUNT    = 3
DASHBOARD_PORT = 7771
VAULT_DIR     = "aspr_vault"

# ============================================================
# PING mejorado y robusto para Windows (español)
# ============================================================
def ping_host(ip: str, count: int = PING_COUNT, timeout_sec: float = 2) -> Tuple[float, float]:
    """Devuelve (latencia_ms, pérdida_porcentaje)"""
    try:
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout_sec * 1000)), ip]
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW

        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=timeout_sec + 3, startupinfo=startupinfo)

        output = (result.stdout + result.stderr).lower()

        # === PÉRDIDA DE PAQUETES ===
        loss = 100.0
        m = re.search(r'(\d+)%\s*(pérdida|perdidos|lost)', output)
        if m:
            loss = float(m.group(1))
        else:
            m = re.search(r'perdidos\s*=\s*(\d+)', output)
            if m:
                loss = (int(m.group(1)) / count) * 100

        # === LATENCIA PROMEDIO ===
        latency = 999.0
        for pattern in [
            r'media\s*=\s*(\d+(?:\.\d+)?)\s*ms',
            r'tiempo\s+promedio\s*=\s*(\d+(?:\.\d+)?)\s*ms',
            r'tiempo[^\d]*(\d+(?:\.\d+)?)\s*ms',
            r'(\d+(?:\.\d+)?)\s*ms'
        ]:
            m = re.search(pattern, output)
            if m:
                latency = float(m.group(1))
                break

        return latency, loss

    except Exception:
        return 999.0, 100.0


# ============================================================
# LocIVault - Blockchain simple e inmutable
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
            prev_hash = self._chain[-1]["entry_hash"] if self._chain else "0" * 64

            entry = {
                "index": len(self._chain),
                "timestamp": timestamp,
                "content_hash": content_hash,
                "prev_hash": prev_hash,
                "nonce": nonce,
                "data": data,
            }
            entry_str = json.dumps({k: v for k, v in entry.items() if k != "entry_hash"}, sort_keys=True)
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
                copy = {k: v for k, v in e.items() if k != "entry_hash"}
                expected = hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest()
                if expected != e["entry_hash"]:
                    return False
                if i > 0 and e["prev_hash"] != self._chain[i - 1]["entry_hash"]:
                    return False
            return True


# ============================================================
# GhostBalancer - Sistema Karma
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

    # ==================== Cálculos de Karma ====================
    def _memory(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        if len(h) < 4: return 0.5
        half = len(h) // 2
        first = sum(1 for m in h[:half] if m.is_reachable) / half
        second = sum(1 for m in h[half:] if m.is_reachable) / (len(h) - half)
        mem = 1.0 - abs(second - first)
        if second > first:
            mem = min(1.0, mem + 0.15)
        return round(mem, 4)

    def _cycles(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        if not h: return 0.0
        return round(sum(1 for m in h if m.is_reachable) / len(h), 4)

    def _anchor(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        if not h: return 0.0
        return round(sum(1 for m in h if m.anchor) / len(h), 4)

    def _efficiency(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        reachable = [m for m in h if m.is_reachable]
        if not reachable: return 0.0
        avg_lat = sum(m.latency_ms for m in reachable) / len(reachable)
        avg_loss = sum(m.packet_loss_pct for m in reachable) / len(reachable)
        lat_score = max(0.0, 1.0 - (avg_lat / 200.0))
        loss_score = max(0.0, 1.0 - (avg_loss / 100.0))
        return round((lat_score + loss_score) / 2, 4)

    def _correction(self, device_id: str) -> float:
        h = list(self.history.get(device_id, []))
        if len(h) < 2: return 1.0
        recoveries = failures = 0
        for i in range(1, len(h)):
            if not h[i - 1].is_reachable:
                failures += 1
                if h[i].is_reachable:
                    recoveries += 1
        return 1.0 if failures == 0 else round(min(1.0, recoveries / failures), 4)

    def karma(self, device_id: str) -> float:
        return round(
            self._memory(device_id) * W["memory"] +
            self._cycles(device_id) * W["cycles"] +
            self._anchor(device_id) * W["anchor"] +
            self._efficiency(device_id) * W["efficiency"] +
            self._correction(device_id) * W["correction"], 4)

    def components(self, device_id: str) -> Dict:
        return {k: getattr(self, f"_{k}")(device_id) for k in W.keys()}

    def latest(self, device_id: str) -> Optional[DeviceMetric]:
        h = self.history.get(device_id)
        return h[-1] if h else None

    def reset(self):
        with self._lock:
            self.history.clear()


# ============================================================
# ASPR Live Core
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

        print("🌿 ASPR Live v3.2 - Iniciado correctamente")
        print(f"   Dispositivos: {list(self.devices.keys())}")
        print(f"   Dashboard → http://localhost:{DASHBOARD_PORT}\n")

    def _log(self, msg: str, kind: str = "info"):
        entry = {"t": datetime.now().strftime("%H:%M:%S"), "msg": msg, "kind": kind}
        self.log.appendleft(entry)
        icons = {"info": "·", "ok": "✓", "warn": "⚠", "crisis": "🔴"}
        print(f"  [{entry['t']}] {icons.get(kind, '·')} {msg}")

    def _observe_cycle(self):
        self.cycle += 1
        gw_lat, gw_loss = ping_host(self.devices["gateway"])
        gateway_ok = gw_lat < 500

        for device_id, ip in self.devices.items():
            lat, loss = (gw_lat, gw_loss) if device_id == "gateway" else ping_host(ip)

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
                    "latency_ms": round(lat, 2),
                    "packet_loss_pct": round(loss, 2),
                    "is_reachable": is_reachable,
                    "karma": kf,
                })

                with self._lock:
                    if device_id not in self.karma_history:
                        self.karma_history[device_id] = []
                    self.karma_history[device_id].append({
                        "t": datetime.now().strftime("%H:%M:%S"),
                        "kf": kf,
                        "lat": round(lat, 1),
                        "loss": round(loss, 1),
                    })
                    if len(self.karma_history[device_id]) > 100:
                        self.karma_history[device_id] = self.karma_history[device_id][-100:]

            # Logging inteligente
            name = self.device_names.get(device_id, device_id)
            if not is_reachable:
                self._log(f"{name} sin respuesta", "crisis")
            elif loss > 20:
                self._log(f"{name} pérdida alta: {loss:.0f}%", "warn")
            elif lat > 200:
                self._log(f"{name} latencia alta: {lat:.0f}ms", "warn")
            elif self.cycle % 15 == 0:
                self._log(f"{name} OK (lat:{lat:.0f}ms)", "ok")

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
                    "latency": round(latest.latency_ms, 1) if latest else None,
                    "loss": round(latest.packet_loss_pct, 1) if latest else None,
                    "online": latest.is_reachable if latest else False,
                    "history": hist[-50:],
                }

            return {
                "version": "3.2",
                "cycle": self.cycle,
                "vault_entries": self.vault.count(),
                "vault_ok": self.vault.verify_integrity(),
                "devices": devices,
                "log": list(self.log)[:25],
            }

    def reset_simulation(self):
        self.balancer.reset()
        self.vault.clear()
        with self._lock:
            self.karma_history.clear()
            self.cycle = 0
            self.log.clear()
        self._log("Simulación reiniciada completamente", "ok")

    def run_observer(self):
        self._running = True
        self._log("Observer ICMP iniciado", "ok")
        while self._running:
            try:
                self._observe_cycle()
            except Exception as e:
                self._log(f"Error en ciclo: {e}", "warn")
            time.sleep(OBSERVE_EVERY)

    def stop(self):
        self._running = False
        self.vault.flush()
        self._log("ASPR Live detenido. Vault guardado.", "ok")


# ============================================================
# DASHBOARD HTML (moderno y completo)
# ============================================================
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ASPR Live v3.2</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <style>
        body { font-family: system-ui, -apple-system, sans-serif; }
        .karma-bar { transition: width 0.8s cubic-bezier(0.34, 1.56, 0.64, 1); }
    </style>
</head>
<body class="bg-zinc-950 text-zinc-100">
    <div class="max-w-6xl mx-auto p-6">
        <div class="flex justify-between items-center mb-8">
            <h1 class="text-4xl font-bold flex items-center gap-3">
                <span class="text-emerald-400">🌿</span> ASPR Live <span class="text-emerald-400 text-2xl">v3.2</span>
            </h1>
            <button onclick="resetSimulation()" 
                    class="px-6 py-3 bg-red-600 hover:bg-red-700 rounded-2xl flex items-center gap-3 font-medium transition">
                <i class="fas fa-sync-alt"></i> REINICIAR TODO
            </button>
        </div>

        <div id="devices" class="grid grid-cols-1 md:grid-cols-3 gap-6"></div>

        <div class="mt-10 bg-zinc-900 rounded-3xl p-6">
            <h2 class="text-xl font-semibold mb-4 flex items-center gap-2"><i class="fas fa-list"></i> Registro en vivo</h2>
            <div id="log" class="font-mono text-sm max-h-96 overflow-y-auto space-y-2"></div>
        </div>

        <div class="text-center text-zinc-500 text-xs mt-12">
            ASPR Live • Ramiro • moteroenchilado@gmail.com
        </div>
    </div>

    <script>
        async function fetchState() {
            try {
                const res = await fetch('/api/state');
                const data = await res.json();
                renderDevices(data.devices);
                renderLog(data.log);
            } catch(e) { console.error(e); }
        }

        function renderDevices(devices) {
            const container = document.getElementById('devices');
            container.innerHTML = Object.values(devices).map(d => {
                const color = d.karma > 0.85 ? 'emerald' : d.karma > 0.65 ? 'amber' : 'red';
                return `
                <div class="bg-zinc-900 rounded-3xl p-7 border border-zinc-800">
                    <div class="flex justify-between">
                        <div>
                            <div class="text-4xl">${d.name.split(' ')[0]}</div>
                            <div class="text-zinc-400">${d.name}</div>
                            <div class="font-mono text-xs text-zinc-500 mt-1">${d.ip}</div>
                        </div>
                        <div class="text-right">
                            <div class="text-6xl font-bold text-${color}-400">${(d.karma*100).toFixed(0)}<span class="text-2xl">%</span></div>
                            <div class="text-xs uppercase tracking-widest text-zinc-500">KARMA</div>
                        </div>
                    </div>

                    <div class="mt-8 space-y-6">
                        <div>
                            <div class="flex justify-between text-sm mb-2"><span>Latencia</span><span class="${d.latency > 150 ? 'text-red-400' : 'text-emerald-400'}">${d.latency ?? '—'} ms</span></div>
                            <div class="h-3 bg-zinc-800 rounded-2xl overflow-hidden"><div class="h-full bg-emerald-400" style="width: ${Math.min(100, Math.max(0, 100 - (d.latency || 0) / 3))}%"></div></div>
                        </div>
                        <div>
                            <div class="flex justify-between text-sm mb-2"><span>Pérdida</span><span class="${d.loss > 10 ? 'text-red-400' : 'text-emerald-400'}">${d.loss ?? '—'}%</span></div>
                            <div class="h-3 bg-zinc-800 rounded-2xl overflow-hidden"><div class="h-full bg-emerald-400" style="width: ${100 - (d.loss || 0)}%"></div></div>
                        </div>
                    </div>

                    <div class="mt-8 flex justify-between items-center">
                        <span class="text-3xl">${d.online ? '🟢' : '🔴'}</span>
                        <span class="${d.online ? 'text-emerald-400' : 'text-red-400'} font-semibold">${d.online ? 'EN LÍNEA' : 'DESCONECTADO'}</span>
                    </div>
                </div>`;
            }).join('');
        }

        function renderLog(logs) {
            const container = document.getElementById('log');
            container.innerHTML = logs.map(l => `
                <div class="flex gap-4 ${l.kind === 'crisis' ? 'text-red-400' : l.kind === 'warn' ? 'text-amber-400' : ''}">
                    <span class="text-zinc-500 w-20">[${l.t}]</span>
                    <span>${l.msg}</span>
                </div>
            `).join('');
        }

        async function resetSimulation() {
            if (!confirm("¿Reiniciar toda la simulación y el vault?")) return;
            await fetch('/api/reset', { method: 'POST' });
            location.reload();
        }

        setInterval(fetchState, 2000);
        fetchState();
    </script>
</body>
</html>"""


# ============================================================
# Servidor HTTP
# ============================================================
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
                self.wfile.write(DASHBOARD_HTML.encode("utf-8"))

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

    time.sleep(1.8)
    webbrowser.open(f"http://localhost:{DASHBOARD_PORT}")

    print(f"\n🌐 Dashboard abierto → http://localhost:{DASHBOARD_PORT}")
    print("Presiona Ctrl+C para detener\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        aspr.stop()
        server.shutdown()
        print("\n✅ ASPR Live finalizado correctamente.")


if __name__ == "__main__":
    main()
