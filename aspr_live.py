#!/usr/bin/env python3
"""
ASPR Live — Red Real
by Ramiro (ramigardner) · MIT License · moteroenchilado@gmail.com

Arquitectura de 4 capas:
  Capa 1: NetworkObserver   — observa la red SIN modificarla
  Capa 2: LocIVault         — registro inmutable encadenado por hash
  Capa 3: GhostBalancer     — karma real basado en datos físicos de red
  Capa 4: Dashboard web     — visualización live en el browser

Dispositivos monitoreados: Tele · PS4 · Celular · Laptop
"""

import hashlib
import json
import os
import platform
import socket
import subprocess
import threading
import time
import webbrowser
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ─────────────────────────────────────────────
# CONFIGURACIÓN
# ─────────────────────────────────────────────
VERSION       = "1.0.0"
AUTHOR        = "ramigardner"
EMAIL         = "moteroenchilado@gmail.com"
VAULT_DIR     = "aspr_vault"
WINDOW_SIZE   = 60          # últimas N mediciones por dispositivo
OBSERVE_EVERY = 3           # segundos entre cada ciclo de observación
PING_COUNT    = 3           # pings por medición
DASHBOARD_PORT = 7771       # mismo puerto que el ASPR Gardener original

# Nombres de dispositivos (se actualizan al detectarlos en la red)
DEVICE_NAMES = {
    "laptop":  "💻 Laptop",
    "tele":    "📺 Tele",
    "ps4":     "🎮 PS4",
    "celular": "📱 Celular",
    "gateway": "🌐 Modem Claro",
}

# Pesos del Karma Factor (heredados del Eco Gardener)
W = {
    "memory":     0.30,   # estabilidad histórica
    "cycles":     0.25,   # consistencia de ciclos exitosos
    "anchor":     0.20,   # anclaje externo (latencia al gateway)
    "efficiency": 0.15,   # eficiencia energética (paquetes/tiempo)
    "correction": 0.10,   # recuperación tras pérdida de paquetes
}

# ─────────────────────────────────────────────
# CAPA 1: NETWORK OBSERVER (solo lectura)
# ─────────────────────────────────────────────
def get_gateway() -> str:
    """Detecta la IP del gateway (modem Claro) según el SO."""
    try:
        if platform.system() == "Windows":
            out = subprocess.check_output("ipconfig", text=True, timeout=5)
            for line in out.splitlines():
                if "Default Gateway" in line or "Puerta de enlace" in line:
                    parts = line.split(":")
                    if len(parts) > 1:
                        ip = parts[-1].strip()
                        if ip and ip != "":
                            return ip
        else:
            out = subprocess.check_output(
                ["ip", "route", "show", "default"], text=True, timeout=5
            )
            parts = out.split()
            if "via" in parts:
                return parts[parts.index("via") + 1]
    except Exception:
        pass
    return "192.168.0.1"  # fallback común para Claro Argentina


def get_local_ip() -> str:
    """IP local de esta máquina."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def ping_host(ip: str, count: int = PING_COUNT) -> Tuple[float, float]:
    """
    Hace ping a una IP. Devuelve (latencia_ms, pct_perdidos).
    Funciona en Windows y Linux/Mac. NO modifica la red.
    """
    try:
        if platform.system() == "Windows":
            cmd = ["ping", "-n", str(count), "-w", "1000", ip]
        else:
            cmd = ["ping", "-c", str(count), "-W", "1", ip]

        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=10
        )
        output = result.stdout + result.stderr

        # Parsear latencia
        latency = None
        loss = 100.0

        for line in output.splitlines():
            line_l = line.lower()
            # Latencia Windows: "Average = 12ms" / Linux: "avg = 12.3"
            if "average" in line_l or "avg" in line_l or "promedio" in line_l:
                for part in line.replace("=", " ").replace("/", " ").split():
                    try:
                        val = float(part.replace("ms", "").strip())
                        if 0 < val < 10000:
                            latency = val
                            break
                    except ValueError:
                        pass
            # Pérdida de paquetes
            if "%" in line:
                for part in line.split():
                    if "%" in part:
                        try:
                            loss = float(part.replace("%", "").replace("(", "").strip())
                            break
                        except ValueError:
                            pass

        if latency is None:
            latency = 999.0  # host no responde

        return latency, loss

    except subprocess.TimeoutExpired:
        return 999.0, 100.0
    except Exception:
        return 999.0, 100.0


def scan_network(gateway: str) -> List[Dict]:
    """
    Escanea la red local buscando dispositivos activos.
    USA ARP (pasivo) — NO envía tráfico extra significativo.
    Devuelve lista de {ip, mac, hostname}.
    """
    devices = []
    base = ".".join(gateway.split(".")[:3])

    # En Windows: arp -a   |   Linux: arp -n
    try:
        if platform.system() == "Windows":
            out = subprocess.check_output(["arp", "-a"], text=True, timeout=10)
        else:
            out = subprocess.check_output(["arp", "-n"], text=True, timeout=10)

        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            # Buscar IPs de nuestra subred
            ip_candidate = parts[0].strip("()")
            if ip_candidate.startswith(base + ".") and ip_candidate != gateway:
                mac = parts[1] if len(parts) > 1 else "??:??:??:??:??:??"
                # Intentar resolver hostname
                hostname = ""
                try:
                    hostname = socket.gethostbyaddr(ip_candidate)[0]
                except Exception:
                    hostname = ip_candidate
                devices.append({
                    "ip": ip_candidate,
                    "mac": mac,
                    "hostname": hostname,
                })
    except Exception:
        pass

    return devices


def classify_device(device: Dict, local_ip: str) -> str:
    """
    Intenta clasificar un dispositivo como tele/ps4/celular/laptop
    basándose en hostname y MAC (heurístico, sin modificar nada).
    """
    ip = device.get("ip", "")
    hostname = device.get("hostname", "").lower()
    mac = device.get("mac", "").lower()

    if ip == local_ip:
        return "laptop"

    # Heurísticos por hostname
    for kw in ["playstation", "ps4", "ps-4", "sony"]:
        if kw in hostname or kw in mac[:8]:
            return "ps4"
    for kw in ["android", "iphone", "samsung", "xiaomi", "phone", "celular", "redmi", "pixel"]:
        if kw in hostname:
            return "celular"
    for kw in ["smart", "tv", "tele", "roku", "chromecast", "firetv", "lg", "tcl", "philips", "bravia"]:
        if kw in hostname:
            return "tele"

    # MACs conocidos de fabricantes comunes
    sony_prefixes = ["70:9e:29", "f8:d0:ac", "28:3f:69", "00:13:a9"]
    samsung_prefixes = ["00:26:37", "8c:77:12", "f4:7b:5e"]
    for pref in sony_prefixes:
        if mac.startswith(pref):
            return "ps4"
    for pref in samsung_prefixes:
        if mac.startswith(pref):
            return "celular"

    return f"dispositivo_{ip.split('.')[-1]}"


# ─────────────────────────────────────────────
# CAPA 2: LOCIVAULT (registro inmutable)
# ─────────────────────────────────────────────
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
            except Exception:
                print("⚠️  Vault corrupto. Reiniciando.")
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
            entry_str = json.dumps(
                {k: v for k, v in entry.items() if k != "entry_hash"},
                sort_keys=True
            )
            entry["entry_hash"] = hashlib.sha256(entry_str.encode()).hexdigest()
            self._chain.append(entry)

            # Guardar cada 10 entradas para no golpear el disco en cada ping
            if len(self._chain) % 10 == 0:
                with open(self.chain_file, "w", encoding="utf-8") as f:
                    json.dump(self._chain, f, indent=2)

            return entry["entry_hash"]

    def verify_integrity(self) -> bool:
        with self._lock:
            for i, entry in enumerate(self._chain):
                copy = {k: v for k, v in entry.items() if k != "entry_hash"}
                expected = hashlib.sha256(
                    json.dumps(copy, sort_keys=True).encode()
                ).hexdigest()
                if expected != entry["entry_hash"]:
                    return False
                if i > 0 and entry["prev_hash"] != self._chain[i-1]["entry_hash"]:
                    return False
            return True

    def count(self) -> int:
        return len(self._chain)

    def flush(self):
        with self._lock:
            with open(self.chain_file, "w", encoding="utf-8") as f:
                json.dump(self._chain, f, indent=2)


# ─────────────────────────────────────────────
# CAPA 3: GHOST BALANCER con datos reales
# ─────────────────────────────────────────────
@dataclass
class DeviceMetric:
    latency_ms: float
    packet_loss_pct: float
    timestamp: float
    is_reachable: bool
    anchor: bool = False      # True si el gateway respondió en este ciclo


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
        """Estabilidad: qué tan consistente fue el device en el tiempo."""
        h = list(self.history.get(device_id, []))
        if len(h) < 4:
            return 0.5
        half = len(h) // 2
        first  = sum(1 for m in h[:half]  if m.is_reachable) / half
        second = sum(1 for m in h[half:]  if m.is_reachable) / (len(h) - half)
        mem = 1.0 - abs(second - first)
        if second > first:
            mem = min(1.0, mem + 0.15)
        return round(mem, 4)

    def _cycles(self, device_id: str) -> float:
        """Ciclos exitosos consecutivos recientes."""
        h = list(self.history.get(device_id, []))
        if not h:
            return 0.0
        ok = sum(1 for m in h if m.is_reachable)
        return round(ok / len(h), 4)

    def _anchor(self, device_id: str) -> float:
        """Anclaje externo: qué tan seguido el gateway confirmó al device."""
        h = list(self.history.get(device_id, []))
        if not h:
            return 0.0
        return round(sum(1 for m in h if m.anchor) / len(h), 4)

    def _efficiency(self, device_id: str) -> float:
        """
        Eficiencia: devices con baja latencia y pocos paquetes perdidos
        son más eficientes. Normalizado a [0,1].
        """
        h = list(self.history.get(device_id, []))
        reachable = [m for m in h if m.is_reachable]
        if not reachable:
            return 0.0
        avg_lat  = sum(m.latency_ms for m in reachable) / len(reachable)
        avg_loss = sum(m.packet_loss_pct for m in reachable) / len(reachable)
        # Normalizar: lat < 10ms = perfecto, > 200ms = malo
        lat_score  = max(0.0, 1.0 - (avg_lat / 200.0))
        loss_score = max(0.0, 1.0 - (avg_loss / 100.0))
        return round((lat_score + loss_score) / 2, 4)

    def _correction(self, device_id: str) -> float:
        """
        Recuperación: si un device tuvo pérdida y después se recuperó,
        eso es una corrección demostrada.
        """
        h = list(self.history.get(device_id, []))
        if len(h) < 2:
            return 1.0
        recoveries = 0
        failures   = 0
        for i in range(1, len(h)):
            if not h[i-1].is_reachable:
                failures += 1
                if h[i].is_reachable:
                    recoveries += 1
        if failures == 0:
            return 1.0
        return round(min(1.0, recoveries / failures), 4)

    def karma(self, device_id: str) -> float:
        return round(
            self._memory(device_id)     * W["memory"]     +
            self._cycles(device_id)     * W["cycles"]     +
            self._anchor(device_id)     * W["anchor"]     +
            self._efficiency(device_id) * W["efficiency"] +
            self._correction(device_id) * W["correction"],
            4
        )

    def components(self, device_id: str) -> Dict[str, float]:
        return {
            "memory":     self._memory(device_id),
            "cycles":     self._cycles(device_id),
            "anchor":     self._anchor(device_id),
            "efficiency": self._efficiency(device_id),
            "correction": self._correction(device_id),
        }

    def latest(self, device_id: str) -> Optional[DeviceMetric]:
        h = self.history.get(device_id)
        if h:
            return h[-1]
        return None

    def all_devices(self) -> List[str]:
        with self._lock:
            return list(self.history.keys())


# ─────────────────────────────────────────────
# NÚCLEO: ASPR LIVE
# ─────────────────────────────────────────────
class ASPRLive:
    def __init__(self):
        self.vault    = LocIVault()
        self.balancer = GhostBalancer()
        self.gateway  = get_gateway()
        self.local_ip = get_local_ip()
        self.known_devices: Dict[str, Dict] = {}   # device_id → {ip, name, ...}
        self.karma_history: Dict[str, List] = {}   # device_id → [{t, kf}]
        self.log: deque = deque(maxlen=100)
        self.cycle = 0
        self._running = False
        self._lock = threading.Lock()

        print(f"🌿 ASPR Live v{VERSION} — {AUTHOR} · {EMAIL}")
        print(f"   Gateway detectado : {self.gateway}")
        print(f"   IP local (laptop) : {self.local_ip}")
        print(f"   Vault             : {VAULT_DIR}/")
        print(f"   Dashboard         : http://localhost:{DASHBOARD_PORT}")
        print()

    def _log(self, msg: str, kind: str = "info"):
        entry = {
            "t": datetime.now().strftime("%H:%M:%S"),
            "msg": msg,
            "kind": kind,
        }
        self.log.appendleft(entry)
        icon = {"info": "·", "ok": "✓", "warn": "⚠", "crisis": "🔴", "device": "📡"}.get(kind, "·")
        print(f"  [{entry['t']}] {icon} {msg}")

    def _discover_devices(self):
        """Capa 1: descubre dispositivos en la red (pasivo, ARP)."""
        devices = scan_network(self.gateway)

        # Siempre incluir el gateway
        devices.append({"ip": self.gateway, "mac": "gateway", "hostname": "modem-claro"})
        # Siempre incluir esta laptop
        devices.append({"ip": self.local_ip, "mac": "local", "hostname": socket.gethostname()})

        with self._lock:
            for dev in devices:
                ip = dev["ip"]
                # Clasificar
                device_id = classify_device(dev, self.local_ip)
                if device_id not in self.known_devices:
                    name = DEVICE_NAMES.get(device_id, f"📡 {device_id}")
                    self.known_devices[device_id] = {
                        "ip": ip,
                        "name": name,
                        "mac": dev.get("mac", ""),
                        "hostname": dev.get("hostname", ""),
                        "first_seen": datetime.now().isoformat(),
                    }
                    self._log(f"Dispositivo encontrado: {name} ({ip})", "device")
                    # Registrar en vault
                    self.vault.write({
                        "event": "device_discovered",
                        "device_id": device_id,
                        "ip": ip,
                        "hostname": dev.get("hostname", ""),
                    })
                else:
                    # Actualizar IP si cambió (DHCP)
                    self.known_devices[device_id]["ip"] = ip

    def _observe_cycle(self):
        """
        Capa 1: un ciclo completo de observación.
        Hace ping a cada dispositivo conocido y al gateway.
        NO modifica nada en la red.
        """
        self.cycle += 1

        # Primero verificar que el gateway responde
        gw_lat, gw_loss = ping_host(self.gateway)
        gateway_ok = gw_lat < 500

        with self._lock:
            devices_snapshot = dict(self.known_devices)

        for device_id, info in devices_snapshot.items():
            ip = info["ip"]

            if ip == self.gateway:
                lat, loss = gw_lat, gw_loss
            else:
                lat, loss = ping_host(ip)

            is_reachable = lat < 500 and loss < 100

            metric = DeviceMetric(
                latency_ms=lat,
                packet_loss_pct=loss,
                timestamp=time.time(),
                is_reachable=is_reachable,
                anchor=gateway_ok,    # ancla = gateway confirmó en este ciclo
            )

            # Capa 3: registrar en balancer
            self.balancer.record(device_id, metric)

            # Capa 2: registrar en vault (cada 5 ciclos para no saturar)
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

                # Guardar historial de karma para el gráfico
                with self._lock:
                    if device_id not in self.karma_history:
                        self.karma_history[device_id] = []
                    self.karma_history[device_id].append({
                        "t": datetime.now().strftime("%H:%M:%S"),
                        "kf": kf,
                        "lat": round(lat, 1),
                        "loss": round(loss, 1),
                    })
                    # Mantener últimos 100 snapshots
                    if len(self.karma_history[device_id]) > 100:
                        self.karma_history[device_id] = self.karma_history[device_id][-100:]

            # Log si hay problema
            if not is_reachable:
                self._log(f"{info['name']} sin respuesta (lat:{lat:.0f}ms loss:{loss:.0f}%)", "crisis")
            elif loss > 20:
                self._log(f"{info['name']} pérdida alta: {loss:.0f}%", "warn")

    def get_state(self) -> Dict:
        """Estado completo del sistema para el dashboard."""
        with self._lock:
            devices = {}
            for device_id, info in self.known_devices.items():
                latest = self.balancer.latest(device_id)
                kf = self.balancer.karma(device_id)
                comp = self.balancer.components(device_id)
                hist = self.karma_history.get(device_id, [])
                devices[device_id] = {
                    "id":       device_id,
                    "name":     info["name"],
                    "ip":       info["ip"],
                    "mac":      info.get("mac", ""),
                    "hostname": info.get("hostname", ""),
                    "karma":    kf,
                    "components": comp,
                    "latency":  latest.latency_ms if latest else None,
                    "loss":     latest.packet_loss_pct if latest else None,
                    "online":   latest.is_reachable if latest else False,
                    "history":  hist[-50:],   # últimos 50 puntos
                }
            return {
                "version":   VERSION,
                "author":    AUTHOR,
                "email":     EMAIL,
                "gateway":   self.gateway,
                "local_ip":  self.local_ip,
                "cycle":     self.cycle,
                "vault_entries": self.vault.count(),
                "vault_ok":  self.vault.verify_integrity(),
                "devices":   devices,
                "log":       list(self.log)[:20],
                "timestamp": datetime.now().isoformat(),
            }

    def run_observer(self):
        """Loop principal del observer — corre en hilo separado."""
        self._running = True
        self._log("Observer iniciado — modo pasivo (solo lectura)", "ok")

        # Primera discovery
        self._discover_devices()

        discovery_counter = 0
        while self._running:
            try:
                self._observe_cycle()
                discovery_counter += 1
                # Re-descubrir dispositivos cada 20 ciclos (~1 minuto)
                if discovery_counter % 20 == 0:
                    self._discover_devices()
            except Exception as e:
                self._log(f"Error en ciclo: {e}", "warn")

            time.sleep(OBSERVE_EVERY)

    def stop(self):
        self._running = False
        self.vault.flush()
        self._log("Observer detenido. Vault guardado.", "ok")


# ─────────────────────────────────────────────
# CAPA 4: DASHBOARD WEB (HTTP server simple)
# ─────────────────────────────────────────────
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ASPR Live — Red Real</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap" rel="stylesheet">
<style>
:root {
  --bg:#06090f; --s1:#0d1117; --s2:#161b22; --border:#21262d;
  --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff;
  --green:#3fb950; --yellow:#d29922; --red:#f85149; --purple:#bc8cff;
}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Syne',sans-serif;background:var(--bg);color:var(--text);min-height:100vh}
body::before{content:'';position:fixed;inset:0;
  background:radial-gradient(ellipse at 10% 10%,rgba(88,166,255,.06) 0%,transparent 50%),
             radial-gradient(ellipse at 90% 90%,rgba(188,140,255,.05) 0%,transparent 50%);
  pointer-events:none;z-index:0}
.wrap{max-width:1400px;margin:0 auto;padding:1.5rem;position:relative;z-index:1}

/* HEADER */
header{display:flex;align-items:center;justify-content:space-between;
  padding-bottom:1.5rem;border-bottom:1px solid var(--border);margin-bottom:1.5rem;flex-wrap:wrap;gap:.75rem}
.logo{display:flex;align-items:center;gap:.9rem}
.logo-icon{width:44px;height:44px;border-radius:10px;
  background:linear-gradient(135deg,#1f6feb,#8957e5);
  display:flex;align-items:center;justify-content:center;font-size:1.3rem;
  box-shadow:0 0 18px rgba(31,111,235,.35)}
h1{font-size:1.5rem;font-weight:800;letter-spacing:-.3px}
h1 span{color:var(--accent)}
.sub{font-family:'Space Mono',monospace;font-size:.62rem;color:var(--muted);margin-top:.15rem}
.sub a{color:var(--purple);text-decoration:none}
.badge{font-family:'Space Mono',monospace;font-size:.6rem;
  padding:.35rem .8rem;border-radius:999px;
  background:rgba(63,185,80,.12);color:var(--green);
  border:1px solid rgba(63,185,80,.25)}
.badge.warn{background:rgba(248,81,73,.12);color:var(--red);border-color:rgba(248,81,73,.25)}

/* STATUS BAR */
.statusbar{display:flex;gap:.75rem;margin-bottom:1.25rem;flex-wrap:wrap}
.sstat{background:var(--s1);border:1px solid var(--border);border-radius:10px;
  padding:.75rem 1rem;flex:1;min-width:140px}
.sstat-label{font-family:'Space Mono',monospace;font-size:.58rem;color:var(--muted);text-transform:uppercase;letter-spacing:.8px;margin-bottom:.3rem}
.sstat-val{font-size:1.2rem;font-weight:800;color:var(--text)}
.sstat-val.green{color:var(--green)}
.sstat-val.yellow{color:var(--yellow)}
.sstat-val.red{color:var(--red)}

/* DEVICE CARDS */
.devices-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:1rem;margin-bottom:1.25rem}
.device-card{background:var(--s1);border:1px solid var(--border);border-radius:14px;padding:1.25rem;
  position:relative;overflow:hidden;transition:border-color .2s,transform .2s}
.device-card:hover{border-color:var(--accent);transform:translateY(-2px)}
.device-card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px}
.device-card.online::before{background:var(--green)}
.device-card.offline::before{background:var(--red)}
.device-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem}
.device-name{font-size:.95rem;font-weight:700}
.device-ip{font-family:'Space Mono',monospace;font-size:.6rem;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:.4rem}
.dot.on{background:var(--green);box-shadow:0 0 6px var(--green)}
.dot.off{background:var(--red)}
.status-pill{font-family:'Space Mono',monospace;font-size:.58rem;padding:.2rem .6rem;border-radius:999px}
.status-pill.on{background:rgba(63,185,80,.12);color:var(--green);border:1px solid rgba(63,185,80,.3)}
.status-pill.off{background:rgba(248,81,73,.12);color:var(--red);border:1px solid rgba(248,81,73,.3)}

/* MÉTRICAS */
.metrics{display:grid;grid-template-columns:1fr 1fr;gap:.6rem;margin-bottom:1rem}
.metric{background:var(--s2);border-radius:8px;padding:.6rem .8rem}
.metric-label{font-family:'Space Mono',monospace;font-size:.55rem;color:var(--muted);margin-bottom:.15rem}
.metric-val{font-size:1.05rem;font-weight:700}

/* KARMA */
.karma-section{margin-bottom:.9rem}
.karma-label{font-family:'Space Mono',monospace;font-size:.58rem;color:var(--muted);margin-bottom:.3rem;display:flex;justify-content:space-between}
.karma-bar-bg{background:var(--s2);border-radius:4px;height:8px;overflow:hidden}
.karma-bar-fill{height:100%;border-radius:4px;transition:width .5s ease}

/* COMPONENTES */
.comp-list{margin-top:.75rem}
.comp-row{display:flex;align-items:center;gap:.5rem;margin-bottom:.3rem}
.comp-name{font-family:'Space Mono',monospace;font-size:.55rem;color:var(--muted);width:70px;flex-shrink:0}
.comp-bar-bg{flex:1;background:var(--s2);border-radius:3px;height:5px;overflow:hidden}
.comp-bar-fill{height:100%;border-radius:3px}
.comp-val{font-family:'Space Mono',monospace;font-size:.55rem;color:var(--muted);width:32px;text-align:right}

/* GRÁFICO */
.chart-section{margin-top:.9rem}
.chart-title{font-family:'Space Mono',monospace;font-size:.6rem;color:var(--muted);margin-bottom:.4rem}
.chart-wrap{height:80px}

/* LOG */
.log-card{background:var(--s1);border:1px solid var(--border);border-radius:14px;padding:1rem 1.25rem;margin-bottom:1.25rem}
.log-title{font-size:.75rem;font-weight:700;margin-bottom:.6rem;color:var(--muted)}
.log-entry{font-family:'Space Mono',monospace;font-size:.6rem;padding:.18rem 0;border-bottom:1px solid rgba(33,38,45,.5);display:flex;gap:.6rem}
.log-t{color:var(--purple);flex-shrink:0}
.log-msg{color:var(--muted)}
.log-msg.ok{color:var(--green)}
.log-msg.warn{color:var(--yellow)}
.log-msg.crisis{color:var(--red)}
.log-msg.device{color:var(--accent)}

/* FOOTER */
footer{border-top:1px solid var(--border);padding-top:1rem;margin-top:.5rem;
  display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem;
  font-family:'Space Mono',monospace;font-size:.58rem;color:var(--muted)}
.vault-badge{display:flex;align-items:center;gap:.4rem;
  background:rgba(63,185,80,.1);color:var(--green);
  border:1px solid rgba(63,185,80,.25);padding:.3rem .7rem;border-radius:999px}

@media(max-width:700px){.devices-grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="wrap">

<header>
  <div class="logo">
    <div class="logo-icon">🌿</div>
    <div>
      <h1>ASPR Live <span>— Red Real</span></h1>
      <div class="sub">by <a href="https://github.com/ramigardner">ramigardner</a> ·
        <a href="mailto:moteroenchilado@gmail.com">moteroenchilado@gmail.com</a> · MIT</div>
    </div>
  </div>
  <div id="header-badge" class="badge">⬤ Iniciando…</div>
</header>

<div class="statusbar">
  <div class="sstat"><div class="sstat-label">Dispositivos</div><div class="sstat-val" id="s-devices">0</div></div>
  <div class="sstat"><div class="sstat-label">Online</div><div class="sstat-val green" id="s-online">0</div></div>
  <div class="sstat"><div class="sstat-label">Ciclo</div><div class="sstat-val" id="s-cycle">0</div></div>
  <div class="sstat"><div class="sstat-label">Vault</div><div class="sstat-val" id="s-vault">0 entradas</div></div>
  <div class="sstat"><div class="sstat-label">Gateway</div><div class="sstat-val" id="s-gateway">—</div></div>
</div>

<div class="devices-grid" id="devices-grid">
  <div class="device-card" style="opacity:.4;display:flex;align-items:center;justify-content:center;min-height:200px">
    <span style="font-family:'Space Mono',monospace;font-size:.7rem;color:var(--muted)">
      Escaneando red…
    </span>
  </div>
</div>

<div class="log-card">
  <div class="log-title">📋 Log de observación en vivo</div>
  <div id="log-list"></div>
</div>

<footer>
  <span>KF = M×0.30 + C×0.25 + A×0.20 + E×0.15 + R×0.10 · Capa 1: Observer pasivo · Capa 2: LocIVault · Capa 3: GhostBalancer</span>
  <div class="vault-badge" id="vault-badge">🔒 Vault íntegro</div>
</footer>
</div>

<script>
const COMP_KEYS   = ['memory','cycles','anchor','efficiency','correction'];
const COMP_LABELS = ['Memoria','Ciclos','Anclaje','Efic.','Correc.'];
const COLORS = ['#58a6ff','#3fb950','#d29922','#f85149','#bc8cff','#79c0ff'];

let charts = {};

function karmaColor(kf) {
  if (kf >= 0.75) return '#3fb950';
  if (kf >= 0.5)  return '#d29922';
  return '#f85149';
}

function renderDevices(devices) {
  const grid = document.getElementById('devices-grid');
  const ids  = Object.keys(devices);
  if (!ids.length) return;

  ids.forEach((id, idx) => {
    const d   = devices[id];
    const kf  = d.karma;
    const kpc = Math.round(kf * 100);
    const kc  = karmaColor(kf);
    const online = d.online;
    const lat  = d.latency  != null ? d.latency.toFixed(1)  + ' ms' : '—';
    const loss = d.loss     != null ? d.loss.toFixed(1)     + '%'   : '—';

    let card = document.getElementById('card-' + id);
    if (!card) {
      card = document.createElement('div');
      card.id = 'card-' + id;
      card.className = 'device-card ' + (online ? 'online' : 'offline');
      grid.appendChild(card);
    }
    card.className = 'device-card ' + (online ? 'online' : 'offline');

    const compRows = COMP_KEYS.map((k, i) => {
      const v = d.components[k] || 0;
      const pct = Math.round(v * 100);
      return `<div class="comp-row">
        <span class="comp-name">${COMP_LABELS[i]}</span>
        <div class="comp-bar-bg"><div class="comp-bar-fill" style="width:${pct}%;background:${kc}"></div></div>
        <span class="comp-val">${v.toFixed(2)}</span>
      </div>`;
    }).join('');

    const hist = d.history || [];
    const chartLabels = hist.map(h => h.t);
    const chartData   = hist.map(h => h.kf);

    card.innerHTML = `
      <div class="device-header">
        <div>
          <div class="device-name"><span class="dot ${online?'on':'off'}"></span>${d.name}</div>
          <div class="device-ip">${d.ip}${d.hostname && d.hostname !== d.ip ? ' · ' + d.hostname : ''}</div>
        </div>
        <span class="status-pill ${online?'on':'off'}">${online?'ONLINE':'OFFLINE'}</span>
      </div>

      <div class="metrics">
        <div class="metric">
          <div class="metric-label">Latencia</div>
          <div class="metric-val" style="color:${parseFloat(lat)<50?'#3fb950':parseFloat(lat)<150?'#d29922':'#f85149'}">${lat}</div>
        </div>
        <div class="metric">
          <div class="metric-label">Paquetes perdidos</div>
          <div class="metric-val" style="color:${parseFloat(loss)<5?'#3fb950':parseFloat(loss)<30?'#d29922':'#f85149'}">${loss}</div>
        </div>
      </div>

      <div class="karma-section">
        <div class="karma-label">
          <span>Karma Factor</span>
          <span style="color:${kc};font-family:'Space Mono',monospace;font-size:.68rem">${kf.toFixed(4)}</span>
        </div>
        <div class="karma-bar-bg">
          <div class="karma-bar-fill" style="width:${kpc}%;background:${kc}"></div>
        </div>
      </div>

      <div class="comp-list">${compRows}</div>

      <div class="chart-section">
        <div class="chart-title">KF en el tiempo</div>
        <div class="chart-wrap"><canvas id="chart-${id}"></canvas></div>
      </div>`;

    // Gráfico mini
    setTimeout(() => {
      const ctx = document.getElementById('chart-' + id);
      if (!ctx) return;
      if (charts[id]) { charts[id].destroy(); }
      charts[id] = new Chart(ctx, {
        type: 'line',
        data: {
          labels: chartLabels,
          datasets: [{
            data: chartData,
            borderColor: kc,
            backgroundColor: kc + '18',
            fill: true, tension: 0.4, borderWidth: 1.5, pointRadius: 0,
          }]
        },
        options: {
          responsive: true, maintainAspectRatio: false, animation: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { display: false },
            y: { min: 0, max: 1, display: false }
          }
        }
      });
    }, 50);
  });

  // Limpiar cards de dispositivos que ya no están
  grid.querySelectorAll('.device-card').forEach(c => {
    const id = c.id.replace('card-', '');
    if (!devices[id]) c.remove();
  });
}

function renderLog(log) {
  const el = document.getElementById('log-list');
  el.innerHTML = log.map(l =>
    `<div class="log-entry">
      <span class="log-t">${l.t}</span>
      <span class="log-msg ${l.kind}">${l.msg}</span>
    </div>`
  ).join('');
}

async function fetchState() {
  try {
    const r = await fetch('/api/state');
    const d = await r.json();

    // Status bar
    const devs   = d.devices || {};
    const ids    = Object.keys(devs);
    const online = ids.filter(id => devs[id].online).length;
    document.getElementById('s-devices').textContent = ids.length;
    document.getElementById('s-online').textContent  = online;
    document.getElementById('s-cycle').textContent   = d.cycle;
    document.getElementById('s-vault').textContent   = d.vault_entries + ' entradas';
    document.getElementById('s-gateway').textContent = d.gateway;

    // Badge
    const badge = document.getElementById('header-badge');
    badge.textContent = online === ids.length && ids.length > 0
      ? `⬤ ${online}/${ids.length} online`
      : `⬤ ${online}/${ids.length} online`;
    badge.className = 'badge' + (online < ids.length ? ' warn' : '');

    // Vault badge
    document.getElementById('vault-badge').textContent =
      d.vault_ok ? '🔒 Vault íntegro' : '⚠️ Vault: error';

    renderDevices(devs);
    renderLog(d.log || []);

  } catch(e) {
    console.error('Error fetchState:', e);
  }
}

// Polling cada 4 segundos
fetchState();
setInterval(fetchState, 4000);
</script>
</body>
</html>"""


def make_handler(aspr: ASPRLive):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/state":
                data = json.dumps(aspr.get_state()).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(data)
            else:
                # Servir dashboard HTML
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(DASHBOARD_HTML.encode())

        def log_message(self, format, *args):
            pass  # silenciar logs del HTTP server

    return Handler


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
def main():
    aspr = ASPRLive()

    # Hilo observer
    observer_thread = threading.Thread(target=aspr.run_observer, daemon=True)
    observer_thread.start()

    # Servidor HTTP
    handler = make_handler(aspr)
    server  = HTTPServer(("", DASHBOARD_PORT), handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    # Abrir dashboard
    time.sleep(1.5)
    url = f"http://localhost:{DASHBOARD_PORT}"
    print(f"\n🌐 Dashboard abierto en {url}")
    print("   Presioná Ctrl+C para detener.\n")
    webbrowser.open(url)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\n🛑 Deteniendo ASPR Live…")
        aspr.stop()
        server.shutdown()
        print("✅ Listo. Vault guardado en aspr_vault/")
        print(f"   Entradas registradas: {aspr.vault.count()}")
        print(f"   Vault íntegro: {aspr.vault.verify_integrity()}")


if __name__ == "__main__":
    main()
