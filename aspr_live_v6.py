#!/usr/bin/env python3
"""
ASPR Live v6.0 — Red Real + Auto-Discovery
by Ramiro (ramigardner) · MIT · moteroenchilado@gmail.com

NUEVO en v6:
  - Auto-discovery: detecta cualquier dispositivo que se conecte al WiFi
  - Clasificación por MAC (Sony=PS4, Samsung/Xiaomi=celular, LG/TCL=tele, etc)
  - Mapa dinámico: aparecen y desaparecen en el dashboard en tiempo real
  - Vault registra cada aparición y desaparición de dispositivos
  - Dispositivos fijos (gateway, laptop, ps4) siempre monitoreados
  - Dispositivos descubiertos: se agregan automáticamente al balancer

FIXES v5 heredados:
  - Laptop pinga 8.8.8.8 (latencia real a internet)
  - Sin broadcast .255
  - Crisis de red vs dispositivo offline
"""

import hashlib, json, os, re, socket, subprocess, threading, time, webbrowser
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ============================================================
# CONFIGURACIÓN — editá estas IPs con las tuyas
# ============================================================
GATEWAY_IP  = "192.168.1.1"
LAPTOP_IP   = "192.168.1.6"
LAPTOP_PING = "8.8.8.8"       # latencia real → internet
PS4_IP      = "192.168.1.8"

# Dispositivos fijos (siempre monitoreados)
FIXED_DEVICES = {
    "gateway": {"ip": GATEWAY_IP,  "ping": GATEWAY_IP,  "name": "🌐 Modem Claro",      "fixed": True},
    "laptop":  {"ip": LAPTOP_IP,   "ping": LAPTOP_PING, "name": "💻 Laptop → internet", "fixed": True},
    "ps4":     {"ip": PS4_IP,      "ping": PS4_IP,      "name": "🎮 PS4",               "fixed": True},
}

W = {"memory":0.30,"cycles":0.25,"anchor":0.20,"efficiency":0.15,"correction":0.10}
WINDOW_SIZE        = 60
OBSERVE_EVERY      = 3      # segundos entre ciclos
PING_COUNT         = 3
DASHBOARD_PORT     = 7771
VAULT_DIR          = "aspr_vault"
DISCOVERY_EVERY    = 60     # segundos entre escaneos ARP
NETWORK_CRISIS_THRESHOLD = 2

# ── Prefijos MAC → tipo de dispositivo ────────────────────
MAC_VENDORS = {
    # Sony / PlayStation
    "70:9e:29":"ps","f8:d0:ac":"ps","28:3f:69":"ps","00:13:a9":"ps",
    "f0:b0:52":"ps","00:04:1f":"ps","00:19:c5":"ps","ac:9b:0a":"ps",
    # Samsung (celulares/teles)
    "00:26:37":"samsung","8c:77:12":"samsung","f4:7b:5e":"samsung",
    "84:25:3f":"samsung","00:12:fb":"samsung","a8:f2:74":"samsung",
    "40:b8:37":"samsung","b0:72:bf":"samsung","cc:07:ab":"samsung",
    # Xiaomi
    "f8:a4:5f":"xiaomi","00:9e:c8":"xiaomi","64:09:80":"xiaomi",
    "d4:97:0b":"xiaomi","34:ce:00":"xiaomi","78:11:dc":"xiaomi",
    # Apple
    "00:1b:63":"apple","00:26:bb":"apple","3c:15:c2":"apple",
    "a4:5e:60":"apple","f0:18:98":"apple","8c:8d:28":"apple",
    # LG (teles)
    "00:1e:75":"lg","a8:23:fe":"lg","78:5d:c8":"lg","cc:2d:8c":"lg",
    # TCL / Hisense
    "c0:f6:c2":"tcl","00:62:6e":"hisense",
    # Roku
    "b8:3e:59":"roku","d8:31:cf":"roku","08:05:81":"roku",
    # Chromecast / Google
    "54:60:09":"google","6c:ad:f8":"google","f4:f5:d8":"google",
    # Amazon FireTV
    "74:75:48":"amazon","00:fc:8b":"amazon","34:d2:70":"amazon",
}

DEVICE_ICONS = {
    "ps":      "🎮", "samsung": "📱", "xiaomi":  "📱",
    "apple":   "📱", "lg":      "📺", "tcl":     "📺",
    "hisense": "📺", "roku":    "📺", "google":  "📺",
    "amazon":  "📺", "laptop":  "💻", "gateway": "🌐",
    "unknown": "📡",
}


# ============================================================
# CLASIFICACIÓN DE DISPOSITIVOS
# ============================================================
def classify_by_mac(mac: str) -> Tuple[str, str]:
    """Devuelve (tipo, nombre_display) según prefijo MAC."""
    mac_clean = mac.lower().replace("-", ":").strip()
    prefix6 = mac_clean[:8]   # primeros 3 octetos
    vendor = MAC_VENDORS.get(prefix6)
    if vendor:
        icon = DEVICE_ICONS.get(vendor, "📡")
        names = {
            "ps": "PlayStation", "samsung": "Samsung",
            "xiaomi": "Xiaomi", "apple": "Apple",
            "lg": "LG Smart TV", "tcl": "TCL TV",
            "hisense": "Hisense TV", "roku": "Roku",
            "google": "Chromecast", "amazon": "Fire TV",
        }
        return vendor, f"{icon} {names.get(vendor, vendor.title())}"
    return "unknown", f"📡 Dispositivo"


def classify_by_hostname(hostname: str) -> Optional[Tuple[str, str]]:
    """Intenta clasificar por hostname si la MAC no da resultado."""
    h = hostname.lower()
    rules = [
        (["playstation","ps4","ps-4","sony-ps"],"ps","🎮 PlayStation"),
        (["android","phone","mobile","xiaomi","redmi","pixel","iphone","galaxy"],"celular","📱 Celular"),
        (["smart-tv","smarttv","bravia","lg-tv","tcl","hisense","firetv","roku","chromecast"],"tele","📺 Smart TV"),
        (["laptop","notebook","pc","desktop","windows","macbook"],"laptop","💻 PC/Laptop"),
    ]
    for keywords, tipo, label in rules:
        if any(k in h for k in keywords):
            return tipo, label
    return None


# ============================================================
# PING
# ============================================================
def ping_host(ip: str, count: int = PING_COUNT, timeout_ms: int = 2000) -> Tuple[float, float]:
    """Ping ICMP. Devuelve (latencia_ms, perdida_pct). Solo lectura."""
    try:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), ip]
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=count * 3 + 2, startupinfo=si)
        except AttributeError:
            cmd = ["ping", "-c", str(count), "-W", "2", ip]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=count * 3)

        out = (r.stdout + r.stderr).lower()
        loss = 100.0
        m = re.search(r'\((\d+)%\s*(?:p[eé]rdid[ao]s?|loss|packet\sloss)\)', out)
        if not m: m = re.search(r'(\d+)%', out)
        if m: loss = float(m.group(1))

        latency = 999.0
        for pat in [
            r'promedio\s*=\s*(\d+(?:\.\d+)?)\s*ms',
            r'media\s*=\s*(\d+(?:\.\d+)?)\s*ms',
            r'average\s*=\s*(\d+(?:\.\d+)?)\s*ms',
            r'avg[^/]*/(\d+(?:\.\d+)?)',
            r'tiempo[<>=]+(\d+(?:\.\d+)?)\s*ms',
            r'time[<>=]+(\d+(?:\.\d+)?)\s*ms',
        ]:
            m2 = re.search(pat, out)
            if m2:
                v = float(m2.group(1))
                if 0 < v < 9000:
                    latency = v
                    break
        if loss >= 100: latency = 999.0
        return latency, loss
    except Exception:
        return 999.0, 100.0


# ============================================================
# AUTO-DISCOVERY — escaneo ARP pasivo
# ============================================================
def scan_arp(gateway_ip: str) -> List[Dict]:
    """
    Lee la tabla ARP del sistema — pasivo, no genera tráfico extra.
    Devuelve lista de {ip, mac, hostname}.
    """
    devices = []
    base = ".".join(gateway_ip.split(".")[:3]) + "."

    try:
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            r = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                               timeout=8, startupinfo=si)
        except AttributeError:
            r = subprocess.run(["arp", "-n"], capture_output=True, text=True, timeout=8)

        for line in r.stdout.splitlines():
            # Extraer IP
            ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
            if not ip_match:
                continue
            ip = ip_match.group(1)
            if not ip.startswith(base):
                continue
            # Filtrar broadcast y gateway
            last = ip.split(".")[-1]
            if last in ("0", "255") or ip == gateway_ip:
                continue

            # Extraer MAC
            mac_match = re.search(
                r'([0-9a-f]{2}[:\-][0-9a-f]{2}[:\-][0-9a-f]{2}[:\-]'
                r'[0-9a-f]{2}[:\-][0-9a-f]{2}[:\-][0-9a-f]{2})',
                line.lower()
            )
            mac = mac_match.group(1) if mac_match else "??:??:??:??:??:??"

            # Resolver hostname
            hostname = ip
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                pass

            devices.append({"ip": ip, "mac": mac, "hostname": hostname})

    except Exception:
        pass

    return devices


# ============================================================
# LOCIVAULT
# ============================================================
class LocIVault:
    def __init__(self, d=VAULT_DIR):
        self.vault_dir = Path(d)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.chain_file = self.vault_dir / "chain.json"
        self._lock = threading.Lock()
        self._chain = self._load()

    def _load(self):
        if self.chain_file.exists():
            try:
                with open(self.chain_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                self.chain_file.unlink(missing_ok=True)
        return []

    def write(self, data: Dict) -> str:
        with self._lock:
            ts    = datetime.now(timezone.utc).isoformat()
            nonce = os.urandom(8).hex()
            ch    = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
            ph    = self._chain[-1]["entry_hash"] if self._chain else "0" * 64
            e = {"index": len(self._chain), "timestamp": ts,
                 "content_hash": ch, "prev_hash": ph, "nonce": nonce, "data": data}
            es = json.dumps({k: v for k, v in e.items() if k != "entry_hash"}, sort_keys=True)
            e["entry_hash"] = hashlib.sha256(es.encode()).hexdigest()
            self._chain.append(e)
            if len(self._chain) % 10 == 0:
                self._flush()
            return e["entry_hash"]

    def _flush(self):
        with open(self.chain_file, "w", encoding="utf-8") as f:
            json.dump(self._chain, f, indent=2)

    def flush(self):
        with self._lock: self._flush()

    def clear(self):
        with self._lock:
            self._chain = []
            self._flush()

    def count(self) -> int:
        return len(self._chain)

    def verify_integrity(self) -> bool:
        with self._lock:
            for i, e in enumerate(self._chain):
                copy = {k: v for k, v in e.items() if k != "entry_hash"}
                if hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest() != e["entry_hash"]:
                    return False
                if i > 0 and e["prev_hash"] != self._chain[i-1]["entry_hash"]:
                    return False
            return True


# ============================================================
# GHOST BALANCER
# ============================================================
@dataclass
class DeviceMetric:
    latency_ms:      float
    packet_loss_pct: float
    timestamp:       float
    is_reachable:    bool
    anchor:          bool = False
    network_crisis:  bool = False


class GhostBalancer:
    def __init__(self):
        self.history: Dict[str, deque] = {}
        self._lock = threading.Lock()

    def record(self, did: str, metric: DeviceMetric):
        with self._lock:
            if did not in self.history:
                self.history[did] = deque(maxlen=WINDOW_SIZE)
            self.history[did].append(metric)

    def _h(self, did): return list(self.history.get(did, []))

    def _memory(self, did):
        h = self._h(did)
        if len(h) < 4: return 0.5
        half = len(h) // 2
        f = sum(1 for m in h[:half]  if m.is_reachable) / half
        s = sum(1 for m in h[half:]  if m.is_reachable) / (len(h) - half)
        mem = 1.0 - abs(s - f)
        return round(min(1.0, mem + 0.15) if s > f else mem, 4)

    def _cycles(self, did):
        h = self._h(did)
        return round(sum(1 for m in h if m.is_reachable) / len(h), 4) if h else 0.0

    def _anchor(self, did):
        h = self._h(did)
        return round(sum(1 for m in h if m.anchor) / len(h), 4) if h else 0.0

    def _efficiency(self, did):
        h  = self._h(did)
        ok = [m for m in h if m.is_reachable]
        if not ok: return 0.0
        al = sum(m.latency_ms for m in ok) / len(ok)
        ax = sum(m.packet_loss_pct for m in ok) / len(ok)
        return round((max(0, 1 - al / 200) + max(0, 1 - ax / 100)) / 2, 4)

    def _correction(self, did):
        h = self._h(did)
        if len(h) < 2: return 1.0
        failures = recoveries = 0
        for i in range(1, len(h)):
            if not h[i-1].is_reachable and not h[i-1].network_crisis:
                failures += 1
                if h[i].is_reachable:
                    recoveries += 1
        return 1.0 if failures == 0 else round(min(1.0, recoveries / failures), 4)

    def karma(self, did):
        return round(
            self._memory(did)     * W["memory"]     +
            self._cycles(did)     * W["cycles"]     +
            self._anchor(did)     * W["anchor"]     +
            self._efficiency(did) * W["efficiency"] +
            self._correction(did) * W["correction"],
            4,
        )

    def components(self, did):
        return {k: getattr(self, f"_{k}")(did) for k in W}

    def latest(self, did) -> Optional[DeviceMetric]:
        h = self.history.get(did)
        return h[-1] if h else None

    def reset(self):
        with self._lock:
            self.history.clear()


# ============================================================
# ASPR LIVE v6 — núcleo con auto-discovery
# ============================================================
class ASPRLive:
    def __init__(self):
        self.vault    = LocIVault()
        self.balancer = GhostBalancer()
        self.log      = deque(maxlen=200)
        self.cycle    = 0
        self._running = False
        self._lock    = threading.Lock()

        # Registro dinámico de dispositivos
        # did → {ip, ping, name, mac, hostname, fixed, first_seen, last_seen, tipo}
        self.devices: Dict[str, Dict] = {}
        self.karma_history: Dict[str, List] = {}

        self.events = {
            "network_crisis": 0,
            "device_offline": 0,
            "recoveries":     0,
            "new_devices":    0,
        }
        self._last_discovery = 0

        # Inicializar dispositivos fijos
        for did, info in FIXED_DEVICES.items():
            self.devices[did] = {
                "ip":         info["ip"],
                "ping":       info["ping"],
                "name":       info["name"],
                "mac":        "—",
                "hostname":   info["ip"],
                "fixed":      True,
                "tipo":       did,
                "first_seen": datetime.now().isoformat(),
                "last_seen":  datetime.now().isoformat(),
            }

        print("🌿 ASPR Live v6.0 — Ramiro · moteroenchilado@gmail.com")
        print(f"   Fijos    : gateway={GATEWAY_IP} | laptop→{LAPTOP_PING} | ps4={PS4_IP}")
        print(f"   Discovery: ARP scan cada {DISCOVERY_EVERY}s — detecta cualquier dispositivo WiFi")
        print(f"   Dashboard: http://localhost:{DASHBOARD_PORT}\n")

    # ── LOG ───────────────────────────────────────────────────
    def _log(self, msg: str, kind: str = "info"):
        e = {"t": datetime.now().strftime("%H:%M:%S"), "msg": msg, "kind": kind}
        self.log.appendleft(e)
        icon = {"info":"·","ok":"✓","warn":"⚠","crisis":"🔴",
                "net":"🌐","device":"📡","new":"🆕"}.get(kind, "·")
        print(f"  [{e['t']}] {icon} {msg}")

    # ── AUTO-DISCOVERY ────────────────────────────────────────
    def _run_discovery(self):
        """Escanea ARP y agrega dispositivos nuevos al mapa."""
        found = scan_arp(GATEWAY_IP)
        with self._lock:
            known_ips = {info["ip"] for did, info in self.devices.items()}

        for dev in found:
            ip  = dev["ip"]
            mac = dev["mac"]
            hostname = dev["hostname"]

            # Evitar duplicar fijos
            with self._lock:
                already = any(
                    info["ip"] == ip
                    for info in self.devices.values()
                )
            if already:
                # Actualizar last_seen y mac si lo tenemos
                with self._lock:
                    for did, info in self.devices.items():
                        if info["ip"] == ip:
                            info["last_seen"] = datetime.now().isoformat()
                            if info["mac"] == "—" and mac != "??:??:??:??:??:??":
                                info["mac"] = mac
                continue

            # Dispositivo nuevo — clasificar
            tipo, name = classify_by_mac(mac)
            if tipo == "unknown":
                result = classify_by_hostname(hostname)
                if result:
                    tipo, name = result

            # Generar did único
            did = f"{tipo}_{ip.replace('.', '_')}"
            # Si ya existe un did igual (raro pero posible), agregar sufijo
            while did in self.devices:
                did += "_x"

            # Nombre con IP para distinguir múltiples del mismo tipo
            full_name = f"{name} ({ip.split('.')[-1]})"

            device_info = {
                "ip":         ip,
                "ping":       ip,
                "name":       full_name,
                "mac":        mac,
                "hostname":   hostname,
                "fixed":      False,
                "tipo":       tipo,
                "first_seen": datetime.now().isoformat(),
                "last_seen":  datetime.now().isoformat(),
            }

            with self._lock:
                self.devices[did] = device_info
                self.events["new_devices"] += 1

            self._log(f"Nuevo: {full_name} · {ip} · MAC {mac[:11]}", "new")

            # Registrar en vault
            self.vault.write({
                "event":      "device_discovered",
                "device_id":  did,
                "ip":         ip,
                "mac":        mac,
                "hostname":   hostname,
                "name":       full_name,
                "tipo":       tipo,
                "timestamp":  datetime.now().isoformat(),
            })

    # ── CICLO DE OBSERVACIÓN ──────────────────────────────────
    def _observe_cycle(self):
        self.cycle += 1

        # Discovery cada N segundos
        if time.time() - self._last_discovery > DISCOVERY_EVERY:
            self._run_discovery()
            self._last_discovery = time.time()

        # Snapshot de dispositivos activos
        with self._lock:
            devices_snapshot = dict(self.devices)

        # Ping a todos
        results = {}
        for did, info in devices_snapshot.items():
            results[did] = ping_host(info["ping"])

        # Detectar crisis de red
        fallen = [did for did, (lat, loss) in results.items()
                  if lat >= 500 or loss >= 100]
        is_nc = len(fallen) >= NETWORK_CRISIS_THRESHOLD

        if is_nc and len(fallen) >= 2:
            self.events["network_crisis"] += 1
            names = [devices_snapshot[d]["name"] for d in fallen[:3]]
            self._log(f"CRISIS RED — {len(fallen)} dispositivos sin respuesta: {', '.join(names)}", "net")

        gw_lat, _ = results.get("gateway", (999, 100))
        gateway_ok = gw_lat < 500

        # Obtener estados previos
        prev = {
            did: (self.balancer.latest(did).is_reachable
                  if self.balancer.latest(did) else True)
            for did in devices_snapshot
        }

        for did, info in devices_snapshot.items():
            lat, loss = results[did]
            is_r = lat < 500 and loss < 100
            name = info["name"]

            metric = DeviceMetric(
                latency_ms=lat, packet_loss_pct=loss,
                timestamp=time.time(), is_reachable=is_r,
                anchor=gateway_ok, network_crisis=is_nc,
            )
            self.balancer.record(did, metric)

            was = prev.get(did, True)
            if not is_r and was:
                if not is_nc:
                    self.events["device_offline"] += 1
                    self._log(f"{name} offline — lat:{lat:.0f}ms loss:{loss:.0f}%", "crisis")
            elif is_r and not was:
                self.events["recoveries"] += 1
                self._log(f"{name} recuperado — lat:{lat:.0f}ms", "ok")
            elif loss > 20 and is_r:
                self._log(f"{name} pérdida alta: {loss:.0f}%", "warn")
            elif lat > 150 and is_r:
                self._log(f"{name} latencia alta: {lat:.0f}ms", "warn")
            elif self.cycle % 15 == 0 and is_r:
                self._log(f"{name} OK — lat:{lat:.0f}ms", "ok")

            # Vault + historial cada 5 ciclos
            if self.cycle % 5 == 0:
                kf = self.balancer.karma(did)
                self.vault.write({
                    "event":            "observation",
                    "cycle":            self.cycle,
                    "device_id":        did,
                    "ip":               info["ip"],
                    "ping_target":      info["ping"],
                    "mac":              info.get("mac", "—"),
                    "tipo":             info.get("tipo", "unknown"),
                    "latency_ms":       round(lat, 2),
                    "packet_loss_pct":  round(loss, 2),
                    "is_reachable":     is_r,
                    "network_crisis":   is_nc,
                    "karma":            kf,
                })
                with self._lock:
                    if did not in self.karma_history:
                        self.karma_history[did] = []
                    self.karma_history[did].append({
                        "t":    datetime.now().strftime("%H:%M:%S"),
                        "kf":   kf,
                        "lat":  round(lat, 1),
                        "loss": round(loss, 1),
                        "nc":   is_nc,
                    })
                    if len(self.karma_history[did]) > 120:
                        self.karma_history[did] = self.karma_history[did][-120:]

    # ── ESTADO PARA EL DASHBOARD ──────────────────────────────
    def get_state(self) -> Dict:
        with self._lock:
            devs_out = {}
            for did, info in self.devices.items():
                latest = self.balancer.latest(did)
                kf     = self.balancer.karma(did)
                ct     = None
                if latest and not latest.is_reachable:
                    ct = "red" if latest.network_crisis else "dispositivo"
                devs_out[did] = {
                    "id":         did,
                    "name":       info["name"],
                    "ip":         info["ip"],
                    "mac":        info.get("mac", "—"),
                    "hostname":   info.get("hostname", ""),
                    "tipo":       info.get("tipo", "unknown"),
                    "fixed":      info.get("fixed", False),
                    "first_seen": info.get("first_seen", ""),
                    "karma":      kf,
                    "components": self.balancer.components(did),
                    "latency":    latest.latency_ms      if latest else None,
                    "loss":       latest.packet_loss_pct if latest else None,
                    "online":     latest.is_reachable    if latest else False,
                    "crisis_type": ct,
                    "history":    self.karma_history.get(did, [])[-60:],
                }
            return {
                "version":       "6.0",
                "email":         "moteroenchilado@gmail.com",
                "github":        "ramigardner",
                "gateway":       GATEWAY_IP,
                "cycle":         self.cycle,
                "vault_entries": self.vault.count(),
                "vault_ok":      self.vault.verify_integrity(),
                "devices":       devs_out,
                "log":           list(self.log)[:30],
                "events":        self.events,
                "timestamp":     datetime.now().isoformat(),
            }

    def reset(self):
        self.balancer.reset()
        self.vault.clear()
        with self._lock:
            self.karma_history.clear()
            self.cycle = 0
            self.log.clear()
            self.events = {"network_crisis":0,"device_offline":0,"recoveries":0,"new_devices":0}
            # Limpiar dispositivos descubiertos, mantener fijos
            to_del = [did for did, info in self.devices.items() if not info.get("fixed")]
            for did in to_del:
                del self.devices[did]
        self._log("Sistema reiniciado — dispositivos fijos mantenidos", "ok")

    def run_observer(self):
        self._running = True
        self._log("Capa 1 activa — Observer ICMP + ARP auto-discovery", "ok")
        # Discovery inmediato al arrancar
        self._run_discovery()
        self._last_discovery = time.time()
        while self._running:
            try:
                self._observe_cycle()
            except Exception as e:
                self._log(f"Error ciclo {self.cycle}: {e}", "warn")
            time.sleep(OBSERVE_EVERY)

    def stop(self):
        self._running = False
        self.vault.flush()
        self._log("Observer detenido. Vault guardado.", "ok")


# ============================================================
# DASHBOARD HTML v6
# ============================================================
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ASPR Live v6 — Red Real</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap" rel="stylesheet">
<style>
:root{--bg:#06090f;--s1:#0d1117;--s2:#161b22;--border:#21262d;--text:#e6edf3;--muted:#8b949e;
  --blue:#58a6ff;--green:#3fb950;--yellow:#d29922;--red:#f85149;--purple:#bc8cff;--orange:#ffa500;--teal:#39d353}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Syne',sans-serif;background:var(--bg);color:var(--text);min-height:100vh}
body::before{content:'';position:fixed;inset:0;pointer-events:none;z-index:0;
  background:radial-gradient(ellipse at 10% 15%,rgba(88,166,255,.07) 0%,transparent 50%),
             radial-gradient(ellipse at 90% 85%,rgba(188,140,255,.05) 0%,transparent 50%)}
.wrap{max-width:1400px;margin:0 auto;padding:1.5rem;position:relative;z-index:1}
header{display:flex;align-items:center;justify-content:space-between;padding-bottom:1.2rem;
  border-bottom:1px solid var(--border);margin-bottom:1.2rem;flex-wrap:wrap;gap:.75rem}
.logo{display:flex;align-items:center;gap:.85rem}
.logo-icon{width:42px;height:42px;border-radius:10px;font-size:1.25rem;
  background:linear-gradient(135deg,#1f6feb,#8957e5);
  display:flex;align-items:center;justify-content:center;box-shadow:0 0 16px rgba(31,111,235,.35)}
h1{font-size:1.4rem;font-weight:800;letter-spacing:-.3px}
h1 span{color:var(--blue)}
.sub{font-family:'Space Mono',monospace;font-size:.58rem;color:var(--muted);margin-top:.1rem}
.sub a{color:var(--purple);text-decoration:none}
.hright{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}
.badge{font-family:'Space Mono',monospace;font-size:.58rem;padding:.28rem .7rem;border-radius:999px;
  background:rgba(63,185,80,.12);color:var(--green);border:1px solid rgba(63,185,80,.25)}
.badge.warn{background:rgba(248,81,73,.12);color:var(--red);border-color:rgba(248,81,73,.3)}
.badge.net{background:rgba(255,165,0,.12);color:var(--orange);border-color:rgba(255,165,0,.3)}
.btn{font-family:'Space Mono',monospace;font-size:.58rem;padding:.28rem .7rem;border-radius:999px;
  cursor:pointer;background:rgba(88,166,255,.1);color:var(--blue);
  border:1px solid rgba(88,166,255,.3);transition:all .2s}
.btn:hover{background:rgba(88,166,255,.2)}
/* STATUS BAR */
.sbar{display:flex;gap:.6rem;margin-bottom:1rem;flex-wrap:wrap}
.ss{background:var(--s1);border:1px solid var(--border);border-radius:10px;padding:.6rem .85rem;flex:1;min-width:110px}
.ssl{font-family:'Space Mono',monospace;font-size:.53rem;color:var(--muted);text-transform:uppercase;letter-spacing:.7px;margin-bottom:.2rem}
.ssv{font-size:1.05rem;font-weight:800}
.ssv.g{color:var(--green)}.ssv.y{color:var(--yellow)}.ssv.r{color:var(--red)}.ssv.t{color:var(--teal)}
/* EVENTS */
.ebar{display:flex;gap:.6rem;margin-bottom:1rem;flex-wrap:wrap}
.ev{background:var(--s1);border:1px solid var(--border);border-radius:8px;
  padding:.5rem .8rem;flex:1;min-width:100px;display:flex;align-items:center;gap:.5rem}
.ev-n{font-size:.9rem;font-weight:800}.ev-l{font-family:'Space Mono',monospace;font-size:.52rem;color:var(--muted)}
/* FILTROS */
.filters{display:flex;gap:.5rem;margin-bottom:.85rem;flex-wrap:wrap;align-items:center}
.filter-label{font-family:'Space Mono',monospace;font-size:.58rem;color:var(--muted)}
.fbtn{font-family:'Space Mono',monospace;font-size:.55rem;padding:.22rem .6rem;border-radius:999px;
  cursor:pointer;background:transparent;color:var(--muted);border:1px solid var(--border);transition:all .2s}
.fbtn.active{background:rgba(88,166,255,.15);color:var(--blue);border-color:rgba(88,166,255,.4)}
.fbtn:hover{border-color:var(--blue);color:var(--blue)}
/* DEVICE CARDS */
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:.85rem;margin-bottom:1rem}
.card{background:var(--s1);border:1px solid var(--border);border-radius:14px;padding:1.05rem;
  position:relative;overflow:hidden;transition:border-color .2s,transform .15s}
.card:hover{border-color:var(--blue);transform:translateY(-2px)}
.card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px}
.card.online::before{background:var(--green)}.card.offline::before{background:var(--red)}
.card.nc::before{background:var(--orange)}.card.new-dev::before{background:var(--teal)}
.dhead{display:flex;align-items:center;justify-content:space-between;margin-bottom:.75rem}
.dname{font-size:.88rem;font-weight:700}.dip{font-family:'Space Mono',monospace;font-size:.55rem;color:var(--muted)}
.dmac{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);opacity:.7}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;margin-right:.3rem}
.dot.on{background:var(--green);box-shadow:0 0 5px var(--green)}
.dot.off{background:var(--red)}.dot.net{background:var(--orange);box-shadow:0 0 5px var(--orange)}
.dot.new{background:var(--teal);box-shadow:0 0 5px var(--teal);animation:newpulse 2s infinite}
@keyframes newpulse{0%,100%{opacity:1}50%{opacity:.4}}
.spill{font-family:'Space Mono',monospace;font-size:.52rem;padding:.15rem .5rem;border-radius:999px}
.spill.on{background:rgba(63,185,80,.12);color:var(--green);border:1px solid rgba(63,185,80,.3)}
.spill.off{background:rgba(248,81,73,.12);color:var(--red);border:1px solid rgba(248,81,73,.3)}
.spill.net{background:rgba(255,165,0,.12);color:var(--orange);border:1px solid rgba(255,165,0,.3)}
.spill.new{background:rgba(57,211,83,.12);color:var(--teal);border:1px solid rgba(57,211,83,.3)}
.tag-fixed{font-family:'Space Mono',monospace;font-size:.45rem;padding:.1rem .35rem;border-radius:999px;
  background:rgba(88,166,255,.1);color:var(--blue);border:1px solid rgba(88,166,255,.2);margin-left:.3rem}
.mets{display:grid;grid-template-columns:1fr 1fr;gap:.45rem;margin-bottom:.75rem}
.met{background:var(--s2);border-radius:7px;padding:.45rem .65rem}
.met-l{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);margin-bottom:.1rem}
.met-v{font-size:.95rem;font-weight:700}
.kbar-wrap{margin-bottom:.65rem}
.kbar-label{font-family:'Space Mono',monospace;font-size:.53rem;color:var(--muted);
  margin-bottom:.2rem;display:flex;justify-content:space-between}
.kbar-bg{background:var(--s2);border-radius:3px;height:6px;overflow:hidden}
.kbar-fill{height:100%;border-radius:3px;transition:width .5s ease}
.comps{margin-bottom:.65rem}
.crow{display:flex;align-items:center;gap:.38rem;margin-bottom:.22rem}
.cname{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);width:60px;flex-shrink:0}
.cbg{flex:1;background:var(--s2);border-radius:3px;height:4px;overflow:hidden}
.cfill{height:100%;border-radius:3px}
.cval{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);width:28px;text-align:right}
.minichart{margin-top:.5rem}
.mc-t{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);margin-bottom:.22rem}
.mc-w{height:55px}
/* LOG */
.logcard{background:var(--s1);border:1px solid var(--border);border-radius:12px;
  padding:.85rem 1rem;margin-bottom:1rem;max-height:200px;overflow-y:auto}
.logtitle{font-size:.7rem;font-weight:700;color:var(--muted);margin-bottom:.45rem}
.logrow{font-family:'Space Mono',monospace;font-size:.57rem;
  padding:.13rem 0;border-bottom:1px solid rgba(33,38,45,.5);display:flex;gap:.45rem}
.logt{color:var(--purple);flex-shrink:0}.logm{color:var(--muted)}
.logm.ok{color:var(--green)}.logm.warn{color:var(--yellow)}
.logm.crisis{color:var(--red)}.logm.net{color:var(--orange)}.logm.new{color:var(--teal)}
.logcard::-webkit-scrollbar{width:3px}
.logcard::-webkit-scrollbar-thumb{background:var(--border);border-radius:2px}
footer{border-top:1px solid var(--border);padding-top:.85rem;margin-top:.4rem;
  display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.4rem;
  font-family:'Space Mono',monospace;font-size:.55rem;color:var(--muted)}
.vbadge{background:rgba(63,185,80,.1);color:var(--green);
  border:1px solid rgba(63,185,80,.25);padding:.25rem .6rem;border-radius:999px}
@media(max-width:650px){.grid{grid-template-columns:1fr}}
</style>
</head>
<body><div class="wrap">
<header>
  <div class="logo">
    <div class="logo-icon">🌿</div>
    <div>
      <h1>ASPR Live <span>v6</span> — Red Real</h1>
      <div class="sub">
        <a href="https://github.com/ramigardner">ramigardner</a> ·
        <a href="mailto:moteroenchilado@gmail.com">moteroenchilado@gmail.com</a> · MIT
      </div>
    </div>
  </div>
  <div class="hright">
    <button class="btn" onclick="resetSim()">↺ Reiniciar</button>
    <div class="badge" id="hbadge">⬤ Iniciando…</div>
  </div>
</header>

<div class="sbar">
  <div class="ss"><div class="ssl">Dispositivos</div><div class="ssv" id="s-dev">0</div></div>
  <div class="ss"><div class="ssl">Online</div><div class="ssv g" id="s-on">0</div></div>
  <div class="ss"><div class="ssl">Nuevos</div><div class="ssv t" id="s-new">0</div></div>
  <div class="ss"><div class="ssl">Ciclo</div><div class="ssv" id="s-cyc">0</div></div>
  <div class="ss"><div class="ssl">Vault</div><div class="ssv" id="s-vlt">0</div></div>
  <div class="ss"><div class="ssl">Gateway</div><div class="ssv" id="s-gw" style="font-size:.72rem">—</div></div>
</div>

<div class="ebar">
  <div class="ev"><span>🌐</span><div><div class="ev-n" id="ev-net" style="color:var(--orange)">0</div><div class="ev-l">Crisis de red</div></div></div>
  <div class="ev"><span>📡</span><div><div class="ev-n" id="ev-dev" style="color:var(--red)">0</div><div class="ev-l">Dispositivo offline</div></div></div>
  <div class="ev"><span>✅</span><div><div class="ev-n" id="ev-rec" style="color:var(--green)">0</div><div class="ev-l">Recuperaciones</div></div></div>
  <div class="ev"><span>🆕</span><div><div class="ev-n" id="ev-new" style="color:var(--teal)">0</div><div class="ev-l">Dispositivos nuevos</div></div></div>
  <div class="ev" style="flex:2"><span>🔒</span>
    <div><div class="ev-n" id="ev-int" style="font-size:.78rem;color:var(--green)">Vault íntegro</div>
         <div class="ev-l">LocIVault · hash encadenado</div></div></div>
</div>

<div class="filters">
  <span class="filter-label">Filtrar:</span>
  <button class="fbtn active" onclick="setFilter('all')" id="f-all">Todos</button>
  <button class="fbtn" onclick="setFilter('fixed')" id="f-fixed">📌 Fijos</button>
  <button class="fbtn" onclick="setFilter('online')" id="f-online">🟢 Online</button>
  <button class="fbtn" onclick="setFilter('offline')" id="f-offline">🔴 Offline</button>
  <button class="fbtn" onclick="setFilter('new')" id="f-new">🆕 Descubiertos</button>
</div>

<div class="grid" id="dgrid">
  <div class="card" style="opacity:.3;display:flex;align-items:center;justify-content:center;min-height:160px">
    <span style="font-family:'Space Mono',monospace;font-size:.62rem;color:var(--muted)">Escaneando red…</span>
  </div>
</div>

<div class="logcard">
  <div class="logtitle">📋 Log de observación en vivo</div>
  <div id="loglist"></div>
</div>

<footer>
  <span>KF=M×0.30+C×0.25+A×0.20+E×0.15+R×0.10 · Auto-discovery ARP · Laptop→8.8.8.8 · ramigardner/aspr-live</span>
  <div class="vbadge" id="vbadge">🔒 Vault íntegro</div>
</footer>
</div>

<script>
const CK=['memory','cycles','anchor','efficiency','correction'];
const CL=['Memoria','Ciclos','Anclaje','Efic.','Correc.'];
let charts={}, allDevices={}, activeFilter='all';

const kc=kf=>kf>=.75?'#3fb950':kf>=.5?'#d29922':'#f85149';
const lc=v=>v==null?'#8b949e':v<50?'#3fb950':v<150?'#d29922':'#f85149';
const xc=v=>v==null?'#8b949e':v<5?'#3fb950':v<30?'#d29922':'#f85149';

function setFilter(f){
  activeFilter=f;
  ['all','fixed','online','offline','new'].forEach(x=>{
    document.getElementById('f-'+x).className='fbtn'+(x===f?' active':'');
  });
  renderDevices(allDevices);
}

function shouldShow(d){
  if(activeFilter==='all')    return true;
  if(activeFilter==='fixed')  return d.fixed;
  if(activeFilter==='online') return d.online;
  if(activeFilter==='offline')return !d.online;
  if(activeFilter==='new')    return !d.fixed;
  return true;
}

function renderDevices(devs){
  allDevices=devs;
  const grid=document.getElementById('dgrid');
  const ids=Object.keys(devs).filter(id=>shouldShow(devs[id]));
  if(!ids.length){
    grid.innerHTML='<div style="font-family:Space Mono,monospace;font-size:.62rem;color:var(--muted);padding:2rem;text-align:center">Sin dispositivos en este filtro</div>';
    return;
  }
  const ph=grid.querySelector('.card:not([id])');if(ph)ph.remove();

  // Remover cards que ya no están en el filtro
  grid.querySelectorAll('.card[id]').forEach(c=>{
    const id=c.id.replace('card-','');
    if(!ids.includes(id)){c.remove();if(charts[id]){charts[id].destroy();delete charts[id];}}
  });

  ids.forEach(id=>{
    const d=devs[id],kf=d.karma,cc=kc(kf),online=d.online;
    const isNC=d.crisis_type==='red';
    const isNew=!d.fixed;
    let card=document.getElementById('card-'+id);
    if(!card){card=document.createElement('div');card.id='card-'+id;grid.appendChild(card);}
    card.className='card '+(online?'online':isNC?'nc':'offline')+(isNew?' new-dev':'');

    const lat  = d.latency!=null?d.latency.toFixed(1)+' ms':'—';
    const loss = d.loss!=null?d.loss.toFixed(1)+' %':'—';
    const dotCls = online?'on':isNC?'net':'off';
    const pillCls = online?'on':isNC?'net':'off';
    const pillTxt = online?'ONLINE':isNC?'CRISIS RED':'OFFLINE';
    const fixTag  = d.fixed?'<span class="tag-fixed">fijo</span>':'<span class="tag-fixed" style="border-color:rgba(57,211,83,.3);color:var(--teal)">auto</span>';
    const macTxt  = d.mac && d.mac!=='—'?`<div class="dmac">${d.mac}</div>`:'';

    const comps=CK.map((k,i)=>{
      const v=(d.components&&d.components[k])||0;
      return `<div class="crow"><span class="cname">${CL[i]}</span>
        <div class="cbg"><div class="cfill" style="width:${Math.round(v*100)}%;background:${cc}"></div></div>
        <span class="cval">${v.toFixed(2)}</span></div>`;
    }).join('');

    const hist=d.history||[];

    card.innerHTML=`
      <div class="dhead">
        <div>
          <div class="dname"><span class="dot ${dotCls}"></span>${d.name}${fixTag}</div>
          <div class="dip">${d.ip}${d.hostname&&d.hostname!==d.ip?' · '+d.hostname.split('.')[0]:''}</div>
          ${macTxt}
        </div>
        <span class="spill ${pillCls}">${pillTxt}</span>
      </div>
      <div class="mets">
        <div class="met"><div class="met-l">Latencia</div>
          <div class="met-v" style="color:${lc(d.latency)}">${lat}</div></div>
        <div class="met"><div class="met-l">Paq. perdidos</div>
          <div class="met-v" style="color:${xc(d.loss)}">${loss}</div></div>
      </div>
      <div class="kbar-wrap">
        <div class="kbar-label"><span>Karma Factor</span>
          <span style="color:${cc};font-family:'Space Mono',monospace;font-size:.63rem">${kf.toFixed(4)}</span></div>
        <div class="kbar-bg"><div class="kbar-fill" style="width:${Math.round(kf*100)}%;background:${cc}"></div></div>
      </div>
      <div class="comps">${comps}</div>
      <div class="minichart">
        <div class="mc-t">KF en el tiempo${isNC?' · 🟠=crisis':''}</div>
        <div class="mc-w"><canvas id="ch-${id}"></canvas></div>
      </div>`;

    setTimeout(()=>{
      const ctx=document.getElementById('ch-'+id);if(!ctx)return;
      if(charts[id]){charts[id].destroy();delete charts[id];}
      charts[id]=new Chart(ctx,{type:'line',data:{
        labels:hist.map(h=>h.t),
        datasets:[{data:hist.map(h=>h.kf),borderColor:cc,backgroundColor:cc+'15',
          pointBackgroundColor:hist.map(h=>h.nc?'#ffa500':cc),
          pointRadius:hist.map(h=>h.nc?3:0),
          fill:true,tension:.4,borderWidth:1.5}]},
        options:{responsive:true,maintainAspectRatio:false,animation:false,
          plugins:{legend:{display:false},tooltip:{callbacks:{label:c=>{
            const h=hist[c.dataIndex];
            return `KF:${c.raw.toFixed(3)} lat:${h?.lat}ms${h?.nc?' [NET]':''}`;
          }}}},scales:{x:{display:false},y:{min:0,max:1,display:false}}}});
    },60);
  });
}

function renderLog(log){
  document.getElementById('loglist').innerHTML=log.map(l=>
    `<div class="logrow"><span class="logt">${l.t}</span><span class="logm ${l.kind}">${l.msg}</span></div>`
  ).join('');
}

async function fetchState(){
  try{
    const d=await(await fetch('/api/state')).json();
    const devs=d.devices||{},ids=Object.keys(devs);
    const on=ids.filter(i=>devs[i].online).length;
    const newDevs=ids.filter(i=>!devs[i].fixed).length;
    const ev=d.events||{};

    document.getElementById('s-dev').textContent=ids.length;
    document.getElementById('s-on').textContent=on;
    document.getElementById('s-new').textContent=newDevs;
    document.getElementById('s-cyc').textContent=d.cycle;
    document.getElementById('s-vlt').textContent=d.vault_entries+' reg.';
    document.getElementById('s-gw').textContent=d.gateway;
    document.getElementById('ev-net').textContent=ev.network_crisis||0;
    document.getElementById('ev-dev').textContent=ev.device_offline||0;
    document.getElementById('ev-rec').textContent=ev.recoveries||0;
    document.getElementById('ev-new').textContent=ev.new_devices||0;
    document.getElementById('ev-int').textContent=d.vault_ok?'Vault íntegro':'⚠ Vault error';
    document.getElementById('ev-int').style.color=d.vault_ok?'#3fb950':'#f85149';

    const anyNC=ids.some(i=>devs[i].crisis_type==='red');
    const anyOff=ids.some(i=>!devs[i].online);
    const hb=document.getElementById('hbadge');
    hb.textContent=anyNC?'⬤ Crisis de red':`⬤ ${on}/${ids.length} online`;
    hb.className='badge'+(anyNC?' net':anyOff?' warn':'');
    document.getElementById('vbadge').textContent=d.vault_ok?'🔒 Vault íntegro':'⚠️ Vault error';

    renderDevices(devs);
    renderLog(d.log||[]);
  }catch(e){console.error(e);}
}

async function resetSim(){
  if(!confirm('¿Reiniciar datos? Los dispositivos fijos se mantienen.'))return;
  try{
    await fetch('/api/reset',{method:'POST'});
    Object.values(charts).forEach(c=>c.destroy());charts={};
    document.getElementById('dgrid').innerHTML='';
    fetchState();
  }catch(e){console.error(e);}
}

fetchState();setInterval(fetchState,4000);
</script></body></html>"""


# ============================================================
# SERVIDOR HTTP
# ============================================================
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
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(DASHBOARD_HTML.encode())

        def do_POST(self):
            if self.path == "/api/reset":
                aspr.reset()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):
            pass

    return Handler


# ============================================================
# MAIN
# ============================================================
def main():
    aspr = ASPRLive()
    threading.Thread(target=aspr.run_observer, daemon=True).start()
    server = HTTPServer(("", DASHBOARD_PORT), make_handler(aspr))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    time.sleep(1.5)
    url = f"http://localhost:{DASHBOARD_PORT}"
    print(f"\n🌐 Dashboard: {url}\n   Ctrl+C para detener.\n")
    webbrowser.open(url)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n🛑 Deteniendo ASPR Live…")
        aspr.stop()
        server.shutdown()
        print(f"✅ Vault: {aspr.vault.count()} entradas · íntegro: {aspr.vault.verify_integrity()}")
        print(f"   Dispositivos descubiertos: {aspr.events['new_devices']}")


if __name__ == "__main__":
    main()
