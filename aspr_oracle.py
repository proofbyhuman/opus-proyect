#!/usr/bin/env python3
"""
ASPR Oracle Node v2.0 — Nodo de Verificación de Confianza con Firma Digital
by Ramiro (ramigardner) · MIT · moteroenchilado@gmail.com

NUEVO en v2.0:
  - Dashboard servido desde archivo externo dashboard.html
  - Firma digital Ed25519 en respuestas /verify
  - Generación automática de claves (oracle_private.pem / oracle_public.pem)
  - Preparado para Tailscale Funnel (HTTPS público)
"""

import hashlib
import json
import os
import re
import socket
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
from urllib.parse import urlparse, parse_qs

# Firma digital
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import hashes
import base64

# ============================================================
# CONFIGURACIÓN DE RED (EDITA ESTAS IPs)
# ============================================================
GATEWAY_IP  = "192.168.1.1"       # IP de tu router
LAPTOP_IP   = "192.168.1.6"       # IP de esta máquina
LAPTOP_PING = "8.8.8.8"           # Ping a internet (latencia real)
PS4_IP      = "192.168.1.8"       # IP de consola (opcional)

# Dispositivos fijos que siempre se monitorean
FIXED_DEVICES = {
    "gateway": {"ip": GATEWAY_IP,  "ping": GATEWAY_IP,  "name": "🌐 Modem Claro",      "fixed": True},
    "laptop":  {"ip": LAPTOP_IP,   "ping": LAPTOP_PING, "name": "💻 Laptop → internet", "fixed": True},
    "ps4":     {"ip": PS4_IP,      "ping": PS4_IP,      "name": "🎮 PS4",               "fixed": True},
}

# Pesos del Ghost Balancer
W = {"memory":0.30, "cycles":0.25, "anchor":0.20, "efficiency":0.15, "correction":0.10}
WINDOW_SIZE        = 60
OBSERVE_EVERY      = 3      # segundos entre ciclos
PING_COUNT         = 3
DASHBOARD_PORT     = 7771
VAULT_DIR          = "aspr_vault"
DISCOVERY_EVERY    = 60     # segundos entre escaneos ARP
NETWORK_CRISIS_THRESHOLD = 2

# Archivos de claves
PRIVATE_KEY_FILE = "oracle_private.pem"
PUBLIC_KEY_FILE  = "oracle_public.pem"

# ── Prefijos MAC → tipo de dispositivo ────────────────────
MAC_VENDORS = {
    "70:9e:29":"ps","f8:d0:ac":"ps","28:3f:69":"ps","00:13:a9":"ps",
    "f0:b0:52":"ps","00:04:1f":"ps","00:19:c5":"ps","ac:9b:0a":"ps",
    "00:26:37":"samsung","8c:77:12":"samsung","f4:7b:5e":"samsung",
    "84:25:3f":"samsung","00:12:fb":"samsung","a8:f2:74":"samsung",
    "40:b8:37":"samsung","b0:72:bf":"samsung","cc:07:ab":"samsung",
    "f8:a4:5f":"xiaomi","00:9e:c8":"xiaomi","64:09:80":"xiaomi",
    "d4:97:0b":"xiaomi","34:ce:00":"xiaomi","78:11:dc":"xiaomi",
    "00:1b:63":"apple","00:26:bb":"apple","3c:15:c2":"apple",
    "a4:5e:60":"apple","f0:18:98":"apple","8c:8d:28":"apple",
    "00:1e:75":"lg","a8:23:fe":"lg","78:5d:c8":"lg","cc:2d:8c":"lg",
    "c0:f6:c2":"tcl","00:62:6e":"hisense",
    "b8:3e:59":"roku","d8:31:cf":"roku","08:05:81":"roku",
    "54:60:09":"google","6c:ad:f8":"google","f4:f5:d8":"google",
    "74:75:48":"amazon","00:fc:8b":"amazon","34:d2:70":"amazon",
}
DEVICE_ICONS = {
    "ps": "🎮", "samsung": "📱", "xiaomi":  "📱",
    "apple": "📱", "lg": "📺", "tcl": "📺",
    "hisense": "📺", "roku": "📺", "google": "📺",
    "amazon": "📺", "laptop": "💻", "gateway": "🌐",
    "unknown": "📡",
}

# ============================================================
# UTILIDADES
# ============================================================
def classify_by_mac(mac: str) -> Tuple[str, str]:
    mac_clean = mac.lower().replace("-", ":").strip()
    prefix6 = mac_clean[:8]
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
    try:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), ip]
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=count*3+2, startupinfo=si)
        except AttributeError:
            cmd = ["ping", "-c", str(count), "-W", "2", ip]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=count*3)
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
# AUTO-DISCOVERY (ARP)
# ============================================================
def scan_arp(gateway_ip: str) -> List[Dict]:
    devices = []
    base = ".".join(gateway_ip.split(".")[:3]) + "."
    try:
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            r = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=8, startupinfo=si)
        except AttributeError:
            r = subprocess.run(["arp", "-n"], capture_output=True, text=True, timeout=8)
        for line in r.stdout.splitlines():
            ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
            if not ip_match: continue
            ip = ip_match.group(1)
            if not ip.startswith(base): continue
            last = ip.split(".")[-1]
            if last in ("0", "255") or ip == gateway_ip: continue
            mac_match = re.search(
                r'([0-9a-f]{2}[:\-][0-9a-f]{2}[:\-][0-9a-f]{2}[:\-]'
                r'[0-9a-f]{2}[:\-][0-9a-f]{2}[:\-][0-9a-f]{2})',
                line.lower()
            )
            mac = mac_match.group(1) if mac_match else "??:??:??:??:??:??"
            hostname = ip
            try: hostname = socket.gethostbyaddr(ip)[0]
            except: pass
            devices.append({"ip": ip, "mac": mac, "hostname": hostname})
    except: pass
    return devices

# ============================================================
# LOCIVAULT (Blockchain local)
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
            except:
                self.chain_file.unlink(missing_ok=True)
        return []

    def write(self, data: Dict) -> str:
        with self._lock:
            ts = datetime.now(timezone.utc).isoformat()
            nonce = os.urandom(8).hex()
            ch = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
            ph = self._chain[-1]["entry_hash"] if self._chain else "0"*64
            e = {"index": len(self._chain), "timestamp": ts,
                 "content_hash": ch, "prev_hash": ph, "nonce": nonce, "data": data}
            es = json.dumps({k:v for k,v in e.items() if k!="entry_hash"}, sort_keys=True)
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

    def verify_integrity(self) -> bool:
        with self._lock:
            for i, e in enumerate(self._chain):
                copy = {k:v for k,v in e.items() if k!="entry_hash"}
                if hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest() != e["entry_hash"]:
                    return False
                if i>0 and e["prev_hash"] != self._chain[i-1]["entry_hash"]:
                    return False
            return True

    def get_last_proof(self, device_id: str) -> Optional[Dict]:
        with self._lock:
            for entry in reversed(self._chain):
                if entry.get("data", {}).get("device_id") == device_id:
                    return {
                        "entry_hash": entry["entry_hash"],
                        "cycle": entry["data"]["cycle"],
                        "timestamp": entry["timestamp"]
                    }
        return None

# ============================================================
# GHOST BALANCER
# ============================================================
@dataclass
class DeviceMetric:
    latency_ms: float
    packet_loss_pct: float
    timestamp: float
    is_reachable: bool
    anchor: bool = False
    network_crisis: bool = False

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
        half = len(h)//2
        f = sum(1 for m in h[:half] if m.is_reachable) / half
        s = sum(1 for m in h[half:] if m.is_reachable) / (len(h)-half)
        mem = 1.0 - abs(s-f)
        return round(min(1.0, mem + 0.15) if s>f else mem, 4)

    def _cycles(self, did):
        h = self._h(did)
        return round(sum(1 for m in h if m.is_reachable)/len(h), 4) if h else 0.0

    def _anchor(self, did):
        h = self._h(did)
        return round(sum(1 for m in h if m.anchor)/len(h), 4) if h else 0.0

    def _efficiency(self, did):
        h = self._h(did)
        ok = [m for m in h if m.is_reachable]
        if not ok: return 0.0
        al = sum(m.latency_ms for m in ok)/len(ok)
        ax = sum(m.packet_loss_pct for m in ok)/len(ok)
        return round((max(0, 1-al/200) + max(0, 1-ax/100))/2, 4)

    def _correction(self, did):
        h = self._h(did)
        if len(h) < 2: return 1.0
        failures = recoveries = 0
        for i in range(1, len(h)):
            if not h[i-1].is_reachable and not h[i-1].network_crisis:
                failures += 1
                if h[i].is_reachable: recoveries += 1
        return 1.0 if failures==0 else round(min(1.0, recoveries/failures), 4)

    def karma(self, did):
        return round(
            self._memory(did)*W["memory"] + self._cycles(did)*W["cycles"] +
            self._anchor(did)*W["anchor"] + self._efficiency(did)*W["efficiency"] +
            self._correction(did)*W["correction"], 4)

    def components(self, did):
        return {k: getattr(self, f"_{k}")(did) for k in W}

    def latest(self, did) -> Optional[DeviceMetric]:
        h = self.history.get(did)
        return h[-1] if h else None

# ============================================================
# FIRMA DIGITAL
# ============================================================
def generate_keys():
    """Genera un par de llaves Ed25519 y las guarda en archivos PEM."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    with open(PRIVATE_KEY_FILE, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open(PUBLIC_KEY_FILE, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    return private_key, public_key

def load_keys():
    """Carga las llaves desde archivos; si no existen, las genera."""
    if not (os.path.exists(PRIVATE_KEY_FILE) and os.path.exists(PUBLIC_KEY_FILE)):
        return generate_keys()
    with open(PRIVATE_KEY_FILE, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(PUBLIC_KEY_FILE, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    return private_key, public_key

def sign_data(private_key, data: bytes) -> str:
    """Firma los datos y devuelve la firma en base64."""
    return base64.b64encode(private_key.sign(data)).decode('ascii')

def get_public_key_pem(public_key) -> str:
    """Devuelve la clave pública en formato PEM (string)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('ascii')

# ============================================================
# ASPR ORACLE NODE v2
# ============================================================
class ASPROracleNode:
    def __init__(self):
        self.vault = LocIVault()
        self.balancer = GhostBalancer()
        self.log = deque(maxlen=200)
        self.cycle = 0
        self._running = False
        self._lock = threading.Lock()
        self.devices: Dict[str, Dict] = {}
        self.karma_history: Dict[str, List] = {}
        self.events = {"network_crisis":0,"device_offline":0,"recoveries":0,"new_devices":0}
        self._last_discovery = 0
        self.start_time = datetime.now(timezone.utc)

        # Cargar llaves de firma
        self.private_key, self.public_key = load_keys()
        self.public_pem = get_public_key_pem(self.public_key)

        # Inicializar dispositivos fijos
        for did, info in FIXED_DEVICES.items():
            self.devices[did] = {
                "ip": info["ip"], "ping": info["ping"], "name": info["name"],
                "mac": "—", "hostname": info["ip"], "fixed": True, "tipo": did,
                "first_seen": datetime.now().isoformat(), "last_seen": datetime.now().isoformat(),
            }

        print("🌿 ASPR Oracle Node v2.0 — Ramiro · moteroenchilado@gmail.com")
        print(f"   Fijos: gateway={GATEWAY_IP} | laptop→{LAPTOP_PING} | ps4={PS4_IP}")
        print(f"   Endpoint público /verify con firma digital Ed25519")
        print(f"   Llave pública guardada en {PUBLIC_KEY_FILE}")

    def _log(self, msg: str, kind: str="info"):
        e = {"t": datetime.now().strftime("%H:%M:%S"), "msg": msg, "kind": kind}
        self.log.appendleft(e)
        icon = {"info":"·","ok":"✓","warn":"⚠","crisis":"🔴","net":"🌐","new":"🆕"}.get(kind,"·")
        print(f"  [{e['t']}] {icon} {msg}")

    def _run_discovery(self):
        found = scan_arp(GATEWAY_IP)
        with self._lock:
            known_ips = {info["ip"] for info in self.devices.values()}
        for dev in found:
            ip, mac, hostname = dev["ip"], dev["mac"], dev["hostname"]
            with self._lock:
                already = any(info["ip"]==ip for info in self.devices.values())
            if already:
                with self._lock:
                    for info in self.devices.values():
                        if info["ip"]==ip:
                            info["last_seen"] = datetime.now().isoformat()
                            if info["mac"]=="—" and mac!="??:??:??:??:??:??":
                                info["mac"] = mac
                continue
            tipo, name = classify_by_mac(mac)
            if tipo=="unknown":
                res = classify_by_hostname(hostname)
                if res: tipo, name = res
            did = f"{tipo}_{ip.replace('.','_')}"
            while did in self.devices: did += "_x"
            full_name = f"{name} ({ip.split('.')[-1]})"
            device_info = {
                "ip": ip, "ping": ip, "name": full_name, "mac": mac,
                "hostname": hostname, "fixed": False, "tipo": tipo,
                "first_seen": datetime.now().isoformat(), "last_seen": datetime.now().isoformat(),
            }
            with self._lock:
                self.devices[did] = device_info
                self.events["new_devices"] += 1
            self._log(f"Nuevo: {full_name} · {ip} · MAC {mac[:11]}", "new")
            self.vault.write({
                "event": "device_discovered", "device_id": did,
                "ip": ip, "mac": mac, "hostname": hostname,
                "name": full_name, "tipo": tipo,
                "timestamp": datetime.now().isoformat(),
            })

    def _observe_cycle(self):
        self.cycle += 1
        if time.time() - self._last_discovery > DISCOVERY_EVERY:
            self._run_discovery()
            self._last_discovery = time.time()
        with self._lock:
            snapshot = dict(self.devices)
        results = {did: ping_host(info["ping"]) for did, info in snapshot.items()}
        fallen = [did for did, (lat, loss) in results.items() if lat>=500 or loss>=100]
        is_nc = len(fallen) >= NETWORK_CRISIS_THRESHOLD
        if is_nc and len(fallen)>=2:
            self.events["network_crisis"] += 1
        gw_lat, _ = results.get("gateway", (999,100))
        gateway_ok = gw_lat < 500
        prev = {did: (self.balancer.latest(did).is_reachable if self.balancer.latest(did) else True)
                for did in snapshot}
        for did, info in snapshot.items():
            lat, loss = results[did]
            is_r = lat<500 and loss<100
            metric = DeviceMetric(latency_ms=lat, packet_loss_pct=loss, timestamp=time.time(),
                                  is_reachable=is_r, anchor=gateway_ok, network_crisis=is_nc)
            self.balancer.record(did, metric)
            was = prev.get(did, True)
            if not is_r and was and not is_nc:
                self.events["device_offline"] += 1
            elif is_r and not was:
                self.events["recoveries"] += 1
            if self.cycle % 5 == 0:
                kf = self.balancer.karma(did)
                self.vault.write({
                    "event": "observation", "cycle": self.cycle, "device_id": did,
                    "ip": info["ip"], "ping_target": info["ping"],
                    "mac": info.get("mac","—"), "tipo": info.get("tipo","unknown"),
                    "latency_ms": round(lat,2), "packet_loss_pct": round(loss,2),
                    "is_reachable": is_r, "network_crisis": is_nc, "karma": kf,
                })
                with self._lock:
                    if did not in self.karma_history:
                        self.karma_history[did] = []
                    self.karma_history[did].append({
                        "t": datetime.now().strftime("%H:%M:%S"), "kf": kf,
                        "lat": round(lat,1), "loss": round(loss,1), "nc": is_nc,
                    })
                    if len(self.karma_history[did]) > 120:
                        self.karma_history[did] = self.karma_history[did][-120:]

    def get_state(self) -> Dict:
        with self._lock:
            devs_out = {}
            for did, info in self.devices.items():
                latest = self.balancer.latest(did)
                kf = self.balancer.karma(did)
                ct = None
                if latest and not latest.is_reachable:
                    ct = "red" if latest.network_crisis else "dispositivo"
                devs_out[did] = {
                    "id": did, "name": info["name"], "ip": info["ip"],
                    "mac": info.get("mac","—"), "hostname": info.get("hostname",""),
                    "tipo": info.get("tipo","unknown"), "fixed": info.get("fixed",False),
                    "first_seen": info.get("first_seen",""), "karma": kf,
                    "components": self.balancer.components(did),
                    "latency": latest.latency_ms if latest else None,
                    "loss": latest.packet_loss_pct if latest else None,
                    "online": latest.is_reachable if latest else False,
                    "crisis_type": ct,
                    "history": self.karma_history.get(did,[])[-60:],
                }
            return {
                "version": "Oracle Node 2.0", "email": "moteroenchilado@gmail.com",
                "github": "ramigardner", "gateway": GATEWAY_IP, "cycle": self.cycle,
                "vault_entries": self.vault._chain.__len__(), "vault_ok": self.vault.verify_integrity(),
                "devices": devs_out, "log": list(self.log)[:30], "events": self.events,
                "timestamp": datetime.now().isoformat(),
                "public_key": self.public_pem,
            }

    def run_observer(self):
        self._running = True
        self._log("Observer activo", "ok")
        self._run_discovery()
        self._last_discovery = time.time()
        while self._running:
            try:
                self._observe_cycle()
            except Exception as e:
                self._log(f"Error: {e}", "warn")
            time.sleep(OBSERVE_EVERY)

    def stop(self):
        self._running = False
        self.vault.flush()

# ============================================================
# SERVIDOR HTTP
# ============================================================
def make_handler(oracle: ASPROracleNode):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/state":
                data = json.dumps(oracle.get_state()).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(data)

            elif self.path.startswith("/verify"):
                query = parse_qs(urlparse(self.path).query)
                target_ip = query.get("ip", [None])[0]
                target_did = query.get("device", [None])[0]
                state = oracle.get_state()
                devices = state.get("devices", {})
                result = {
                    "verified_by": "ASPR Oracle Node v2.0",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "query": {"ip": target_ip, "device_id": target_did},
                    "found": False,
                    "vault_status": oracle.vault.verify_integrity(),
                }
                matched_device = None
                matched_did = None
                if target_ip:
                    for did, d in devices.items():
                        if d.get("ip") == target_ip:
                            matched_device, matched_did = d, did
                            break
                if not matched_device and target_did and target_did in devices:
                    matched_device, matched_did = devices[target_did], target_did
                if matched_device:
                    proof = oracle.vault.get_last_proof(matched_did)
                    payload_for_sign = {
                        "device": matched_did,
                        "ip": matched_device["ip"],
                        "karma": matched_device["karma"],
                        "online": matched_device["online"],
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "vault_proof": proof,
                    }
                    payload_bytes = json.dumps(payload_for_sign, sort_keys=True).encode()
                    signature = sign_data(oracle.private_key, payload_bytes)
                    result["found"] = True
                    result["data"] = {
                        "name": matched_device["name"],
                        "ip": matched_device["ip"],
                        "karma": matched_device["karma"],
                        "components": matched_device["components"],
                        "online": matched_device["online"],
                        "latency_ms": matched_device["latency"],
                        "packet_loss_pct": matched_device["loss"],
                        "crisis_type": matched_device.get("crisis_type"),
                        "vault_proof": proof,
                        "signature": signature,
                        "public_key": oracle.public_pem,
                    }
                    self.send_response(200)
                else:
                    result["message"] = "Dispositivo no encontrado."
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(json.dumps(result, indent=2).encode())

            elif self.path.startswith("/probe"):
                # Endpoint combinado: estado del nodo + verificación de dispositivo
                # Diseñado para agentes externos que necesitan una sola llamada
                params = parse_qs(urlparse(self.path).query)
                target_ip = params.get("ip", [None])[0]
                chain = oracle.vault._chain
                last_block = chain[-1] if chain else {}
                vault_ok = oracle.vault.verify_integrity()
                fingerprint = hashlib.sha256(oracle.public_pem.encode()).hexdigest()
                uptime = (datetime.now(timezone.utc) - oracle.start_time).total_seconds()
                ts = datetime.now(timezone.utc).isoformat()

                result = {
                    "node": "ASPR Oracle Node v2.0",
                    "node_fingerprint": fingerprint,
                    "node_status": "healthy" if vault_ok else "degraded",
                    "uptime_seconds": round(uptime),
                    "block_index": last_block.get("index", 0),
                    "total_blocks": len(chain),
                    "vault_integrity": vault_ok,
                    "timestamp": ts,
                }

                if target_ip:
                    devices = oracle.get_state().get("devices", {})
                    matched = next((d for d in devices.values() if d.get("ip") == target_ip), None)
                    if matched:
                        result["target"] = target_ip
                        result["target_name"] = matched["name"]
                        result["local_karma"] = matched["karma"]
                        result["components"] = matched["components"]
                        result["online"] = matched["online"]
                        result["latency_ms"] = matched["latency"]
                        result["packet_loss_pct"] = matched["loss"]
                        result["crisis_type"] = matched.get("crisis_type")
                        result["found"] = True
                    else:
                        result["target"] = target_ip
                        result["found"] = False

                # Firmar el resultado completo
                sign_fields = {
                    "node_fingerprint": result["node_fingerprint"],
                    "block_index": result["block_index"],
                    "vault_integrity": result["vault_integrity"],
                    "timestamp": result["timestamp"],
                    "target": result.get("target"),
                    "local_karma": result.get("local_karma"),
                }
                msg = json.dumps(sign_fields, sort_keys=True, ensure_ascii=False).encode()
                result["signature"] = sign_data(oracle.private_key, msg)
                result["public_key"] = oracle.public_pem
                self._json(200, result)

            elif self.path == "/status":
                chain = oracle.vault._chain
                last_block = chain[-1] if chain else {}
                uptime = (datetime.now(timezone.utc) - oracle.start_time).total_seconds()
                devices = oracle.get_state().get("devices", {})
                online = [d for d in devices.values() if d.get("online")]
                karmas = [d["karma"] for d in devices.values() if "karma" in d]
                healthy_ratio = round(len(online) / len(devices), 3) if devices else 0.0
                avg_karma = round(sum(karmas) / len(karmas), 4) if karmas else 0.0
                vault_ok = oracle.vault.verify_integrity()
                status_str = "healthy" if vault_ok and len(online) > 0 else "degraded"
                fingerprint = hashlib.sha256(oracle.public_pem.encode()).hexdigest()
                self._json(200, {
                    "node": "ASPR Oracle Node v2.0",
                    "status": status_str,
                    "uptime_seconds": round(uptime),
                    "current_block_index": last_block.get("index", 0),
                    "total_blocks": len(chain),
                    "last_block_timestamp": last_block.get("timestamp", ""),
                    "vault_integrity": vault_ok,
                    "monitored_targets": len(devices),
                    "healthy_targets_ratio": healthy_ratio,
                    "recent_karma_average": avg_karma,
                    "observation_interval_seconds": OBSERVE_EVERY,
                    "public_key_fingerprint": fingerprint,
                    "version": "2.0",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })

            # ── /public-key ──────────────────────────────────────
            elif self.path == "/public-key":
                pub_pem = oracle.public_pem
                fingerprint = hashlib.sha256(pub_pem.encode()).hexdigest()
                self._json(200, {
                    "node": "ASPR Oracle Node v2.0",
                    "algorithm": "Ed25519",
                    "public_key_pem": pub_pem,
                    "fingerprint_sha256": fingerprint,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "verify_at": "https://github.com/ramigardner/aspr-gardener#public-key",
                    "note": "Verificá que fingerprint_sha256 coincida con el README antes de confiar.",
                })

            # ── /chain/latest ─────────────────────────────────────
            elif self.path == "/chain/latest":
                chain = oracle.vault._chain
                if not chain:
                    self._json(404, {"error": "chain_empty"})
                else:
                    last = chain[-1]
                    payload = {
                        "node": "ASPR Oracle Node v2.0",
                        "endpoint": "chain/latest",
                        "block_index": last["index"],
                        "entry_hash": last["entry_hash"],
                        "prev_hash": last["prev_hash"],
                        "timestamp": last["timestamp"],
                        "total_blocks": len(chain),
                        "vault_integrity": oracle.vault.verify_integrity(),
                    }
                    msg = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
                    sig = sign_data(oracle.private_key, msg)
                    payload["signature"] = sig
                    payload["public_key"] = oracle.public_pem
                    self._json(200, payload)

            # ── /chain/verify?from=HASH ───────────────────────────
            elif self.path.startswith("/chain/verify"):
                params = parse_qs(urlparse(self.path).query)
                from_hash = params.get("from", [None])[0]
                chain = oracle.vault._chain
                integrity_ok = oracle.vault.verify_integrity()
                ts = datetime.now(timezone.utc).isoformat()
                result = {
                    "node": "ASPR Oracle Node v2.0",
                    "endpoint": "chain/verify",
                    "total_blocks": len(chain),
                    "integrity_ok": integrity_ok,
                    "chain_tip": chain[-1]["entry_hash"] if chain else None,
                    "timestamp": ts,
                }
                if from_hash and chain:
                    found = next((b for b in chain if b["entry_hash"] == from_hash), None)
                    if found:
                        result["from_hash_found"] = True
                        result["from_hash_index"] = found["index"]
                        result["blocks_since"] = len(chain) - 1 - found["index"]
                        result["chain_unbroken"] = integrity_ok
                    else:
                        result["from_hash_found"] = False
                        result["warning"] = "Hash no encontrado. La chain pudo haber sido reseteada."
                summary = {k: v for k, v in result.items()}
                msg = json.dumps(summary, sort_keys=True, ensure_ascii=False).encode()
                result["signature"] = sign_data(oracle.private_key, msg)
                self._json(200, result)

            # ── /chain?last=N ─────────────────────────────────────
            elif self.path.startswith("/chain"):
                params = parse_qs(urlparse(self.path).query)
                try:
                    n = min(int(params.get("last", [10])[0]), 100)
                except (ValueError, IndexError):
                    n = 10
                chain = oracle.vault._chain
                blocks = chain[-n:] if chain else []
                tip = chain[-1]["entry_hash"] if chain else None
                ts = datetime.now(timezone.utc).isoformat()
                summary = {
                    "chain_tip": tip,
                    "total_blocks": len(chain),
                    "returned": len(blocks),
                    "timestamp": ts,
                }
                msg = json.dumps(summary, sort_keys=True, ensure_ascii=False).encode()
                payload = {
                    "node": "ASPR Oracle Node v2.0",
                    "endpoint": "chain",
                    "requested": n,
                    "returned": len(blocks),
                    "total_blocks": len(chain),
                    "chain_tip": tip,
                    "timestamp": ts,
                    "blocks": blocks,
                    "signature": sign_data(oracle.private_key, msg),
                }
                self._json(200, payload)

            else:
                # Servir dashboard desde archivo externo
                try:
                    with open("dashboard.html", "r", encoding="utf-8") as f:
                        html = f.read()
                except:
                    html = "<h1>Dashboard no encontrado</h1>"
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(html.encode())
                except (ConnectionAbortedError, BrokenPipeError):
                    pass  # Cliente cerró la conexión antes de tiempo — normal con Tailscale

        def _json(self, status: int, data: dict):
            """Envía respuesta JSON con CORS habilitado."""
            body = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args): pass
    return Handler

# ============================================================
# MAIN
# ============================================================
def main():
    oracle = ASPROracleNode()
    threading.Thread(target=oracle.run_observer, daemon=True).start()
    server = HTTPServer(("0.0.0.0", DASHBOARD_PORT), make_handler(oracle))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    time.sleep(1.5)
    print(f"\n🌐 Dashboard local: http://localhost:{DASHBOARD_PORT}")
    print(f"🔍 Endpoint verificación: http://<TU_IP_VPN>:{DASHBOARD_PORT}/verify?ip=192.168.1.2")
    webbrowser.open(f"http://localhost:{DASHBOARD_PORT}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n🛑 Deteniendo Oracle Node...")
        oracle.stop()
        server.shutdown()

if __name__ == "__main__":
    main()
