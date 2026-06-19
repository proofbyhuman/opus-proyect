#!/usr/bin/env python3
"""
ASPR Live v4.0 — Red Real
by Ramiro (ramigardner) · MIT · moteroenchilado@gmail.com
"""

import hashlib, json, os, re, subprocess, threading, time, webbrowser
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple

GATEWAY_IP  = "192.168.1.1"
LAPTOP_IP   = "192.168.1.6"
PS4_IP      = "192.168.1.8"
FIXED_DEVICES = {"gateway": GATEWAY_IP, "laptop": LAPTOP_IP, "ps4": PS4_IP}
DEVICE_NAMES  = {"gateway": "🌐 Modem Claro", "laptop": "💻 Laptop", "ps4": "🎮 PS4"}
W = {"memory":0.30,"cycles":0.25,"anchor":0.20,"efficiency":0.15,"correction":0.10}
WINDOW_SIZE = 60; OBSERVE_EVERY = 3; PING_COUNT = 3; DASHBOARD_PORT = 7771; VAULT_DIR = "aspr_vault"
NETWORK_CRISIS_THRESHOLD = 2

# ── PING ──────────────────────────────────────────────────────
def ping_host(ip: str, count: int = PING_COUNT, timeout_ms: int = 2000) -> Tuple[float,float]:
    try:
        cmd = ["ping","-n",str(count),"-w",str(timeout_ms),ip]
        try:
            si = subprocess.STARTUPINFO(); si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            r  = subprocess.run(cmd,capture_output=True,text=True,timeout=count*3+2,startupinfo=si)
        except AttributeError:
            cmd = ["ping","-c",str(count),"-W","2",ip]
            r   = subprocess.run(cmd,capture_output=True,text=True,timeout=count*3)
        out = (r.stdout+r.stderr).lower()
        loss = 100.0
        m = re.search(r'\((\d+)%\s*(?:p[eé]rdid[ao]s?|loss|packet\sloss)\)',out)
        if not m: m = re.search(r'(\d+)%',out)
        if m: loss = float(m.group(1))
        latency = 999.0
        for pat in [r'promedio\s*=\s*(\d+(?:\.\d+)?)\s*ms',r'media\s*=\s*(\d+(?:\.\d+)?)\s*ms',
                    r'average\s*=\s*(\d+(?:\.\d+)?)\s*ms',r'avg[^/]*/(\d+(?:\.\d+)?)',
                    r'tiempo[<>=]+(\d+(?:\.\d+)?)\s*ms',r'time[<>=]+(\d+(?:\.\d+)?)\s*ms']:
            m2 = re.search(pat,out)
            if m2:
                v = float(m2.group(1))
                if 0 < v < 9000: latency = v; break
        if loss >= 100: latency = 999.0
        return latency, loss
    except Exception:
        return 999.0, 100.0

# ── VAULT ─────────────────────────────────────────────────────
class LocIVault:
    def __init__(self, d=VAULT_DIR):
        self.vault_dir = Path(d); self.vault_dir.mkdir(parents=True,exist_ok=True)
        self.chain_file = self.vault_dir/"chain.json"; self._lock = threading.Lock()
        self._chain = self._load()
    def _load(self):
        if self.chain_file.exists():
            try:
                with open(self.chain_file,"r",encoding="utf-8") as f: return json.load(f)
            except Exception: self.chain_file.unlink(missing_ok=True)
        return []
    def write(self, data):
        with self._lock:
            ts=datetime.now(timezone.utc).isoformat(); nonce=os.urandom(8).hex()
            payload=json.dumps(data,sort_keys=True).encode()
            ch=hashlib.sha256(payload).hexdigest()
            ph=self._chain[-1]["entry_hash"] if self._chain else "0"*64
            e={"index":len(self._chain),"timestamp":ts,"content_hash":ch,"prev_hash":ph,"nonce":nonce,"data":data}
            es=json.dumps({k:v for k,v in e.items() if k!="entry_hash"},sort_keys=True)
            e["entry_hash"]=hashlib.sha256(es.encode()).hexdigest()
            self._chain.append(e)
            if len(self._chain)%10==0: self._flush()
            return e["entry_hash"]
    def _flush(self):
        with open(self.chain_file,"w",encoding="utf-8") as f: json.dump(self._chain,f,indent=2)
    def flush(self):
        with self._lock: self._flush()
    def clear(self):
        with self._lock: self._chain=[]; self._flush()
    def count(self): return len(self._chain)
    def verify_integrity(self):
        with self._lock:
            for i,e in enumerate(self._chain):
                copy={k:v for k,v in e.items() if k!="entry_hash"}
                if hashlib.sha256(json.dumps(copy,sort_keys=True).encode()).hexdigest()!=e["entry_hash"]: return False
                if i>0 and e["prev_hash"]!=self._chain[i-1]["entry_hash"]: return False
            return True

# ── GHOST BALANCER ────────────────────────────────────────────
@dataclass
class DeviceMetric:
    latency_ms: float; packet_loss_pct: float; timestamp: float
    is_reachable: bool; anchor: bool=False; network_crisis: bool=False

class GhostBalancer:
    def __init__(self):
        self.history: Dict[str,deque] = {}; self._lock=threading.Lock()
    def record(self,did,metric):
        with self._lock:
            if did not in self.history: self.history[did]=deque(maxlen=WINDOW_SIZE)
            self.history[did].append(metric)
    def _h(self,did): return list(self.history.get(did,[]))
    def _memory(self,did):
        h=self._h(did)
        if len(h)<4: return 0.5
        half=len(h)//2; f=sum(1 for m in h[:half] if m.is_reachable)/half
        s=sum(1 for m in h[half:] if m.is_reachable)/(len(h)-half)
        mem=1.0-abs(s-f); return round(min(1.0,mem+0.15) if s>f else mem,4)
    def _cycles(self,did):
        h=self._h(did); return round(sum(1 for m in h if m.is_reachable)/len(h),4) if h else 0.0
    def _anchor(self,did):
        h=self._h(did); return round(sum(1 for m in h if m.anchor)/len(h),4) if h else 0.0
    def _efficiency(self,did):
        h=self._h(did); ok=[m for m in h if m.is_reachable]
        if not ok: return 0.0
        al=sum(m.latency_ms for m in ok)/len(ok); ax=sum(m.packet_loss_pct for m in ok)/len(ok)
        return round((max(0,1-al/200)+max(0,1-ax/100))/2,4)
    def _correction(self,did):
        h=self._h(did)
        if len(h)<2: return 1.0
        failures=0; recoveries=0
        for i in range(1,len(h)):
            if not h[i-1].is_reachable and not h[i-1].network_crisis:
                failures+=1
                if h[i].is_reachable: recoveries+=1
        return 1.0 if failures==0 else round(min(1.0,recoveries/failures),4)
    def karma(self,did):
        return round(self._memory(did)*W["memory"]+self._cycles(did)*W["cycles"]+
                     self._anchor(did)*W["anchor"]+self._efficiency(did)*W["efficiency"]+
                     self._correction(did)*W["correction"],4)
    def components(self,did):
        return {k:getattr(self,f"_{k}")(did) for k in W}
    def latest(self,did) -> Optional[DeviceMetric]:
        h=self.history.get(did); return h[-1] if h else None
    def reset(self):
        with self._lock: self.history.clear()

# ── ASPR LIVE ─────────────────────────────────────────────────
class ASPRLive:
    def __init__(self):
        self.vault=LocIVault(); self.balancer=GhostBalancer()
        self.karma_history: Dict[str,List]={}
        self.log=deque(maxlen=150); self.cycle=0; self._running=False; self._lock=threading.Lock()
        self.events={"network_crisis":0,"device_offline":0,"recoveries":0}
        print("🌿 ASPR Live v4.0 — Ramiro · moteroenchilado@gmail.com")
        print(f"   Dispositivos: {list(FIXED_DEVICES.keys())}")
        print(f"   Dashboard:    http://localhost:{DASHBOARD_PORT}\n")

    def _log(self,msg,kind="info"):
        e={"t":datetime.now().strftime("%H:%M:%S"),"msg":msg,"kind":kind}
        self.log.appendleft(e)
        icon={"info":"·","ok":"✓","warn":"⚠","crisis":"🔴","net":"🌐","device":"📡"}.get(kind,"·")
        print(f"  [{e['t']}] {icon} {msg}")

    def _observe_cycle(self):
        self.cycle+=1
        results={did: ping_host(ip) for did,ip in FIXED_DEVICES.items()}
        fallen=[did for did,(lat,loss) in results.items() if lat>=500 or loss>=100]
        is_nc=len(fallen)>=NETWORK_CRISIS_THRESHOLD
        if is_nc and fallen:
            self.events["network_crisis"]+=1
            self._log(f"CRISIS DE RED — {len(fallen)}/{len(FIXED_DEVICES)} sin respuesta","net")
        gw_lat,_=results.get("gateway",(999,100)); gateway_ok=gw_lat<500
        prev={did:(self.balancer.latest(did).is_reachable if self.balancer.latest(did) else True)
              for did in FIXED_DEVICES}
        for did,ip in FIXED_DEVICES.items():
            lat,loss=results[did]; is_r=lat<500 and loss<100
            m=DeviceMetric(lat,loss,time.time(),is_r,anchor=gateway_ok,network_crisis=is_nc)
            self.balancer.record(did,m)
            name=DEVICE_NAMES.get(did,did); was=prev.get(did,True)
            if not is_r and was:
                if not is_nc:
                    self.events["device_offline"]+=1
                    self._log(f"{name} offline (propio) lat:{lat:.0f}ms loss:{loss:.0f}%","crisis")
            elif is_r and not was:
                self.events["recoveries"]+=1; self._log(f"{name} recuperado — lat:{lat:.0f}ms","ok")
            elif loss>20 and is_r: self._log(f"{name} pérdida alta: {loss:.0f}%","warn")
            elif lat>150 and is_r:  self._log(f"{name} latencia alta: {lat:.0f}ms","warn")
            elif self.cycle%15==0 and is_r: self._log(f"{name} OK — lat:{lat:.0f}ms","ok")
            if self.cycle%5==0:
                kf=self.balancer.karma(did)
                self.vault.write({"event":"observation","cycle":self.cycle,"device_id":did,
                                  "ip":ip,"latency_ms":round(lat,2),"packet_loss_pct":round(loss,2),
                                  "is_reachable":is_r,"network_crisis":is_nc,"karma":kf})
                with self._lock:
                    if did not in self.karma_history: self.karma_history[did]=[]
                    self.karma_history[did].append({"t":datetime.now().strftime("%H:%M:%S"),
                                                    "kf":kf,"lat":round(lat,1),"loss":round(loss,1),"nc":is_nc})
                    if len(self.karma_history[did])>120: self.karma_history[did]=self.karma_history[did][-120:]

    def get_state(self):
        with self._lock:
            devices={}
            for did,ip in FIXED_DEVICES.items():
                latest=self.balancer.latest(did); kf=self.balancer.karma(did)
                ct=None
                if latest and not latest.is_reachable:
                    ct="red" if latest.network_crisis else "dispositivo"
                devices[did]={"id":did,"name":DEVICE_NAMES.get(did,did),"ip":ip,"karma":kf,
                              "components":self.balancer.components(did),
                              "latency":latest.latency_ms if latest else None,
                              "loss":latest.packet_loss_pct if latest else None,
                              "online":latest.is_reachable if latest else False,
                              "crisis_type":ct,"history":self.karma_history.get(did,[])[-60:]}
            return {"version":"4.0","email":"moteroenchilado@gmail.com","github":"ramigardner",
                    "gateway":GATEWAY_IP,"cycle":self.cycle,"vault_entries":self.vault.count(),
                    "vault_ok":self.vault.verify_integrity(),"devices":devices,
                    "log":list(self.log)[:25],"events":self.events,
                    "timestamp":datetime.now().isoformat()}

    def reset(self):
        self.balancer.reset(); self.vault.clear()
        with self._lock:
            self.karma_history.clear(); self.cycle=0; self.log.clear()
            self.events={"network_crisis":0,"device_offline":0,"recoveries":0}
        self._log("Sistema reiniciado","ok")

    def run_observer(self):
        self._running=True; self._log("Capa 1 activa — Observer ICMP pasivo","ok")
        while self._running:
            try: self._observe_cycle()
            except Exception as e: self._log(f"Error ciclo {self.cycle}: {e}","warn")
            time.sleep(OBSERVE_EVERY)

    def stop(self):
        self._running=False; self.vault.flush(); self._log("Detenido. Vault guardado.","ok")


# ── DASHBOARD HTML ────────────────────────────────────────────
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ASPR Live v4</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap" rel="stylesheet">
<style>
:root{--bg:#06090f;--s1:#0d1117;--s2:#161b22;--border:#21262d;--text:#e6edf3;--muted:#8b949e;
  --blue:#58a6ff;--green:#3fb950;--yellow:#d29922;--red:#f85149;--purple:#bc8cff;--orange:#ffa500}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Syne',sans-serif;background:var(--bg);color:var(--text);min-height:100vh}
body::before{content:'';position:fixed;inset:0;pointer-events:none;z-index:0;
  background:radial-gradient(ellipse at 10% 15%,rgba(88,166,255,.07) 0%,transparent 50%),
             radial-gradient(ellipse at 90% 85%,rgba(188,140,255,.05) 0%,transparent 50%)}
.wrap{max-width:1300px;margin:0 auto;padding:1.5rem;position:relative;z-index:1}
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
.sbar{display:flex;gap:.6rem;margin-bottom:1rem;flex-wrap:wrap}
.ss{background:var(--s1);border:1px solid var(--border);border-radius:10px;
  padding:.6rem .85rem;flex:1;min-width:110px}
.ssl{font-family:'Space Mono',monospace;font-size:.53rem;color:var(--muted);
  text-transform:uppercase;letter-spacing:.7px;margin-bottom:.2rem}
.ssv{font-size:1.05rem;font-weight:800}
.ssv.g{color:var(--green)}.ssv.y{color:var(--yellow)}.ssv.r{color:var(--red)}
.ebar{display:flex;gap:.6rem;margin-bottom:1rem;flex-wrap:wrap}
.ev{background:var(--s1);border:1px solid var(--border);border-radius:8px;
  padding:.5rem .8rem;flex:1;min-width:100px;display:flex;align-items:center;gap:.5rem}
.ev-n{font-size:.9rem;font-weight:800}.ev-l{font-family:'Space Mono',monospace;font-size:.52rem;color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(285px,1fr));gap:.85rem;margin-bottom:1rem}
.card{background:var(--s1);border:1px solid var(--border);border-radius:14px;padding:1.05rem;
  position:relative;overflow:hidden;transition:border-color .2s,transform .15s}
.card:hover{border-color:var(--blue);transform:translateY(-2px)}
.card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px}
.card.online::before{background:var(--green)}.card.offline::before{background:var(--red)}
.card.nc::before{background:var(--orange)}
.dhead{display:flex;align-items:center;justify-content:space-between;margin-bottom:.8rem}
.dname{font-size:.88rem;font-weight:700}.dip{font-family:'Space Mono',monospace;font-size:.56rem;color:var(--muted)}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;margin-right:.3rem}
.dot.on{background:var(--green);box-shadow:0 0 5px var(--green)}
.dot.off{background:var(--red)}.dot.net{background:var(--orange);box-shadow:0 0 5px var(--orange)}
.spill{font-family:'Space Mono',monospace;font-size:.53rem;padding:.15rem .5rem;border-radius:999px}
.spill.on{background:rgba(63,185,80,.12);color:var(--green);border:1px solid rgba(63,185,80,.3)}
.spill.off{background:rgba(248,81,73,.12);color:var(--red);border:1px solid rgba(248,81,73,.3)}
.spill.net{background:rgba(255,165,0,.12);color:var(--orange);border:1px solid rgba(255,165,0,.3)}
.mets{display:grid;grid-template-columns:1fr 1fr;gap:.45rem;margin-bottom:.8rem}
.met{background:var(--s2);border-radius:7px;padding:.45rem .65rem}
.met-l{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);margin-bottom:.1rem}
.met-v{font-size:.95rem;font-weight:700}
.kbar-wrap{margin-bottom:.7rem}
.kbar-label{font-family:'Space Mono',monospace;font-size:.53rem;color:var(--muted);
  margin-bottom:.22rem;display:flex;justify-content:space-between}
.kbar-bg{background:var(--s2);border-radius:3px;height:6px;overflow:hidden}
.kbar-fill{height:100%;border-radius:3px;transition:width .5s ease}
.comps{margin-bottom:.7rem}
.crow{display:flex;align-items:center;gap:.38rem;margin-bottom:.25rem}
.cname{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);width:60px;flex-shrink:0}
.cbg{flex:1;background:var(--s2);border-radius:3px;height:4px;overflow:hidden}
.cfill{height:100%;border-radius:3px}
.cval{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);width:28px;text-align:right}
.minichart{margin-top:.55rem}
.mc-t{font-family:'Space Mono',monospace;font-size:.5rem;color:var(--muted);margin-bottom:.25rem}
.mc-w{height:58px}
.logcard{background:var(--s1);border:1px solid var(--border);border-radius:12px;
  padding:.85rem 1rem;margin-bottom:1rem;max-height:190px;overflow-y:auto}
.logtitle{font-size:.7rem;font-weight:700;color:var(--muted);margin-bottom:.45rem}
.logrow{font-family:'Space Mono',monospace;font-size:.57rem;
  padding:.13rem 0;border-bottom:1px solid rgba(33,38,45,.5);display:flex;gap:.45rem}
.logt{color:var(--purple);flex-shrink:0}.logm{color:var(--muted)}
.logm.ok{color:var(--green)}.logm.warn{color:var(--yellow)}
.logm.crisis{color:var(--red)}.logm.net{color:var(--orange)}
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
      <h1>ASPR Live <span>v4</span> — Red Real</h1>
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
  <div class="ss"><div class="ssl">Ciclo obs.</div><div class="ssv" id="s-cyc">0</div></div>
  <div class="ss"><div class="ssl">Vault</div><div class="ssv" id="s-vlt">0</div></div>
  <div class="ss"><div class="ssl">Gateway</div><div class="ssv" id="s-gw" style="font-size:.75rem">—</div></div>
</div>
<div class="ebar">
  <div class="ev"><span style="font-size:1rem">🌐</span>
    <div><div class="ev-n" id="ev-net" style="color:var(--orange)">0</div><div class="ev-l">Crisis de red</div></div></div>
  <div class="ev"><span style="font-size:1rem">📡</span>
    <div><div class="ev-n" id="ev-dev" style="color:var(--red)">0</div><div class="ev-l">Dispositivo offline</div></div></div>
  <div class="ev"><span style="font-size:1rem">✅</span>
    <div><div class="ev-n" id="ev-rec" style="color:var(--green)">0</div><div class="ev-l">Recuperaciones</div></div></div>
  <div class="ev" style="flex:2"><span style="font-size:1rem">🔒</span>
    <div><div class="ev-n" id="ev-int" style="font-size:.78rem;color:var(--green)">Vault íntegro</div>
         <div class="ev-l">LocIVault · hash encadenado</div></div></div>
</div>
<div class="grid" id="dgrid">
  <div class="card" style="opacity:.3;display:flex;align-items:center;justify-content:center;min-height:180px">
    <span style="font-family:'Space Mono',monospace;font-size:.62rem;color:var(--muted)">Escaneando red…</span>
  </div>
</div>
<div class="logcard">
  <div class="logtitle">📋 Log de observación en vivo</div>
  <div id="loglist"></div>
</div>
<footer>
  <span>KF=M×0.30+C×0.25+A×0.20+E×0.15+R×0.10 · Crisis RED ≠ Offline dispositivo · Capa 1 pasiva · ramigardner/aspr-gardener</span>
  <div class="vbadge" id="vbadge">🔒 Vault íntegro</div>
</footer>
</div>
<script>
const CK=['memory','cycles','anchor','efficiency','correction'];
const CL=['Memoria','Ciclos','Anclaje','Efic.','Correc.'];
let charts={};
const kc=kf=>kf>=.75?'#3fb950':kf>=.5?'#d29922':'#f85149';
const lc=v=>v==null?'#8b949e':v<50?'#3fb950':v<150?'#d29922':'#f85149';
const xc=v=>v==null?'#8b949e':v<5?'#3fb950':v<30?'#d29922':'#f85149';

function renderDevices(devs){
  const grid=document.getElementById('dgrid');
  const ids=Object.keys(devs);
  if(!ids.length)return;
  const ph=grid.querySelector('.card:not([id])');if(ph)ph.remove();
  ids.forEach(id=>{
    const d=devs[id],kf=d.karma,cc=kc(kf),online=d.online;
    const isNC=d.crisis_type==='red',isOwn=d.crisis_type==='dispositivo';
    let card=document.getElementById('card-'+id);
    if(!card){card=document.createElement('div');card.id='card-'+id;grid.appendChild(card);}
    card.className='card '+(online?'online':isNC?'nc':'offline');
    const lat=d.latency!=null?d.latency.toFixed(1)+' ms':'—';
    const loss=d.loss!=null?d.loss.toFixed(1)+' %':'—';
    const dotCls=online?'on':isNC?'net':'off';
    const pillCls=online?'on':isNC?'net':'off';
    const pillTxt=online?'ONLINE':isNC?'CRISIS RED':'OFFLINE';
    const comps=CK.map((k,i)=>{const v=(d.components&&d.components[k])||0;
      return `<div class="crow"><span class="cname">${CL[i]}</span>
        <div class="cbg"><div class="cfill" style="width:${Math.round(v*100)}%;background:${cc}"></div></div>
        <span class="cval">${v.toFixed(2)}</span></div>`;}).join('');
    const hist=d.history||[];
    card.innerHTML=`
      <div class="dhead">
        <div><div class="dname"><span class="dot ${dotCls}"></span>${d.name}</div>
             <div class="dip">${d.ip}</div></div>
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
      <div class="minichart"><div class="mc-t">KF en el tiempo ${isNC?'· 🟠=crisis red':''}</div>
        <div class="mc-w"><canvas id="ch-${id}"></canvas></div></div>`;
    setTimeout(()=>{
      const ctx=document.getElementById('ch-'+id);if(!ctx)return;
      if(charts[id]){charts[id].destroy();delete charts[id];}
      const colors=hist.map(h=>h.nc?'#ffa500':cc);
      charts[id]=new Chart(ctx,{type:'line',data:{labels:hist.map(h=>h.t),datasets:[{
        data:hist.map(h=>h.kf),borderColor:cc,backgroundColor:cc+'15',
        pointBackgroundColor:colors,pointRadius:hist.map(h=>h.nc?3:0),
        fill:true,tension:.4,borderWidth:1.5}]},
        options:{responsive:true,maintainAspectRatio:false,animation:false,
          plugins:{legend:{display:false},tooltip:{callbacks:{label:c=>{
            const h=hist[c.dataIndex];return `KF:${c.raw.toFixed(3)} lat:${h?.lat}ms${h?.nc?' [NET]':''}`;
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
    const ev=d.events||{};
    document.getElementById('s-dev').textContent=ids.length;
    document.getElementById('s-on').textContent=on;
    document.getElementById('s-cyc').textContent=d.cycle;
    document.getElementById('s-vlt').textContent=d.vault_entries+' reg.';
    document.getElementById('s-gw').textContent=d.gateway;
    document.getElementById('ev-net').textContent=ev.network_crisis||0;
    document.getElementById('ev-dev').textContent=ev.device_offline||0;
    document.getElementById('ev-rec').textContent=ev.recoveries||0;
    document.getElementById('ev-int').textContent=d.vault_ok?'Vault íntegro':'⚠ Vault error';
    document.getElementById('ev-int').style.color=d.vault_ok?'#3fb950':'#f85149';
    const anyNC=ids.some(i=>devs[i].crisis_type==='red');
    const anyOff=ids.some(i=>!devs[i].online);
    const hb=document.getElementById('hbadge');
    hb.textContent=anyNC?'⬤ Crisis de red':`⬤ ${on}/${ids.length} online`;
    hb.className='badge'+(anyNC?' net':anyOff?' warn':'');
    document.getElementById('vbadge').textContent=d.vault_ok?'🔒 Vault íntegro':'⚠️ Vault error';
    renderDevices(devs);renderLog(d.log||[]);
  }catch(e){console.error(e);}
}

async function resetSim(){
  if(!confirm('¿Reiniciar todos los datos?'))return;
  try{
    await fetch('/api/reset',{method:'POST'});
    Object.values(charts).forEach(c=>c.destroy());charts={};
    document.getElementById('dgrid').innerHTML='';fetchState();
  }catch(e){console.error(e);}
}

fetchState();setInterval(fetchState,4000);
</script></body></html>"""

# ── HTTP SERVER ───────────────────────────────────────────────
def make_handler(aspr):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path=="/api/state":
                data=json.dumps(aspr.get_state()).encode()
                self.send_response(200); self.send_header("Content-Type","application/json")
                self.send_header("Access-Control-Allow-Origin","*"); self.end_headers(); self.wfile.write(data)
            else:
                self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
                self.end_headers(); self.wfile.write(DASHBOARD_HTML.encode())
        def do_POST(self):
            if self.path=="/api/reset":
                aspr.reset(); self.send_response(200)
                self.send_header("Content-Type","application/json"); self.end_headers()
                self.wfile.write(b'{"ok":true}')
            else:
                self.send_response(404); self.end_headers()
        def log_message(self,*a): pass
    return Handler

def main():
    aspr=ASPRLive()
    threading.Thread(target=aspr.run_observer,daemon=True).start()
    server=HTTPServer(("",DASHBOARD_PORT),make_handler(aspr))
    threading.Thread(target=server.serve_forever,daemon=True).start()
    time.sleep(1.5); url=f"http://localhost:{DASHBOARD_PORT}"
    print(f"\n🌐 Dashboard: {url}\n   Ctrl+C para detener.\n")
    webbrowser.open(url)
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        print("\n🛑 Deteniendo…"); aspr.stop(); server.shutdown()
        print(f"✅ Vault: {aspr.vault.count()} entradas · íntegro: {aspr.vault.verify_integrity()}")

if __name__=="__main__":
    main()
