#!/usr/bin/env python3
"""
ASPR Forensic Module v1.0 — Cadena de Custodia con Firma Digital
by Ramiro (ramigardner) · MIT · moteroenchilado@gmail.com

Basado en la arquitectura de ASPR Oracle Node v2.1-patched.

PROPÓSITO:
  Garantizar la integridad y trazabilidad de evidencia digital mediante:
  - Firma Ed25519 en cada ingesta y evento de custodia
  - Blockchain local (LocIVault) como registro inmutable
  - Validity Score (VS) como métrica de confianza forense
  - NTP sincronizado con time.inti.gob.ar (sandbox federal AR)

SCHEMA:
  ForensicEvidence   — evidencia principal (hash SHA-256 del archivo)
  DeviceInfo         — dispositivo de origen
  AcquisitionInfo    — condiciones de adquisición
  CustodyEvent       — cada transferencia / apertura / análisis

VALIDITY SCORE:
  VS = Integrity×0.35 + Custody×0.30 + Temporality×0.20 + Consistency×0.15

ENDPOINTS:
  POST /forensic/ingest          — ingesta de nueva evidencia
  POST /forensic/custody         — registrar evento de custodia
  GET  /forensic/verify?id=ID    — verificar evidencia por ID
  GET  /forensic/report?id=ID    — reporte completo de evidencia
  GET  /forensic/list            — listado de evidencias registradas
  GET  /status                   — estado del nodo forense
  GET  /public-key               — clave pública Ed25519

SANDBOX FEDERAL:
  URL:  documentbot-qa.bus-justicia.org.ar
  NTP:  time.inti.gob.ar
"""

import hashlib
import json
import os
import threading
import time
import ntplib
import uuid
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs

# Firma digital
import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import (
    load_pem_public_key,
    load_pem_private_key,
    Encoding,
    PublicFormat,
    PrivateFormat,
    NoEncryption,
)
from cryptography.exceptions import InvalidSignature

# ============================================================
# CONFIGURACIÓN
# ============================================================
FORENSIC_PORT    = 7772
VAULT_DIR        = "aspr_forensic_vault"
PRIVATE_KEY_FILE = "forensic_private.pem"
PUBLIC_KEY_FILE  = "forensic_public.pem"
NTP_SERVER       = "time.inti.gob.ar"
SANDBOX_URL      = "documentbot-qa.bus-justicia.org.ar"

CHAIN_RECENT_WINDOW = 500

# Pesos del Validity Score
VS_WEIGHTS = {
    "integrity":   0.35,
    "custody":     0.30,
    "temporality": 0.20,
    "consistency": 0.15,
}

# ============================================================
# NTP — SINCRONIZACIÓN CON INTI
# ============================================================
_ntp_offset: float = 0.0
_ntp_synced: bool  = False

def sync_ntp():
    """Sincroniza offset NTP con time.inti.gob.ar al inicio."""
    global _ntp_offset, _ntp_synced
    try:
        c = ntplib.NTPClient()
        r = c.request(NTP_SERVER, version=3, timeout=5)
        _ntp_offset = r.offset
        _ntp_synced = True
        print(f"  [NTP] Sincronizado con {NTP_SERVER} · offset={_ntp_offset:+.3f}s")
    except Exception as e:
        _ntp_synced = False
        print(f"  [NTP] No se pudo sincronizar con {NTP_SERVER}: {e} · usando reloj local")

def trusted_now() -> str:
    """Timestamp ISO 8601 UTC ajustado con offset NTP."""
    t = time.time() + _ntp_offset
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat()

# ============================================================
# FIRMA DIGITAL (Ed25519) — heredado de Oracle Node v2.1
# ============================================================

def generate_keys(
    private_path: str = PRIVATE_KEY_FILE,
    public_path:  str = PUBLIC_KEY_FILE,
) -> tuple:
    """Genera par Ed25519 nuevo y lo guarda en disco. Retorna (private_key, public_key)."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key  = private_key.public_key()
    with open(private_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption()
        ))
    with open(public_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=Encoding.PEM,
            format=PublicFormat.SubjectPublicKeyInfo
        ))
    print(f"  [Keys] Claves Ed25519 generadas → {private_path} / {public_path}")
    return private_key, public_key

def load_keys(
    private_path: str = PRIVATE_KEY_FILE,
    public_path:  str = PUBLIC_KEY_FILE,
) -> tuple:
    """
    Carga claves desde disco.
    Si no existen, las genera automáticamente.
    Retorna (private_key_object, public_key_object).
    """
    if not (os.path.exists(private_path) and os.path.exists(public_path)):
        return generate_keys(private_path, public_path)
    with open(private_path, "rb") as f:
        private_key = load_pem_private_key(f.read(), password=None)
    with open(public_path, "rb") as f:
        public_key = load_pem_public_key(f.read())
    return private_key, public_key

def sign_data(private_key, data: bytes) -> str:
    return base64.b64encode(private_key.sign(data)).decode("ascii")

def get_public_key_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

def verify_signature(block: Dict[str, Any], public_key_pem: str = None) -> bool:
    """Verifica firma Ed25519 sin mutar el dict original (FIX #2 heredado)."""
    if "signature" not in block:
        return False
    try:
        block_copy = dict(block)
        sig = base64.b64decode(block_copy.pop("signature"))
        pub = block_copy.pop("public_key", public_key_pem)
        if not pub:
            return False
        pk  = load_pem_public_key(pub.encode())
        msg = json.dumps(block_copy, sort_keys=True, ensure_ascii=False).encode()
        pk.verify(sig, msg)
        return True
    except (InvalidSignature, Exception):
        return False

# ============================================================
# LOCIVAULT — Blockchain local (heredado de Oracle Node v2.1)
# ============================================================
class LocIVault:
    """
    Blockchain local con:
    - chain_archive.jsonl : histórico append-only (nunca se reescribe)
    - chain_recent.json   : ventana deslizante de CHAIN_RECENT_WINDOW bloques
    - Flush en cada write (FIX #1)
    """
    def __init__(self, d=VAULT_DIR):
        self.vault_dir    = Path(d)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.chain_file   = self.vault_dir / "chain.json"
        self.archive_file = self.vault_dir / "chain_archive.jsonl"
        self.recent_file  = self.vault_dir / "chain_recent.json"
        self._lock        = threading.Lock()
        self._chain       = self._load()
        self._archive_idx = self._detect_archive_index()

    def _load(self) -> List[Dict]:
        if self.recent_file.exists():
            try:
                with open(self.recent_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                self.recent_file.unlink(missing_ok=True)
        if self.chain_file.exists():
            try:
                with open(self.chain_file, "r", encoding="utf-8") as f:
                    full = json.load(f)
                if full:
                    self._migrate_to_archive(full)
                    recent = full[-CHAIN_RECENT_WINDOW:]
                    with open(self.recent_file, "w", encoding="utf-8") as f:
                        json.dump(recent, f, indent=2)
                    return recent
            except Exception:
                pass
        return []

    def _migrate_to_archive(self, full_chain: List[Dict]):
        if self.archive_file.exists():
            return
        with open(self.archive_file, "a", encoding="utf-8") as f:
            for block in full_chain:
                f.write(json.dumps(block, ensure_ascii=False) + "\n")

    def _detect_archive_index(self) -> int:
        if not self.archive_file.exists():
            return 0
        count = 0
        try:
            with open(self.archive_file, "r", encoding="utf-8") as f:
                for _ in f:
                    count += 1
        except Exception:
            pass
        return count

    def _total_blocks(self) -> int:
        if self._chain:
            return self._chain[-1]["index"] + 1
        return self._archive_idx

    def write(self, data: Dict) -> str:
        with self._lock:
            ts    = trusted_now()
            nonce = os.urandom(8).hex()
            ch    = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
            ph    = self._chain[-1]["entry_hash"] if self._chain else "0" * 64
            e = {
                "index":        self._total_blocks(),
                "timestamp":    ts,
                "content_hash": ch,
                "prev_hash":    ph,
                "nonce":        nonce,
                "data":         data,
            }
            es = json.dumps({k: v for k, v in e.items() if k != "entry_hash"}, sort_keys=True)
            e["entry_hash"] = hashlib.sha256(es.encode()).hexdigest()
            self._chain.append(e)

            try:
                with open(self.archive_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(e, ensure_ascii=False) + "\n")
                self._archive_idx += 1
            except Exception as ex:
                print(f"  [LocIVault] Error archive: {ex}")

            if len(self._chain) > CHAIN_RECENT_WINDOW:
                self._chain = self._chain[-CHAIN_RECENT_WINDOW:]

            self._flush_recent()
            return e["entry_hash"]

    def _flush_recent(self):
        try:
            with open(self.recent_file, "w", encoding="utf-8") as f:
                json.dump(self._chain, f, indent=2, ensure_ascii=False)
                f.flush()
        except Exception as ex:
            print(f"  [LocIVault] Error flush: {ex}")

    def flush(self):
        with self._lock:
            self._flush_recent()

    def verify_integrity(self) -> bool:
        with self._lock:
            for i, e in enumerate(self._chain):
                copy = {k: v for k, v in e.items() if k != "entry_hash"}
                if hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest() != e["entry_hash"]:
                    return False
                if i > 0 and e["prev_hash"] != self._chain[i - 1]["entry_hash"]:
                    return False
            return True

    def get_blocks_by_evidence_id(self, evidence_id: str) -> List[Dict]:
        with self._lock:
            return [
                b for b in self._chain
                if b.get("data", {}).get("evidence_id") == evidence_id
            ]

# ============================================================
# SCHEMA FORENSE
# ============================================================
@dataclass
class DeviceInfo:
    device_id:     str
    device_type:   str          # "smartphone", "laptop", "sd_card", "usb", etc.
    serial_number: str
    make:          str
    model:         str
    os:            Optional[str] = None
    notes:         Optional[str] = None

@dataclass
class AcquisitionInfo:
    method:        str          # "logical", "physical", "filesystem", "cloud"
    tool:          str          # herramienta usada (FTK, Cellebrite, dd, etc.)
    tool_version:  str
    operator:      str          # nombre del perito / técnico
    location:      str          # lugar físico de adquisición
    timestamp:     str          # ISO 8601 (se usa trusted_now())
    hash_sha256:   str          # hash SHA-256 del archivo de evidencia
    hash_md5:      Optional[str] = None
    notes:         Optional[str] = None

@dataclass
class CustodyEvent:
    event_type:    str          # "transfer", "analysis", "storage", "court_submission", "return"
    from_party:    str
    to_party:      str
    timestamp:     str
    location:      str
    notes:         Optional[str] = None

@dataclass
class ForensicEvidence:
    evidence_id:    str         # UUID generado al ingresar
    case_id:        str         # número de causa / expediente
    description:    str
    device:         DeviceInfo
    acquisition:    AcquisitionInfo
    custody_chain:  List[CustodyEvent] = field(default_factory=list)
    tags:           List[str]          = field(default_factory=list)
    created_at:     str                = field(default_factory=trusted_now)

# ============================================================
# VALIDITY SCORE ENGINE
# ============================================================
def compute_validity_score(evidence_data: Dict, custody_blocks: List[Dict]) -> Dict:
    """
    VS = Integrity×0.35 + Custody×0.30 + Temporality×0.20 + Consistency×0.15
    """
    # ── Integrity (0-1) ──────────────────────────────────────
    has_hash      = bool(evidence_data.get("acquisition", {}).get("hash_sha256"))
    has_signature = any(
        "signature" in b.get("data", {}) or "block_signature" in b
        for b in custody_blocks
    )
    vault_ok  = len(custody_blocks) > 0
    integrity = round((
        (1.0 if has_hash      else 0.0) * 0.5 +
        (1.0 if has_signature else 0.5) * 0.3 +
        (1.0 if vault_ok      else 0.0) * 0.2
    ), 4)

    # ── Custody (0-1) ────────────────────────────────────────
    chain = evidence_data.get("custody_chain", [])
    if not chain:
        custody = 0.0
    else:
        has_initial = any(e.get("event_type") in ("transfer", "storage") for e in chain)
        no_gaps     = True
        for i in range(1, len(chain)):
            t1 = chain[i - 1].get("timestamp", "")
            t2 = chain[i].get("timestamp", "")
            if t1 and t2 and t2 < t1:
                no_gaps = False
                break
        parties_ok = all(e.get("from_party") and e.get("to_party") for e in chain)
        custody = round((
            (1.0 if has_initial else 0.3) * 0.4 +
            (1.0 if no_gaps     else 0.0) * 0.4 +
            (1.0 if parties_ok  else 0.5) * 0.2
        ), 4)

    # ── Temporality (0-1) ────────────────────────────────────
    acq_ts = evidence_data.get("acquisition", {}).get("timestamp", "")
    now_ts = trusted_now()
    try:
        acq_dt  = datetime.fromisoformat(acq_ts)
        now_dt  = datetime.fromisoformat(now_ts)
        delta_h = (now_dt - acq_dt).total_seconds() / 3600
        if delta_h < 0:
            time_ok = 0.0
        elif delta_h > 5 * 365 * 24:
            time_ok = 0.5
        else:
            time_ok = 1.0
    except Exception:
        time_ok = 0.5

    temporality = round((
        (1.0 if _ntp_synced else 0.6) * 0.5 +
        time_ok * 0.5
    ), 4)

    # ── Consistency (0-1) ────────────────────────────────────
    dev = evidence_data.get("device", {})
    acq = evidence_data.get("acquisition", {})
    fields_device   = [dev.get("device_id"), dev.get("device_type"), dev.get("make"), dev.get("model")]
    fields_acq      = [acq.get("method"), acq.get("tool"), acq.get("operator"), acq.get("location")]
    complete_device = sum(1 for f in fields_device if f) / len(fields_device)
    complete_acq    = sum(1 for f in fields_acq    if f) / len(fields_acq)
    consistency     = round((complete_device + complete_acq) / 2, 4)

    # ── VS Final ─────────────────────────────────────────────
    vs = round(
        integrity   * VS_WEIGHTS["integrity"]   +
        custody     * VS_WEIGHTS["custody"]     +
        temporality * VS_WEIGHTS["temporality"] +
        consistency * VS_WEIGHTS["consistency"],
        4
    )

    return {
        "validity_score": vs,
        "grade":          _vs_grade(vs),
        "components": {
            "integrity":   integrity,
            "custody":     custody,
            "temporality": temporality,
            "consistency": consistency,
        },
        "weights":    VS_WEIGHTS,
        "ntp_synced": _ntp_synced,
    }

def _vs_grade(vs: float) -> str:
    if vs >= 0.90: return "A — Alta confianza forense"
    if vs >= 0.75: return "B — Confianza media-alta"
    if vs >= 0.60: return "C — Confianza media"
    if vs >= 0.40: return "D — Confianza baja, revisar"
    return "F — Evidencia inválida o comprometida"

# ============================================================
# FORENSIC NODE
# ============================================================
class ASPRForensicNode:
    def __init__(self):
        self.vault      = LocIVault()
        self._lock      = threading.Lock()
        self.start_time = datetime.now(timezone.utc)
        self._evidence_index: Dict[str, Dict] = {}  # evidence_id → metadata

        self.private_key, self.public_key = load_keys()
        self.public_pem = get_public_key_pem(self.public_key)

        self._rebuild_index()

        fp = hashlib.sha256(self.public_pem.encode()).hexdigest()
        print("🔬 ASPR Forensic Module v1.0 — Ramiro · moteroenchilado@gmail.com")
        print(f"   Sandbox: {SANDBOX_URL}")
        print(f"   NTP:     {NTP_SERVER}")
        print(f"   Fingerprint Ed25519: {fp}")
        print(f"   Chain: {self.vault._total_blocks()} bloques | Evidencias indexadas: {len(self._evidence_index)}")

    def _rebuild_index(self):
        """Reconstruye el índice de evidencias desde la chain en memoria."""
        with self._lock:
            for block in self.vault._chain:
                data = block.get("data", {})
                if data.get("event") == "forensic_ingest":
                    eid = data.get("evidence_id")
                    if eid:
                        self._evidence_index[eid] = {
                            "evidence_id": eid,
                            "case_id":     data.get("case_id", ""),
                            "description": data.get("description", ""),
                            "ingested_at": block.get("timestamp", ""),
                            "entry_hash":  block.get("entry_hash", ""),
                        }

    def ingest(self, payload: Dict) -> Dict:
        """POST /forensic/ingest — Registra nueva evidencia con firma Ed25519."""
        evidence_id = str(uuid.uuid4())
        ts          = trusted_now()

        required = ["case_id", "description", "device", "acquisition"]
        missing  = [k for k in required if k not in payload]
        if missing:
            return {"error": f"Campos requeridos faltantes: {missing}"}

        custody_chain = payload.get("custody_chain", [])

        record = {
            "event":         "forensic_ingest",
            "evidence_id":   evidence_id,
            "case_id":       payload["case_id"],
            "description":   payload["description"],
            "device":        payload["device"],
            "acquisition":   payload["acquisition"],
            "custody_chain": custody_chain,
            "tags":          payload.get("tags", []),
            "created_at":    ts,
            "ntp_synced":    _ntp_synced,
            "node":          "ASPR Forensic Module v1.0",
        }

        entry_hash = self.vault.write(record)

        payload_to_sign = {
            "evidence_id": evidence_id,
            "entry_hash":  entry_hash,
            "case_id":     payload["case_id"],
            "hash_sha256": payload.get("acquisition", {}).get("hash_sha256", ""),
            "timestamp":   ts,
        }
        signature = sign_data(
            self.private_key,
            json.dumps(payload_to_sign, sort_keys=True).encode()
        )

        with self._lock:
            self._evidence_index[evidence_id] = {
                "evidence_id": evidence_id,
                "case_id":     payload["case_id"],
                "description": payload["description"],
                "ingested_at": ts,
                "entry_hash":  entry_hash,
            }

        return {
            "status":      "ok",
            "evidence_id": evidence_id,
            "entry_hash":  entry_hash,
            "timestamp":   ts,
            "signature":   signature,
            "public_key":  self.public_pem,
            "ntp_synced":  _ntp_synced,
            "message":     "Evidencia registrada y sellada en la cadena.",
        }

    def add_custody_event(self, evidence_id: str, event: Dict) -> Dict:
        """POST /forensic/custody — Agrega evento de custodia a evidencia existente."""
        if evidence_id not in self._evidence_index:
            return {"error": f"evidence_id '{evidence_id}' no encontrado."}

        required = ["event_type", "from_party", "to_party", "location"]
        missing  = [k for k in required if k not in event]
        if missing:
            return {"error": f"Campos requeridos faltantes: {missing}"}

        ts = trusted_now()
        custody_record = {
            "event":       "custody_event",
            "evidence_id": evidence_id,
            "event_type":  event["event_type"],
            "from_party":  event["from_party"],
            "to_party":    event["to_party"],
            "location":    event["location"],
            "notes":       event.get("notes", ""),
            "timestamp":   ts,
            "ntp_synced":  _ntp_synced,
        }

        entry_hash = self.vault.write(custody_record)

        payload_to_sign = {
            "evidence_id": evidence_id,
            "entry_hash":  entry_hash,
            "event_type":  event["event_type"],
            "timestamp":   ts,
        }
        signature = sign_data(
            self.private_key,
            json.dumps(payload_to_sign, sort_keys=True).encode()
        )

        return {
            "status":      "ok",
            "evidence_id": evidence_id,
            "entry_hash":  entry_hash,
            "timestamp":   ts,
            "signature":   signature,
            "public_key":  self.public_pem,
            "ntp_synced":  _ntp_synced,
            "message":     f"Evento de custodia '{event['event_type']}' registrado.",
        }

    def verify(self, evidence_id: str) -> Dict:
        """GET /forensic/verify?id=ID — Verifica integridad y calcula Validity Score."""
        if evidence_id not in self._evidence_index:
            return {"error": f"evidence_id '{evidence_id}' no encontrado.", "valid": False}

        blocks = self.vault.get_blocks_by_evidence_id(evidence_id)
        if not blocks:
            return {"error": "Evidencia no encontrada en la cadena.", "valid": False}

        ingest_block = next(
            (b for b in blocks if b.get("data", {}).get("event") == "forensic_ingest"),
            None
        )
        if not ingest_block:
            return {"error": "Bloque de ingesta no encontrado.", "valid": False}

        evidence_data   = ingest_block["data"]
        custody_blocks  = [b for b in blocks if b.get("data", {}).get("event") == "custody_event"]
        vault_integrity = self.vault.verify_integrity()
        vs_result       = compute_validity_score(evidence_data, custody_blocks)

        return {
            "status":          "ok",
            "evidence_id":     evidence_id,
            "case_id":         evidence_data.get("case_id"),
            "valid":           vault_integrity and vs_result["validity_score"] >= 0.60,
            "vault_integrity": vault_integrity,
            "ingest_block":    ingest_block["index"],
            "ingest_hash":     ingest_block["entry_hash"],
            "custody_events":  len(custody_blocks),
            "validity":        vs_result,
            "timestamp":       trusted_now(),
            "ntp_synced":      _ntp_synced,
        }

    def report(self, evidence_id: str) -> Dict:
        """GET /forensic/report?id=ID — Reporte completo con firma del reporte."""
        if evidence_id not in self._evidence_index:
            return {"error": f"evidence_id '{evidence_id}' no encontrado."}

        blocks = self.vault.get_blocks_by_evidence_id(evidence_id)
        if not blocks:
            return {"error": "Bloques no encontrados en la cadena."}

        ingest_block   = next(
            (b for b in blocks if b.get("data", {}).get("event") == "forensic_ingest"),
            None
        )
        custody_blocks = [b for b in blocks if b.get("data", {}).get("event") == "custody_event"]
        evidence_data  = ingest_block["data"] if ingest_block else {}
        vs_result      = compute_validity_score(evidence_data, custody_blocks)
        ts             = trusted_now()

        report_summary = {
            "evidence_id":    evidence_id,
            "case_id":        evidence_data.get("case_id", ""),
            "total_blocks":   len(blocks),
            "custody_events": len(custody_blocks),
            "validity_score": vs_result["validity_score"],
            "timestamp":      ts,
        }
        report_sig = sign_data(
            self.private_key,
            json.dumps(report_summary, sort_keys=True).encode()
        )

        return {
            "node":             "ASPR Forensic Module v1.0",
            "sandbox":          SANDBOX_URL,
            "report_type":      "forensic_evidence_report",
            "generated_at":     ts,
            "ntp_synced":       _ntp_synced,
            "evidence_id":      evidence_id,
            "case_id":          evidence_data.get("case_id", ""),
            "description":      evidence_data.get("description", ""),
            "tags":             evidence_data.get("tags", []),
            "device":           evidence_data.get("device", {}),
            "acquisition":      evidence_data.get("acquisition", {}),
            "custody_chain":    [b["data"] for b in custody_blocks],
            "chain_blocks":     [
                {
                    "index":      b["index"],
                    "entry_hash": b["entry_hash"],
                    "timestamp":  b["timestamp"],
                    "event":      b["data"].get("event"),
                }
                for b in blocks
            ],
            "validity":         vs_result,
            "vault_integrity":  self.vault.verify_integrity(),
            "report_signature": report_sig,
            "public_key":       self.public_pem,
        }

    def list_evidence(self, case_id: Optional[str] = None) -> Dict:
        """GET /forensic/list?case_id=X (case_id opcional)"""
        with self._lock:
            items = list(self._evidence_index.values())
        if case_id:
            items = [i for i in items if i.get("case_id") == case_id]
        return {
            "status": "ok",
            "total":  len(items),
            "items":  items,
        }

# ============================================================
# SERVIDOR HTTP
# ============================================================
def make_handler(node: ASPRForensicNode):
    class Handler(BaseHTTPRequestHandler):

        def _json(self, status: int, data: dict):
            body = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type",   "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> Optional[Dict]:
            try:
                length = int(self.headers.get("Content-Length", 0))
                if length == 0:
                    return {}
                raw = self.rfile.read(length)
                return json.loads(raw.decode("utf-8"))
            except Exception:
                return None

        def do_GET(self):
            parsed = urlparse(self.path)
            path   = parsed.path.rstrip("/")
            query  = parse_qs(parsed.query)

            if path == "/status":
                uptime = (datetime.now(timezone.utc) - node.start_time).total_seconds()
                fp     = hashlib.sha256(node.public_pem.encode()).hexdigest()
                self._json(200, {
                    "node":              "ASPR Forensic Module v1.0",
                    "status":            "healthy" if node.vault.verify_integrity() else "degraded",
                    "sandbox":           SANDBOX_URL,
                    "ntp_server":        NTP_SERVER,
                    "ntp_synced":        _ntp_synced,
                    "uptime_seconds":    round(uptime),
                    "total_blocks":      node.vault._total_blocks(),
                    "vault_integrity":   node.vault.verify_integrity(),
                    "evidence_indexed":  len(node._evidence_index),
                    "fingerprint":       fp,
                    "timestamp":         trusted_now(),
                    "version":           "1.0",
                })

            elif path == "/public-key":
                fp = hashlib.sha256(node.public_pem.encode()).hexdigest()
                self._json(200, {
                    "node":               "ASPR Forensic Module v1.0",
                    "algorithm":          "Ed25519",
                    "public_key_pem":     node.public_pem,
                    "fingerprint_sha256": fp,
                    "timestamp":          trusted_now(),
                    "verify_at":          "https://github.com/ramigardner/aspr-gardener#forensic-public-key",
                })

            elif path == "/forensic/verify":
                eid = query.get("id", [None])[0]
                if not eid:
                    self._json(400, {"error": "Parámetro 'id' requerido."})
                    return
                result = node.verify(eid)
                status = 200 if "error" not in result else 404
                self._json(status, result)

            elif path == "/forensic/report":
                eid = query.get("id", [None])[0]
                if not eid:
                    self._json(400, {"error": "Parámetro 'id' requerido."})
                    return
                result = node.report(eid)
                status = 200 if "error" not in result else 404
                self._json(status, result)

            elif path == "/forensic/list":
                case_id = query.get("case_id", [None])[0]
                self._json(200, node.list_evidence(case_id))

            else:
                self._json(404, {"error": "Endpoint no encontrado.", "path": path})

        def do_POST(self):
            parsed = urlparse(self.path)
            path   = parsed.path.rstrip("/")
            body   = self._read_body()

            if body is None:
                self._json(400, {"error": "Body JSON inválido o malformado."})
                return

            if path == "/forensic/ingest":
                result = node.ingest(body)
                status = 200 if "error" not in result else 400
                self._json(status, result)

            elif path == "/forensic/custody":
                evidence_id = body.get("evidence_id")
                if not evidence_id:
                    self._json(400, {"error": "Campo 'evidence_id' requerido en el body."})
                    return
                event = {k: v for k, v in body.items() if k != "evidence_id"}
                result = node.add_custody_event(evidence_id, event)
                status = 200 if "error" not in result else 400
                self._json(status, result)

            else:
                self._json(404, {"error": "Endpoint POST no encontrado.", "path": path})

        def do_OPTIONS(self):
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin",  "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    return Handler

# ============================================================
# MAIN
# ============================================================
def main():
    print("\n🔬 Iniciando ASPR Forensic Module v1.0...")
    sync_ntp()

    node   = ASPRForensicNode()
    server = HTTPServer(("0.0.0.0", FORENSIC_PORT), make_handler(node))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    time.sleep(0.5)
    print(f"\n🌐 Forensic Node:      http://localhost:{FORENSIC_PORT}")
    print(f"📥 Ingest:             POST http://localhost:{FORENSIC_PORT}/forensic/ingest")
    print(f"🔗 Custody:            POST http://localhost:{FORENSIC_PORT}/forensic/custody")
    print(f"✅ Verify:             GET  http://localhost:{FORENSIC_PORT}/forensic/verify?id=ID")
    print(f"📋 Report:             GET  http://localhost:{FORENSIC_PORT}/forensic/report?id=ID")
    print(f"📂 List:               GET  http://localhost:{FORENSIC_PORT}/forensic/list")
    print(f"🔑 Public key:         GET  http://localhost:{FORENSIC_PORT}/public-key")
    print(f"📊 Status:             GET  http://localhost:{FORENSIC_PORT}/status")
    print(f"\n⚖️  Sandbox federal:   {SANDBOX_URL}")
    print(f"🕐 NTP:                {NTP_SERVER} ({'✓ sincronizado' if _ntp_synced else '⚠ sin sincronía'})")
    print("\nCtrl+C para detener.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n🛑 Deteniendo Forensic Module...")
        node.vault.flush()
        server.shutdown()

if __name__ == "__main__":
    main()
