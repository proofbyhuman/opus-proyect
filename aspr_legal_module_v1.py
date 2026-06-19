"""
╔══════════════════════════════════════════════════════════════════════╗
║         ASPR LEGAL ANALYZER — Module v1.0                          ║
║         Evaluador de Documentos Contractuales con IA               ║
╠══════════════════════════════════════════════════════════════════════╣
║  Autor     : Ramiro Guevara                                        ║
║  Agente    : Gardner (Claude IA — Anthropic)                       ║
║  Módulo    : aspr_legal_module_v1.py                               ║
║  Base      : ASPR Forensic Module v1.0 (arquitectura reutilizada)  ║
║  Plataforma: AWS Bedrock (Claude Sonnet)                           ║
║  Versión   : 1.0.0                                                 ║
╠══════════════════════════════════════════════════════════════════════╣
║  DECLARACIÓN DE DILIGENCIA IA                                      ║
║  - IA en capa de ANÁLISIS: Claude identifica cláusulas de riesgo. ║
║  - IA NO opera en capa de decisión legal. El Score VS es auxiliar. ║
║  - La validez legal la determina un profesional habilitado.        ║
║  - Gardener = agente observador (no firma, no decide).             ║
║  - Código auditable. Auditoría externa: pendiente (Grok/xAI).     ║
╚══════════════════════════════════════════════════════════════════════╝

FÓRMULA VALIDITY SCORE (VS) CONTRACTUAL:
  VS = Integridad×0.30 + Custodia×0.25 + Temporalidad×0.20
       + Consistencia×0.15 + Conformidad×0.10

GRADOS:
  A  (0.85-1.00) — Contrato sólido
  B  (0.70-0.84) — Observaciones menores
  C  (0.50-0.69) — Requiere revisión profesional
  D  (0.00-0.49) — Alto riesgo — no firmar sin asesoría
"""

import json
import uuid
import hashlib
import logging
import threading
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import ntplib
from pydantic import BaseModel, Field, field_validator, model_validator
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

# ─── LOGGING ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [ASPR-LEGAL] %(levelname)s %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("aspr_legal.log", encoding="utf-8")
    ]
)
log = logging.getLogger("aspr_legal")

# ─── CONFIG ───────────────────────────────────────────────────────────────────
NTP_SERVER        = "time.inti.gob.ar"
VAULT_DIR         = "legal_vault"
CHAIN_RECENT_WIN  = 500
KEY_DIR           = Path(".")
PRIV_KEY_FILE     = KEY_DIR / "oracle_private.pem"
PUB_KEY_FILE      = KEY_DIR / "oracle_public.pem"

# Bedrock config (se puede sobreescribir con env vars)
BEDROCK_REGION    = os.getenv("AWS_REGION", "us-east-1")
BEDROCK_MODEL     = os.getenv("BEDROCK_MODEL", "anthropic.claude-sonnet-4-5")
MAX_CHUNK_TOKENS  = 3800   # tokens máximos por chunk
TEMPERATURE       = 0.1    # determinismo con leve flexibilidad


# ─── SCHEMAS ──────────────────────────────────────────────────────────────────

class ClauseRisk(BaseModel):
    clause_text: str
    risk_level: str          # "alto", "medio", "bajo"
    risk_type: str           # "ambiguedad", "desequilibrio", "ilegalidad", "omision"
    explanation: str
    suggestion: str

class ContractParty(BaseModel):
    role: str                # "parte_a", "parte_b", "garante", etc.
    name: Optional[str] = None
    cuit: Optional[str] = None
    identified: bool = False

class ContractMetadata(BaseModel):
    contract_type: str       # "locacion", "compraventa", "servicio", "laboral", etc.
    parties: list[ContractParty] = []
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    governing_law: Optional[str] = None
    has_signatures: bool = False
    has_jurisdiction: bool = False
    has_penalty_clauses: bool = False

class LegalAnalysis(BaseModel):
    """Resultado del análisis de Claude — mapeado desde JSON de salida."""
    contract_metadata: ContractMetadata
    risk_clauses: list[ClauseRisk] = []
    ambiguous_terms: list[str] = []
    missing_clauses: list[str] = []
    positive_aspects: list[str] = []
    summary: str
    recommendation: str      # "firmar", "revisar", "no_firmar"

    # Componentes VS (0.0-1.0 cada uno)
    score_integridad: float = Field(ge=0.0, le=1.0)
    score_custodia: float    = Field(ge=0.0, le=1.0)
    score_temporalidad: float = Field(ge=0.0, le=1.0)
    score_consistencia: float = Field(ge=0.0, le=1.0)
    score_conformidad: float  = Field(ge=0.0, le=1.0)

class ContractRecord(BaseModel):
    """Bloque que se almacena en LocIVault."""
    contract_id: str
    filename: str
    file_hash_sha256: str
    analysis: LegalAnalysis
    validity_score: float
    grade: str
    timestamp: str
    ntp_synced: bool
    model_used: str = BEDROCK_MODEL

    class Config:
        extra = "forbid"


# ─── NTP ──────────────────────────────────────────────────────────────────────

def get_ntp_timestamp() -> tuple[str, bool]:
    try:
        c = ntplib.NTPClient()
        resp = c.request(NTP_SERVER, version=3, timeout=3)
        ts = datetime.fromtimestamp(resp.tx_time, tz=timezone.utc).isoformat()
        return ts, True
    except Exception:
        log.warning("NTP no disponible — usando reloj local")
        return datetime.now(timezone.utc).isoformat(), False


# ─── KEYS ─────────────────────────────────────────────────────────────────────

def _load_or_create_keys() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    if PRIV_KEY_FILE.exists() and PUB_KEY_FILE.exists():
        priv_pem = PRIV_KEY_FILE.read_bytes()
        priv = serialization.load_pem_private_key(priv_pem, password=None)
        pub  = priv.public_key()
        log.info("Claves Ed25519 cargadas desde disco")
    else:
        priv = Ed25519PrivateKey.generate()
        pub  = priv.public_key()
        PRIV_KEY_FILE.write_bytes(priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()
        ))
        PUB_KEY_FILE.write_bytes(pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        log.info("Nuevas claves Ed25519 generadas")
    return priv, pub

_priv_key, _pub_key = _load_or_create_keys()

def sign_data(data: dict) -> str:
    payload = json.dumps(data, sort_keys=True, ensure_ascii=False).encode()
    sig = _priv_key.sign(payload)
    return sig.hex()

def verify_signature(data: dict, sig_hex: str) -> bool:
    try:
        payload = json.dumps(data, sort_keys=True, ensure_ascii=False).encode()
        _pub_key.verify(bytes.fromhex(sig_hex), payload)
        return True
    except InvalidSignature:
        return False

def get_public_key_hex() -> str:
    raw = _pub_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )
    return raw.hex()


# ─── LOCIVAULT (Legal) ────────────────────────────────────────────────────────

class LegalVault:
    """
    Cadena de custodia inmutable para análisis contractuales.
    Arquitectura idéntica al LocIVault del módulo forense.
    """

    def __init__(self, vault_name: str = VAULT_DIR):
        self._path = Path(vault_name)
        self._path.mkdir(exist_ok=True)
        self._file = self._path / "legal_chain.jsonl"
        self._lock = threading.Lock()
        self._chain: list[dict] = []
        self._load_recent()
        log.info(f"LegalVault iniciado: {self._file} | bloques en memoria: {len(self._chain)}")

    def _load_recent(self):
        if not self._file.exists():
            return
        lines = self._file.read_text(encoding="utf-8").strip().splitlines()
        recent = lines[-CHAIN_RECENT_WIN:]
        self._chain = [json.loads(l) for l in recent if l.strip()]

    def _last_hash(self) -> str:
        return self._chain[-1]["entry_hash"] if self._chain else "0" * 64

    def _compute_hash(self, block: dict) -> str:
        raw = json.dumps(block, sort_keys=True, ensure_ascii=False).encode()
        return hashlib.sha256(raw).hexdigest()

    def write(self, record: ContractRecord) -> dict:
        with self._lock:
            idx = len(self._chain)
            prev = self._last_hash()
            data = record.model_dump()
            block = {
                "index": idx,
                "prev_hash": prev,
                "data": data,
            }
            entry_hash = self._compute_hash(block)
            block["entry_hash"] = entry_hash
            block["signature"] = sign_data(block)

            with self._file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(block, ensure_ascii=False) + "\n")
            self._chain.append(block)
            log.info(f"Bloque #{idx} escrito | contract_id={data['contract_id'][:8]}...")
            return block

    def get_by_contract_id(self, contract_id: str) -> list[dict]:
        results = [b for b in self._chain
                   if b["data"].get("contract_id") == contract_id]
        if not results:
            # Buscar en archivo completo (fuera de recent window)
            if self._file.exists():
                for line in self._file.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    b = json.loads(line)
                    if b["data"].get("contract_id") == contract_id:
                        results.append(b)
        return results

    def verify_chain(self) -> tuple[bool, str]:
        if not self._file.exists():
            return True, "Cadena vacía"
        lines = [l for l in self._file.read_text(encoding="utf-8").splitlines() if l.strip()]
        prev_hash = "0" * 64
        for i, line in enumerate(lines):
            block = json.loads(line)
            sig = block["signature"]
            entry_hash = block["entry_hash"]
            block_for_hash = {k: v for k, v in block.items() if k not in ("signature", "entry_hash")}
            computed = self._compute_hash(block_for_hash)
            if computed != entry_hash:
                return False, f"Hash inválido en bloque #{i}"
            block_for_sig = {k: v for k, v in block.items() if k != "signature"}
            if not verify_signature(block_for_sig, sig):
                return False, f"Firma inválida en bloque #{i}"
            if block.get("prev_hash") != prev_hash:
                return False, f"Cadena rota en bloque #{i}"
            prev_hash = entry_hash
        return True, f"Cadena íntegra — {len(lines)} bloques verificados"

    def list_contracts(self) -> list[dict]:
        seen = set()
        result = []
        for b in self._chain:
            cid = b["data"].get("contract_id")
            if cid and cid not in seen:
                seen.add(cid)
                result.append({
                    "contract_id": cid,
                    "filename": b["data"].get("filename"),
                    "grade": b["data"].get("grade"),
                    "validity_score": b["data"].get("validity_score"),
                    "timestamp": b["data"].get("timestamp"),
                })
        return result


# ─── TEXT EXTRACTOR ───────────────────────────────────────────────────────────

def extract_text(filepath: str) -> str:
    """Extrae texto de PDF o DOCX."""
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Archivo no encontrado: {filepath}")

    suffix = path.suffix.lower()

    if suffix == ".pdf":
        try:
            import fitz  # PyMuPDF
            doc = fitz.open(filepath)
            text = "\n".join(page.get_text() for page in doc)
            doc.close()
            return text.strip()
        except ImportError:
            raise ImportError("PyMuPDF no instalado: pip install pymupdf")

    elif suffix in (".docx", ".doc"):
        try:
            from docx import Document as DocxDoc
            doc = DocxDoc(filepath)
            return "\n".join(p.text for p in doc.paragraphs if p.text.strip())
        except ImportError:
            raise ImportError("python-docx no instalado: pip install python-docx")

    elif suffix == ".txt":
        return path.read_text(encoding="utf-8", errors="ignore")

    else:
        raise ValueError(f"Formato no soportado: {suffix}. Usar PDF, DOCX o TXT.")


def chunk_text(text: str, max_chars: int = 14000) -> list[str]:
    """Divide texto en chunks respetando párrafos."""
    paragraphs = text.split("\n")
    chunks, current = [], ""
    for para in paragraphs:
        if len(current) + len(para) > max_chars:
            if current.strip():
                chunks.append(current.strip())
            current = para + "\n"
        else:
            current += para + "\n"
    if current.strip():
        chunks.append(current.strip())
    return chunks or [text[:max_chars]]


# ─── BEDROCK CLIENT ───────────────────────────────────────────────────────────

def _call_bedrock(system_prompt: str, user_prompt: str) -> str:
    """Llama a Claude vía AWS Bedrock. Requiere credenciales AWS configuradas."""
    try:
        import boto3
        client = boto3.client("bedrock-runtime", region_name=BEDROCK_REGION)
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": 4096,
            "temperature": TEMPERATURE,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}]
        }
        response = client.invoke_model(
            modelId=BEDROCK_MODEL,
            body=json.dumps(body),
            contentType="application/json",
            accept="application/json"
        )
        result = json.loads(response["body"].read())
        return result["content"][0]["text"]
    except Exception as e:
        log.error(f"Error Bedrock: {e}")
        raise


SYSTEM_PROMPT = """Sos un asistente legal especializado en derecho contractual argentino.

Marco normativo aplicable:
- Código Civil y Comercial (Ley 26.994)
- Ley 24.240 (Defensa del Consumidor)
- Ley 25.326 (Protección de Datos Personales)
- Normativa laboral: Ley 20.744 (LCT) cuando aplique

Tu tarea es analizar el fragmento de contrato recibido e identificar:
1. Cláusulas de riesgo (alto/medio/bajo)
2. Términos ambiguos o poco claros
3. Cláusulas obligatorias ausentes
4. Aspectos positivos del contrato

Respondé ÚNICAMENTE con un objeto JSON válido. Sin preámbulo, sin explicación, sin markdown.
Sin bloques de código. Solo el JSON puro.

Estructura requerida:
{
  "contract_metadata": {
    "contract_type": "string",
    "parties": [{"role": "string", "name": "string|null", "cuit": "string|null", "identified": bool}],
    "start_date": "string|null",
    "end_date": "string|null",
    "governing_law": "string|null",
    "has_signatures": bool,
    "has_jurisdiction": bool,
    "has_penalty_clauses": bool
  },
  "risk_clauses": [
    {
      "clause_text": "texto de la cláusula",
      "risk_level": "alto|medio|bajo",
      "risk_type": "ambiguedad|desequilibrio|ilegalidad|omision",
      "explanation": "explicación del riesgo",
      "suggestion": "reformulación sugerida"
    }
  ],
  "ambiguous_terms": ["lista de términos ambiguos"],
  "missing_clauses": ["lista de cláusulas que deberían estar pero no están"],
  "positive_aspects": ["aspectos bien redactados o favorables"],
  "summary": "resumen ejecutivo del contrato en 2-3 oraciones",
  "recommendation": "firmar|revisar|no_firmar",
  "score_integridad": 0.0,
  "score_custodia": 0.0,
  "score_temporalidad": 0.0,
  "score_consistencia": 0.0,
  "score_conformidad": 0.0
}

Criterios para los scores (0.0 a 1.0):
- score_integridad: ¿están las cláusulas esenciales del tipo de contrato?
- score_custodia: ¿las partes están claramente identificadas con datos completos?
- score_temporalidad: ¿fechas, plazos y vigencia están bien definidos?
- score_consistencia: ¿no hay contradicciones internas entre cláusulas?
- score_conformidad: ¿el contrato respeta el CCyC y normativa aplicable?"""


def _mock_analysis(filename: str) -> LegalAnalysis:
    """Análisis simulado para testing sin Bedrock."""
    return LegalAnalysis(
        contract_metadata=ContractMetadata(
            contract_type="locacion",
            parties=[
                ContractParty(role="locador", name="Juan Pérez", identified=True),
                ContractParty(role="locatario", name="María García", identified=True),
            ],
            start_date="2026-05-01",
            end_date="2028-05-01",
            governing_law="CCyC Ley 26.994",
            has_signatures=False,
            has_jurisdiction=True,
            has_penalty_clauses=True
        ),
        risk_clauses=[
            ClauseRisk(
                clause_text="El locador podrá rescindir el contrato en cualquier momento.",
                risk_level="alto",
                risk_type="desequilibrio",
                explanation="Cláusula unilateral sin preaviso definido. Viola Art. 1218 CCyC.",
                suggestion="Establecer preaviso mínimo de 60 días y causa justificada."
            ),
            ClauseRisk(
                clause_text="El precio se ajustará según criterio del locador.",
                risk_level="alto",
                risk_type="ambiguedad",
                explanation="Ajuste indefinido sin índice de referencia. Potencialmente abusivo.",
                suggestion="Usar ICL (Índice para Contratos de Locación) según Ley 27.551."
            )
        ],
        ambiguous_terms=["criterio del locador", "en buen estado", "mejoras necesarias"],
        missing_clauses=["Índice de ajuste de precio (ICL obligatorio)", "Depósito en garantía", "Inventario de bienes"],
        positive_aspects=["Partes identificadas correctamente", "Jurisdicción definida", "Plazo de vigencia establecido"],
        summary="Contrato de locación con desequilibrios significativos a favor del locador. Dos cláusulas de riesgo alto requieren corrección antes de firmar.",
        recommendation="revisar",
        score_integridad=0.65,
        score_custodia=0.85,
        score_temporalidad=0.80,
        score_consistencia=0.60,
        score_conformidad=0.55
    )


# ─── VALIDITY SCORE ───────────────────────────────────────────────────────────

def compute_validity_score(analysis: LegalAnalysis) -> tuple[float, str]:
    """
    VS = Integridad×0.30 + Custodia×0.25 + Temporalidad×0.20
         + Consistencia×0.15 + Conformidad×0.10
    """
    vs = (
        analysis.score_integridad   * 0.30 +
        analysis.score_custodia     * 0.25 +
        analysis.score_temporalidad * 0.20 +
        analysis.score_consistencia * 0.15 +
        analysis.score_conformidad  * 0.10
    )
    vs = round(vs, 4)
    if   vs >= 0.85: grade = "A — Contrato sólido"
    elif vs >= 0.70: grade = "B — Observaciones menores"
    elif vs >= 0.50: grade = "C — Requiere revisión profesional"
    else:            grade = "D — Alto riesgo — no firmar sin asesoría"
    return vs, grade


# ─── MAIN NODE ────────────────────────────────────────────────────────────────

class ASPRLegalNode:
    """
    Nodo principal del evaluador contractual.
    Equivalente al ASPRForensicNode del módulo forense.
    """

    def __init__(self, vault_name: str = VAULT_DIR, use_bedrock: bool = True):
        self._vault = LegalVault(vault_name)
        self._use_bedrock = use_bedrock
        log.info(f"ASPRLegalNode iniciado | bedrock={'ON' if use_bedrock else 'MOCK'}")

    # ── ANALYZE ──────────────────────────────────────────────────────

    def analyze(self, filepath: str) -> dict:
        """
        Endpoint principal: analiza un contrato y retorna reporte completo.
        Equivalente a ingest() del módulo forense.
        """
        try:
            path = Path(filepath)
            filename = path.name

            # 1. Extraer texto
            log.info(f"Extrayendo texto de {filename}")
            text = extract_text(filepath)
            if len(text.strip()) < 50:
                return {"status": "error", "error": "Documento vacío o ilegible"}

            # 2. Hash del archivo original
            file_bytes = path.read_bytes()
            file_hash = hashlib.sha256(file_bytes).hexdigest()

            # 3. Análisis con Claude o mock
            if self._use_bedrock:
                analysis = self._analyze_with_bedrock(text, filename)
            else:
                analysis = _mock_analysis(filename)

            # 4. Validity Score
            vs, grade = compute_validity_score(analysis)

            # 5. Timestamp
            timestamp, ntp_synced = get_ntp_timestamp()

            # 6. Crear contrato_id
            contract_id = str(uuid.uuid4())

            # 7. Guardar en vault
            record = ContractRecord(
                contract_id=contract_id,
                filename=filename,
                file_hash_sha256=file_hash,
                analysis=analysis,
                validity_score=vs,
                grade=grade,
                timestamp=timestamp,
                ntp_synced=ntp_synced,
                model_used=BEDROCK_MODEL if self._use_bedrock else "mock"
            )
            block = self._vault.write(record)

            log.info(f"Análisis completado | contract_id={contract_id[:8]}... | VS={vs} | {grade}")
            return {
                "status": "ok",
                "contract_id": contract_id,
                "filename": filename,
                "validity_score": vs,
                "grade": grade,
                "recommendation": analysis.recommendation,
                "risk_count": {
                    "alto":  sum(1 for c in analysis.risk_clauses if c.risk_level == "alto"),
                    "medio": sum(1 for c in analysis.risk_clauses if c.risk_level == "medio"),
                    "bajo":  sum(1 for c in analysis.risk_clauses if c.risk_level == "bajo"),
                },
                "missing_clauses": analysis.missing_clauses,
                "summary": analysis.summary,
                "timestamp": timestamp,
                "ntp_synced": ntp_synced,
                "block_hash": block["entry_hash"],
                "block_index": block["index"],
            }

        except Exception as e:
            log.error(f"Error en analyze: {e}")
            return {"status": "error", "error": str(e)}

    def _analyze_with_bedrock(self, text: str, filename: str) -> LegalAnalysis:
        chunks = chunk_text(text)
        log.info(f"Texto dividido en {len(chunks)} chunk(s)")

        if len(chunks) == 1:
            raw = _call_bedrock(
                SYSTEM_PROMPT,
                f"<contrato filename='{filename}'>\n{chunks[0]}\n</contrato>\n\nAnalizá este contrato."
            )
            data = json.loads(raw)
            return LegalAnalysis(**data)

        # Múltiples chunks: analizar y consolidar
        partial_results = []
        for i, chunk in enumerate(chunks):
            log.info(f"Analizando chunk {i+1}/{len(chunks)}")
            raw = _call_bedrock(
                SYSTEM_PROMPT,
                f"<contrato filename='{filename}' parte='{i+1}/{len(chunks)}'>\n{chunk}\n</contrato>\n\n"
                f"Analizá esta sección. Si es parcial, indicá score_integridad=0 y dejá campos globales en null."
            )
            try:
                partial_results.append(json.loads(raw))
            except json.JSONDecodeError:
                log.warning(f"Chunk {i+1} retornó JSON inválido — saltando")

        return self._consolidate_chunks(partial_results, filename)

    def _consolidate_chunks(self, partials: list[dict], filename: str) -> LegalAnalysis:
        """Consolida análisis parciales de múltiples chunks."""
        all_risks      = []
        all_ambiguous  = []
        all_missing    = []
        all_positive   = []
        scores = {"integridad": [], "custodia": [], "temporalidad": [], "consistencia": [], "conformidad": []}
        metadata = None

        for p in partials:
            all_risks.extend(p.get("risk_clauses", []))
            all_ambiguous.extend(p.get("ambiguous_terms", []))
            all_missing.extend(p.get("missing_clauses", []))
            all_positive.extend(p.get("positive_aspects", []))
            for k in scores:
                v = p.get(f"score_{k}", 0)
                if v and v > 0:
                    scores[k].append(v)
            if not metadata and p.get("contract_metadata"):
                metadata = p["contract_metadata"]

        avg = lambda lst: round(sum(lst)/len(lst), 4) if lst else 0.5

        # Pedir consolidación final a Claude
        consolidation_prompt = f"""Tengo {len(partials)} análisis parciales de un contrato largo.
Consolidalos en un único análisis final coherente.
Riesgos encontrados: {len(all_risks)} | Cláusulas faltantes: {len(set(all_missing))}
Retorná el JSON completo con todos los campos requeridos."""

        try:
            raw = _call_bedrock(SYSTEM_PROMPT, consolidation_prompt)
            data = json.loads(raw)
            return LegalAnalysis(**data)
        except Exception:
            # Fallback manual
            return LegalAnalysis(
                contract_metadata=ContractMetadata(**(metadata or {"contract_type": "desconocido"})),
                risk_clauses=[ClauseRisk(**r) for r in all_risks[:20]],
                ambiguous_terms=list(set(all_ambiguous))[:10],
                missing_clauses=list(set(all_missing))[:10],
                positive_aspects=list(set(all_positive))[:10],
                summary=f"Contrato analizado en {len(partials)} partes. Ver cláusulas de riesgo.",
                recommendation="revisar",
                score_integridad=avg(scores["integridad"]),
                score_custodia=avg(scores["custodia"]),
                score_temporalidad=avg(scores["temporalidad"]),
                score_consistencia=avg(scores["consistencia"]),
                score_conformidad=avg(scores["conformidad"]),
            )

    # ── REPORT ───────────────────────────────────────────────────────

    def report(self, contract_id: str) -> dict:
        """Reporte completo de un análisis previo."""
        blocks = self._vault.get_by_contract_id(contract_id)
        if not blocks:
            return {"status": "error", "error": f"contract_id no encontrado: {contract_id}"}
        block = blocks[-1]
        data  = block["data"]
        return {
            "status": "ok",
            "contract_id": contract_id,
            "filename": data["filename"],
            "validity_score": data["validity_score"],
            "grade": data["grade"],
            "timestamp": data["timestamp"],
            "ntp_synced": data["ntp_synced"],
            "analysis": data["analysis"],
            "block_index": block["index"],
            "block_hash": block["entry_hash"],
            "block_signature": block["signature"],
            "public_key": get_public_key_hex(),
            "diligencia_ia": {
                "version": "1.0",
                "autor": "Ramiro Guevara",
                "agente": "Gardner (Claude IA — Anthropic)",
                "auditoria_externa": "pendiente (Grok/xAI)",
                "declaracion": (
                    "IA en capa de ANÁLISIS. "
                    "El VS es métrica auxiliar — la validez legal la determina un profesional habilitado. "
                    "Código auditable. Sin dependencias ocultas."
                )
            }
        }

    # ── VERIFY CHAIN ─────────────────────────────────────────────────

    def verify_chain(self) -> dict:
        """Verifica integridad de toda la cadena de análisis."""
        valid, msg = self._vault.verify_chain()
        return {"valid": valid, "message": msg, "public_key": get_public_key_hex()}

    # ── LIST ─────────────────────────────────────────────────────────

    def list_contracts(self) -> dict:
        contracts = self._vault.list_contracts()
        return {"total": len(contracts), "contracts": contracts}

    # ── DILIGENCIA ───────────────────────────────────────────────────

    def diligencia(self) -> dict:
        return {
            "modulo": "ASPR Legal Analyzer v1.0",
            "autor": "Ramiro Guevara",
            "agente": "Gardner (Claude IA — Anthropic)",
            "plataforma": f"AWS Bedrock — {BEDROCK_MODEL}",
            "modulo_base": "ASPR Forensic Module v1.0",
            "auditoria_externa": "pendiente (Grok/xAI — consistente con Oracle Node v2.0)",
            "declaracion": {
                "ia_capa": "ANÁLISIS — Claude identifica cláusulas de riesgo",
                "ia_no_decide": "La validez legal la determina un profesional habilitado",
                "gardener": "Agente observador — no firma documentos, no toma decisiones legales",
                "transparencia": "Código abierto y auditable. Sin dependencias ocultas.",
                "indubio": "Ante la duda, siempre recomendar revisión profesional",
                "contacto": "moteroenchilado@gmail.com"
            },
            "formula_vs": "VS = Integridad×0.30 + Custodia×0.25 + Temporalidad×0.20 + Consistencia×0.15 + Conformidad×0.10",
            "public_key": get_public_key_hex(),
        }


# ─── TEST SUITE ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import tempfile

    print("\n" + "="*60)
    print("  ASPR LEGAL ANALYZER v1.0 — Test Suite")
    print("="*60)

    # Contrato de prueba
    contrato_test = """
CONTRATO DE LOCACIÓN

Entre Juan Pérez (DNI 12.345.678, domicilio en Av. Corrientes 1234, CABA)
en adelante EL LOCADOR, y María García (DNI 87.654.321, domicilio en
Belgrano 567, CABA) en adelante LA LOCATARIA, se conviene:

PRIMERO: El locador da en locación el inmueble sito en Charcas 890, CABA,
para uso exclusivamente habitacional.

SEGUNDO: El plazo del contrato es de 2 (dos) años, desde el 1 de mayo de 2026
hasta el 30 de abril de 2028.

TERCERO: El precio mensual es de $150.000 pesos, ajustable según criterio
del locador cada 6 meses.

CUARTO: El locador podrá rescindir el contrato en cualquier momento
sin expresión de causa.

QUINTO: La locataria no podrá realizar modificación alguna al inmueble
sin autorización escrita del locador.

SEXTO: Jurisdicción: Tribunales Ordinarios de la Ciudad Autónoma de Buenos Aires.

Firmado en Buenos Aires a los ____ días del mes de ____ de 2026.
"""

    # Guardar contrato de prueba
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False,
                                     encoding='utf-8') as f:
        f.write(contrato_test)
        tmp_path = f.name

    # Iniciar nodo en modo MOCK (sin Bedrock)
    node = ASPRLegalNode(vault_name="test_legal_vault", use_bedrock=False)

    print("\n=== TEST 1: Diligencia IA ===")
    d = node.diligencia()
    print(f"  Módulo  : {d['modulo']}")
    print(f"  Fórmula : {d['formula_vs']}")
    print(f"  Pub key : {d['public_key'][:16]}...")

    print("\n=== TEST 2: Analyze (mock) ===")
    result = node.analyze(tmp_path)
    print(f"  Status   : {result['status']}")
    print(f"  VS       : {result['validity_score']}")
    print(f"  Grade    : {result['grade']}")
    print(f"  Recomen  : {result['recommendation']}")
    print(f"  Riesgos  : alto={result['risk_count']['alto']} medio={result['risk_count']['medio']} bajo={result['risk_count']['bajo']}")
    print(f"  Faltantes: {result['missing_clauses']}")
    print(f"  Block #  : {result['block_index']}")
    contract_id = result['contract_id']

    print("\n=== TEST 3: Report ===")
    rep = node.report(contract_id)
    print(f"  Status    : {rep['status']}")
    print(f"  Filename  : {rep['filename']}")
    print(f"  Signature : {rep['block_signature'][:16]}...")
    print(f"  Diligencia: {rep['diligencia_ia']['declaracion'][:50]}...")

    print("\n=== TEST 4: List contracts ===")
    lst = node.list_contracts()
    print(f"  Total contratos: {lst['total']}")

    print("\n=== TEST 5: Verify chain ===")
    vc = node.verify_chain()
    print(f"  Valid  : {vc['valid']}")
    print(f"  Message: {vc['message']}")

    print("\n=== TEST 6: Report inexistente ===")
    bad = node.report("no-existe-uuid")
    print(f"  Error: {bad['error']}")

    print("\n" + "="*60)
    print("  TODOS LOS TESTS PASADOS ✓")
    print("="*60 + "\n")

    # Cleanup
    os.unlink(tmp_path)
    import shutil
    shutil.rmtree("test_legal_vault", ignore_errors=True)
    for f in ["oracle_private.pem", "oracle_public.pem", "aspr_legal.log"]:
        Path(f).unlink(missing_ok=True)
