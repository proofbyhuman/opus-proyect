"""
╔══════════════════════════════════════════════════════════════════════╗
║  ASPR ART VERIFIER — Module v1.0                                       ║
║  Verificador de Obra Artística Humana · Proof of Human                 ║
╠══════════════════════════════════════════════════════════════════════╣
║  Autor     : Ramiro Guevara                                            ║
║  Agente     : Gardner (Claude IA — Anthropic)                          ║
║  Módulo    : art_verificador.py                                        ║
║  Base       : COF Cebada (motor de análisis) + ArtKarma (Proof of Human)║
║  Plataforma : AWS Bedrock (Claude) · capa IA opcional                  ║
║  Versión    : 1.0.0                                                    ║
╠══════════════════════════════════════════════════════════════════════╣
║  DECLARACIÓN DE DILIGENCIA IA                                          ║
║  - IA en capa de ANÁLISIS: estima señales de proceso humano.           ║
║  - IA NO opera en capa de decisión. El Karma es auxiliar/estético.     ║
║  - El módulo NO firma ni encadena: solo analiza y devuelve un dict.    ║
║    (firma Ed25519 + LocIVault + PDF/QR = módulos aparte)               ║
║  - Gardener = agente observador (no firma, no decide).                 ║
╚══════════════════════════════════════════════════════════════════════╝

FÓRMULA ARTKARMA (K) — heredada de Proof of Human:
    K = Variabilidad×0.28 + Verlauf×0.22 + Kohärenz×0.20
        + Prozess×0.18 + Korrektur×0.12

GRADOS (humanidad):
    A (0.85-1.00) — Humanidad alta
    B (0.70-0.84) — Probablemente humana
    C (0.50-0.69) — Requiere revisión
    D (0.00-0.49) — Señales no humanas

ORIGEN DE CADA COMPONENTE (0.0-1.0):
    Variabilidad  → métrica local (entropía / riqueza cromática)        [HOY]
    Kohärenz      → métrica local (grilla pixel-art / consistencia)     [HOY]
    Korrektur     → métrica local (asimetría / imperfección)            [HOY]
    Verlauf       → declaración del autor + capa IA                     [A AFINAR]
    Prozess       → declaración del autor + capa IA                     [A AFINAR]
"""

import io
import json
import hashlib
from datetime import datetime, timezone
from typing import Optional

import numpy as np
from PIL import Image
from pydantic import BaseModel, Field

# ─── CONFIG ───────────────────────────────────────────────────────────────────

# Pesos ArtKarma (suman 1.00). Heredados del sitio Proof of Human.
PESOS = {
    "variabilidad": 0.28,
    "verlauf":      0.22,
    "kohaerenz":    0.20,
    "prozess":      0.18,
    "korrektur":    0.12,
}

# Bedrock (capa IA opcional — se activa con use_ai=True y boto3 + credenciales)
BEDROCK_REGION = "us-east-1"
BEDROCK_MODEL  = "anthropic.claude-sonnet-4-5"

# ⚠️ TEMPERATURA — A AFINAR EN LA PRÓXIMA SESIÓN (criterio + temperaturas)
TEMPERATURE = 0.2

# ⚠️ CRITERIO — PLACEHOLDER. El prompt real lo definimos en la próxima sesión.
CRITERIO_PROMPT = """\
Sos un perito de autenticidad de arte digital. Analizá la obra adjunta y estimá,
en escala 0.0 a 1.0, qué tan probable es que la haya hecho un humano, según:
- verlauf  (rastros de proceso temporal: capas, retoques, evolución)
- prozess  (coherencia con el proceso declarado por el autor)
- korrektur(imperfecciones/correcciones propias de mano humana)
Respondé SOLO un JSON: {"verlauf":x,"prozess":x,"korrektur":x,"nota":"..."}.
"""  # ⚠️ A DEFINIR — pesos, ejemplos y rúbrica pendientes.


# ─── MODELOS ──────────────────────────────────────────────────────────────────

class ArtComponents(BaseModel):
    variabilidad: float = Field(ge=0.0, le=1.0)
    verlauf:      float = Field(ge=0.0, le=1.0)
    kohaerenz:    float = Field(ge=0.0, le=1.0)
    prozess:      float = Field(ge=0.0, le=1.0)
    korrektur:    float = Field(ge=0.0, le=1.0)


class ArtAnalysis(BaseModel):
    titulo:        Optional[str] = None
    autor:         Optional[str] = None
    file_sha256:   str
    components:    ArtComponents
    artkarma:      float = Field(ge=0.0, le=1.0)
    grado:         str          # A | B | C | D
    veredicto:     str          # texto legible
    fuente_ia:     str          # "local" | "bedrock"
    metrics_raw:   dict         # métricas crudas para auditoría
    timestamp_utc: str
    modelo:        str = BEDROCK_MODEL


# ─── MÉTRICAS LOCALES (sin IA — corren siempre) ────────────────────────────────

def _to_rgb_array(img: Image.Image) -> np.ndarray:
    return np.asarray(img.convert("RGB"), dtype=np.uint8)


def _entropia_luminancia(arr: np.ndarray) -> float:
    """Entropía de Shannon sobre la luminancia (0..1)."""
    lum = (0.299 * arr[..., 0] + 0.587 * arr[..., 1] + 0.114 * arr[..., 2]).astype(np.uint8)
    hist = np.bincount(lum.ravel(), minlength=256).astype(np.float64)
    p = hist / hist.sum()
    p = p[p > 0]
    h = -(p * np.log2(p)).sum()
    return float(h / 8.0)  # 8 bits = entropía máxima


def _riqueza_cromatica(arr: np.ndarray) -> float:
    """Cantidad de colores únicos, normalizada en escala log (0..1)."""
    n = len(np.unique(arr.reshape(-1, 3), axis=0))
    # 4096 colores ~ techo razonable para pixel art rico
    return float(min(1.0, np.log1p(n) / np.log1p(4096)))


def _grilla_pixel_art(arr: np.ndarray) -> tuple[float, int]:
    """
    Coherencia de grilla: busca el tamaño de 'pixel lógico' que mejor encaja.
    Devuelve (score 0..1, tamaño de bloque detectado). Más encaje = más coherente.
    """
    img = Image.fromarray(arr)
    w, h = img.size
    mejor_err, mejor_b = 1.0, 1
    for b in (2, 3, 4, 6, 8, 16):
        if w < b * 4 or h < b * 4:
            continue
        chico = img.resize((max(1, w // b), max(1, h // b)), Image.NEAREST)
        recon = chico.resize((w, h), Image.NEAREST)
        err = np.abs(_to_rgb_array(img).astype(np.int16)
                     - _to_rgb_array(recon).astype(np.int16)).mean() / 255.0
        if err < mejor_err:
            mejor_err, mejor_b = err, b
    return float(1.0 - mejor_err), mejor_b


def _asimetria(arr: np.ndarray) -> float:
    """Diferencia con el espejo horizontal (0..1). Algo de asimetría = mano humana."""
    flip = arr[:, ::-1, :]
    return float(np.abs(arr.astype(np.int16) - flip.astype(np.int16)).mean() / 255.0)


def compute_local_metrics(img: Image.Image) -> dict:
    arr = _to_rgb_array(img)
    entropia   = _entropia_luminancia(arr)
    riqueza    = _riqueza_cromatica(arr)
    coher, blk = _grilla_pixel_art(arr)
    asim       = _asimetria(arr)

    # Mapeo crudo → componentes computables (0..1).
    variabilidad = float(np.clip(0.5 * entropia + 0.5 * riqueza, 0, 1))
    kohaerenz    = float(np.clip(coher, 0, 1))
    # Corrección: ni espejo perfecto (sospechoso) ni caos total. Pico ~0.25 de asimetría.
    korrektur    = float(np.clip(1.0 - abs(asim - 0.25) / 0.25, 0, 1))

    return {
        "entropia": round(entropia, 4),
        "riqueza_cromatica": round(riqueza, 4),
        "coherencia_grilla": round(coher, 4),
        "bloque_px": blk,
        "asimetria": round(asim, 4),
        "_scores": {
            "variabilidad": round(variabilidad, 4),
            "kohaerenz": round(kohaerenz, 4),
            "korrektur": round(korrektur, 4),
        },
    }


# ─── CAPA IA (opcional) ─────────────────────────────────────────────────────

def analyze_with_ai(img_b64: str, declared_process: str = "") -> dict:
    """
    Estima verlauf/prozess/korrektur vía Bedrock (Claude).
    ⚠️ Criterio y temperatura A AFINAR. Si no hay boto3/credenciales -> excepción
    y el caller cae al modo local.
    """
    import boto3  # import perezoso: solo si use_ai=True
    client = boto3.client("bedrock-runtime", region_name=BEDROCK_REGION)
    body = {
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": 400,
        "temperature": TEMPERATURE,  # ⚠️ A AFINAR
        "messages": [{
            "role": "user",
            "content": [
                {"type": "image", "source": {"type": "base64",
                 "media_type": "image/png", "data": img_b64}},
                {"type": "text", "text": CRITERIO_PROMPT +
                 f"\nProceso declarado por el autor: {declared_process or '(no declarado)'}"},
            ],
        }],
    }
    resp = client.invoke_model(modelId=BEDROCK_MODEL, body=json.dumps(body))
    out = json.loads(resp["body"].read())
    txt = out["content"][0]["text"]
    return json.loads(txt[txt.find("{"): txt.rfind("}") + 1])


# ─── CÁLCULO ARTKARMA ─────────────────────────────────────────────────────────

def _grado(k: float) -> tuple[str, str]:
    if k >= 0.85: return "A", "Humanidad alta"
    if k >= 0.70: return "B", "Probablemente humana"
    if k >= 0.50: return "C", "Requiere revisión"
    return "D", "Señales no humanas"


def compute_artkarma(c: ArtComponents) -> float:
    k = (c.variabilidad * PESOS["variabilidad"]
         + c.verlauf     * PESOS["verlauf"]
         + c.kohaerenz   * PESOS["kohaerenz"]
         + c.prozess     * PESOS["prozess"]
         + c.korrektur   * PESOS["korrektur"])
    return float(round(k, 4))


# ─── FUNCIÓN PRINCIPAL ─────────────────────────────────────────────────────────

def verificar_obra(path: str, titulo: str = None, autor: str = None,
                   declared_process: str = "", use_ai: bool = False) -> dict:
    """
    Analiza una obra y devuelve el análisis estructurado (NO firma ni encadena).
    Análogo a verificar_lote() del COF Cebada.
    """
    with open(path, "rb") as f:
        raw = f.read()
    file_sha256 = hashlib.sha256(raw).hexdigest()
    img = Image.open(io.BytesIO(raw))

    m = compute_local_metrics(img)
    s = m["_scores"]

    # Verlauf/Prozess: hoy neutrales (0.5) salvo que la capa IA los estime.
    verlauf = prozess = 0.5
    korrektur = s["korrektur"]
    fuente = "local"

    if use_ai:
        try:
            import base64
            buf = io.BytesIO(); img.convert("RGB").save(buf, format="PNG")
            b64 = base64.b64encode(buf.getvalue()).decode()
            ia = analyze_with_ai(b64, declared_process)
            verlauf   = float(np.clip(ia.get("verlauf", 0.5), 0, 1))
            prozess   = float(np.clip(ia.get("prozess", 0.5), 0, 1))
            korrektur = float(np.clip(ia.get("korrektur", korrektur), 0, 1))
            fuente = "bedrock"
        except Exception as e:
            m["ia_error"] = f"{type(e).__name__}: {e}"  # cae a modo local

    comps = ArtComponents(
        variabilidad=s["variabilidad"], verlauf=verlauf,
        kohaerenz=s["kohaerenz"], prozess=prozess, korrektur=korrektur,
    )
    k = compute_artkarma(comps)
    grado, veredicto = _grado(k)

    analysis = ArtAnalysis(
        titulo=titulo, autor=autor, file_sha256=file_sha256,
        components=comps, artkarma=k, grado=grado, veredicto=veredicto,
        fuente_ia=fuente, metrics_raw=m,
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
    )
    return analysis.model_dump()


if __name__ == "__main__":
    import sys
    ruta = sys.argv[1] if len(sys.argv) > 1 else "pixilartdrawing.png"
    r = verificar_obra(ruta, titulo="obra de prueba", autor="@tio-ho")
    print(json.dumps(r, indent=2, ensure_ascii=False))
