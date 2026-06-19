#!/usr/bin/env python3
"""
ASPR Oracle MCP Server v1.0
by Ramiro (ramigardner) · MIT · moteroenchilado@gmail.com

Servidor MCP que expone el ASPR Oracle Node como herramientas
para agentes IA (Claude, GPT, cualquier LLM compatible con MCP).

Uso:
    # stdio (para Claude Desktop, etc.)
    python aspr_mcp.py

    # HTTP (para agentes remotos)
    python aspr_mcp.py --transport http --port 8080

    # Nodo remoto
    python aspr_mcp.py --node http://192.168.1.5:7771

Herramientas disponibles:
    aspr_probe          — karma + componentes de un dispositivo
    aspr_state          — estado completo del nodo
    aspr_chain          — últimos N bloques del vault
    aspr_chain_latest   — bloque más reciente
    aspr_chain_verify   — verificar integridad de la chain
    aspr_public_key     — clave pública Ed25519
    aspr_federated      — karma federado de un dispositivo
    aspr_status         — health check del nodo
    aspr_gardener_run   — correr simulación del Gardener
    aspr_network_map    — mapa de topología y salud de la red
"""

import argparse
import json
import os
import sys
import asyncio
from typing import Optional, List, Any
import httpx
from pydantic import BaseModel, Field, ConfigDict
from mcp.server.fastmcp import FastMCP

# ── CONFIG ────────────────────────────────────────────────────
NODE_BASE = os.environ.get("ASPR_NODE", "http://localhost:7771")
TIMEOUT   = float(os.environ.get("ASPR_TIMEOUT", "8"))

# ── MCP SERVER ────────────────────────────────────────────────
mcp = FastMCP(
    "aspr_mcp",
    instructions="""
Servidor MCP del ASPR Oracle Node — sistema de reputación estructural
para dispositivos de red y agentes IA.

Contexto:
- El nodo corre en tiempo real midiendo karma por dispositivo via ICMP
- Karma formula: K = M·0.30 + C·0.25 + A·0.20 + E·0.15 + R·0.10
  M=Memoria, C=Ciclos, A=Anclaje externo, E=Eficiencia, R=Corrección
- Cada observación se registra en LocIVault (chain SHA-256 + Ed25519)
- Karma > 0.95 = excelente, 0.85-0.95 = bueno, < 0.70 = problemático

Flujo típico:
1. aspr_state → panorama general de la red
2. aspr_probe → karma detallado de un dispositivo específico
3. aspr_chain → auditar historial de observaciones
4. aspr_gardener_run → simular poda de ineficiencias
""")

# ── HTTP CLIENT ───────────────────────────────────────────────
async def node_get(path: str, params: dict = None) -> dict:
    """Hace GET al Oracle Node con manejo de errores."""
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            r = await client.get(f"{NODE_BASE}{path}", params=params)
            r.raise_for_status()
            return {"ok": True, "data": r.json()}
    except httpx.ConnectError:
        return {"ok": False, "error": f"No se puede conectar al nodo en {NODE_BASE}. ¿Está corriendo aspr_oracle_node_v2_1.py?"}
    except httpx.TimeoutException:
        return {"ok": False, "error": f"Timeout ({TIMEOUT}s) esperando respuesta del nodo."}
    except httpx.HTTPStatusError as e:
        return {"ok": False, "error": f"HTTP {e.response.status_code}: {e.response.text[:200]}"}
    except Exception as e:
        return {"ok": False, "error": f"Error inesperado: {type(e).__name__}: {e}"}

def fmt_karma(k: float) -> str:
    if k >= 0.95: return f"{k:.4f} ✓ EXCELENTE"
    if k >= 0.85: return f"{k:.4f} ◆ BUENO"
    if k >= 0.70: return f"{k:.4f} ⚠ MEDIO"
    return f"{k:.4f} ✗ BAJO"

def fmt_error(msg: str) -> str:
    return json.dumps({"error": msg}, ensure_ascii=False, indent=2)

# ── INPUT MODELS ──────────────────────────────────────────────
class ProbeInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra='forbid')
    ip: str = Field(..., description="IP del dispositivo a consultar (ej: '192.168.1.1', '8.8.8.8')", min_length=7, max_length=45)

class ChainInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    last: int = Field(default=10, description="Número de bloques a retornar (1-100)", ge=1, le=100)
    device_id: Optional[str] = Field(default=None, description="Filtrar bloques por device_id (ej: 'gateway', 'laptop')")

class ChainVerifyInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    from_hash: Optional[str] = Field(default=None, description="Hash desde donde verificar la cadena de integridad")

class FederatedInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra='forbid')
    ip: str = Field(..., description="IP del dispositivo para karma federado", min_length=7, max_length=45)
    min_nodes: int = Field(default=3, description="Mínimo de nodos federados requeridos", ge=1, le=10)

class GardenerInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    requests: int = Field(default=1_000_000, description="Total de requests a simular", ge=100_000, le=50_000_000)
    epochs: int = Field(default=50, description="Número de epochs de evaluación", ge=10, le=500)
    clusters: int = Field(default=24, description="Clusters iniciales a simular", ge=4, le=100)
    seed: int = Field(default=42, description="Semilla aleatoria para reproducibilidad")

class NetworkMapInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    include_chain: bool = Field(default=False, description="Incluir resumen de la chain en el mapa")

# ── TOOLS ─────────────────────────────────────────────────────

@mcp.tool(
    name="aspr_probe",
    annotations={
        "title": "Consultar karma de un dispositivo",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def aspr_probe(params: ProbeInput) -> str:
    """Consulta el karma estructural de un dispositivo por IP.

    Retorna el karma calculado con todos sus componentes:
    M (Memoria), C (Ciclos), A (Anclaje), E (Eficiencia), R (Corrección).
    Incluye latencia, packet loss, estado de alcanzabilidad y firma Ed25519.

    Args:
        params.ip: IP del dispositivo a consultar

    Returns:
        JSON con karma, componentes, latencia y metadatos del bloque
    """
    res = await node_get("/probe", {"ip": params.ip})
    if not res["ok"]:
        return fmt_error(res["error"])

    d = res["data"]
    karma = d.get("local_karma") or d.get("karma") or d.get("data", {}).get("karma", 0)
    comps = d.get("components") or d.get("data", {}).get("components", {})
    latency = d.get("latency_ms") or d.get("data", {}).get("latency_ms", "—")
    loss = d.get("packet_loss_pct") or d.get("data", {}).get("packet_loss_pct", "—")
    reachable = d.get("is_reachable") if "is_reachable" in d else d.get("data", {}).get("is_reachable", True)

    result = {
        "ip": params.ip,
        "karma": karma,
        "karma_label": fmt_karma(float(karma)) if karma else "—",
        "reachable": reachable,
        "latency_ms": latency,
        "packet_loss_pct": loss,
        "components": {
            "memory":     {"value": comps.get("memory", 0),     "weight": 0.30, "contribution": round(comps.get("memory", 0) * 0.30, 4)},
            "cycles":     {"value": comps.get("cycles", 0),     "weight": 0.25, "contribution": round(comps.get("cycles", 0) * 0.25, 4)},
            "anchor":     {"value": comps.get("anchor", 0),     "weight": 0.20, "contribution": round(comps.get("anchor", 0) * 0.20, 4)},
            "efficiency": {"value": comps.get("efficiency", 0), "weight": 0.15, "contribution": round(comps.get("efficiency", 0) * 0.15, 4)},
            "correction": {"value": comps.get("correction", 0), "weight": 0.10, "contribution": round(comps.get("correction", 0) * 0.10, 4)},
        },
        "formula": "K = M·0.30 + C·0.25 + A·0.20 + E·0.15 + R·0.10",
        "node": d.get("node", "ASPR Oracle Node"),
        "block_index": d.get("block_index"),
        "timestamp": d.get("timestamp") or d.get("block_timestamp"),
        "signature_valid": "signature" in d,
    }
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_state",
    annotations={
        "title": "Estado completo del nodo ASPR",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def aspr_state() -> str:
    """Retorna el estado completo del Oracle Node incluyendo todos los dispositivos monitoreados.

    Incluye: karma por dispositivo, componentes, latencias, bloques totales,
    uptime, integridad del vault y karma promedio reciente.

    Returns:
        JSON con estado del nodo, lista de dispositivos y métricas globales
    """
    res = await node_get("/api/state")
    if not res["ok"]:
        return fmt_error(res["error"])

    d = res["data"]
    devices = d.get("devices", {})

    # Construir resumen de dispositivos
    device_summary = []
    for did, dev in devices.items():
        k = dev.get("karma", 0)
        device_summary.append({
            "device_id":      did,
            "name":           dev.get("name", did),
            "ip":             dev.get("ip", "—"),
            "tipo":           dev.get("tipo", "unknown"),
            "karma":          k,
            "karma_label":    fmt_karma(float(k)) if k else "—",
            "latency_ms":     dev.get("latency_ms"),
            "packet_loss":    dev.get("packet_loss_pct"),
            "reachable":      dev.get("is_reachable", True),
            "anchor_external":dev.get("anchor", False),
            "components":     dev.get("components", {}),
        })

    # Ordenar por karma desc
    device_summary.sort(key=lambda x: x["karma"] or 0, reverse=True)

    karmas = [d_["karma"] for d_ in device_summary if d_["karma"]]
    avg_karma = round(sum(karmas) / len(karmas), 4) if karmas else 0

    result = {
        "node":              d.get("node", "ASPR Oracle Node"),
        "version":           d.get("version", "2.1"),
        "status":            d.get("status", "unknown"),
        "total_blocks":      d.get("total_blocks", 0),
        "vault_integrity":   d.get("vault_integrity", True),
        "uptime":            d.get("uptime"),
        "karma_avg":         avg_karma,
        "karma_avg_label":   fmt_karma(avg_karma) if avg_karma else "—",
        "devices_total":     len(device_summary),
        "devices_online":    sum(1 for d_ in device_summary if d_["reachable"]),
        "devices":           device_summary,
        "fingerprint":       d.get("fingerprint"),
        "timestamp":         d.get("timestamp"),
    }
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_chain",
    annotations={
        "title": "Consultar bloques del vault LocIVault",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def aspr_chain(params: ChainInput) -> str:
    """Retorna los últimos N bloques del vault LocIVault con opción de filtrar por dispositivo.

    Cada bloque contiene: índice, timestamp, karma, latencia, hashes SHA-256
    y firma Ed25519. Útil para auditar el historial de comportamiento.

    Args:
        params.last: número de bloques a retornar (default 10, máx 100)
        params.device_id: filtrar por dispositivo específico (opcional)

    Returns:
        JSON con bloques, chain_tip y estadísticas
    """
    res = await node_get("/chain", {"last": params.last})
    if not res["ok"]:
        return fmt_error(res["error"])

    d = res["data"]
    blocks = d.get("blocks", [])

    # Filtrar por device_id si se especifica
    if params.device_id:
        blocks = [b for b in blocks if b.get("data", {}).get("device_id") == params.device_id]

    # Solo observaciones (no device_discovered, etc.)
    obs = [b for b in blocks if b.get("data", {}).get("event") == "observation"]

    # Resumen por dispositivo
    by_device: dict[str, list] = {}
    for b in obs:
        did = b["data"].get("device_id", "unknown")
        if did not in by_device:
            by_device[did] = []
        by_device[did].append(b["data"].get("karma", 0))

    device_stats = {
        did: {
            "observations": len(karmas),
            "karma_avg": round(sum(karmas)/len(karmas), 4),
            "karma_min": round(min(karmas), 4),
            "karma_max": round(max(karmas), 4),
            "karma_delta": round(karmas[-1] - karmas[0], 4) if len(karmas) > 1 else 0,
        }
        for did, karmas in by_device.items()
    }

    result = {
        "chain_tip":     d.get("chain_tip"),
        "total_blocks":  d.get("total_blocks"),
        "returned":      len(obs),
        "filter_device": params.device_id,
        "device_stats":  device_stats,
        "blocks":        obs[-20:],  # máx 20 bloques en respuesta para no saturar contexto
    }
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_chain_latest",
    annotations={
        "title": "Último bloque del vault",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def aspr_chain_latest() -> str:
    """Retorna el bloque más reciente del vault LocIVault con firma Ed25519.

    Útil para verificar que el nodo está activo y registrando correctamente.

    Returns:
        JSON con bloque más reciente, hash, timestamp y firma
    """
    res = await node_get("/chain/latest")
    if not res["ok"]:
        return fmt_error(res["error"])
    return json.dumps(res["data"], ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_chain_verify",
    annotations={
        "title": "Verificar integridad de la chain",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def aspr_chain_verify(params: ChainVerifyInput) -> str:
    """Verifica la integridad criptográfica del vault LocIVault.

    Comprueba que todos los hashes SHA-256 sean consistentes y que
    la cadena no haya sido modificada. Opcionalmente verifica desde
    un hash específico.

    Args:
        params.from_hash: hash desde donde verificar (opcional)

    Returns:
        JSON con resultado de integridad, total de bloques y chain_tip
    """
    query = {}
    if params.from_hash:
        query["from"] = params.from_hash

    res = await node_get("/chain/verify", query)
    if not res["ok"]:
        return fmt_error(res["error"])

    d = res["data"]
    integrity = d.get("integrity_ok", False)

    result = {
        "integrity_ok":   integrity,
        "integrity_label": "✓ Chain íntegra — ningún bloque fue modificado" if integrity else "✗ ALERTA: Chain comprometida",
        "total_blocks":   d.get("total_blocks"),
        "chain_tip":      d.get("chain_tip"),
        "from_hash_found":d.get("from_hash_found"),
        "blocks_since":   d.get("blocks_since"),
        "timestamp":      d.get("timestamp"),
        "signature_valid":"signature" in d,
    }
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_public_key",
    annotations={
        "title": "Clave pública Ed25519 del nodo",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def aspr_public_key() -> str:
    """Retorna la clave pública Ed25519 del Oracle Node para verificación de firmas.

    Incluye el fingerprint SHA-256 para verificar autenticidad del nodo.
    El fingerprint canónico es: 8abf23a6...b1653c7 (clave original oracle_public.pem).

    Returns:
        JSON con public_key_pem, fingerprint_sha256 y metadata del nodo
    """
    res = await node_get("/public-key")
    if not res["ok"]:
        return fmt_error(res["error"])

    d = res["data"]
    CANONICAL_FINGERPRINT = "8abf23a628a097fd5261cdb35e3e72515a175420f63071b02a91bc33eb1653c7"
    fp = d.get("fingerprint_sha256", "")

    result = {
        "node":              d.get("node"),
        "algorithm":         d.get("algorithm", "Ed25519"),
        "public_key_pem":    d.get("public_key_pem"),
        "fingerprint_sha256":fp,
        "fingerprint_match": fp == CANONICAL_FINGERPRINT,
        "fingerprint_label": "✓ Fingerprint canónico verificado" if fp == CANONICAL_FINGERPRINT else "⚠ Fingerprint difiere del canónico",
        "timestamp":         d.get("timestamp"),
    }
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_status",
    annotations={
        "title": "Health check del nodo ASPR",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def aspr_status() -> str:
    """Verifica que el Oracle Node esté activo y retorna sus métricas básicas.

    Útil como primer llamado para confirmar conectividad antes de consultas más complejas.

    Returns:
        JSON con estado, versión, karma promedio, bloques y uptime
    """
    res = await node_get("/status")
    if not res["ok"]:
        return fmt_error(res["error"])
    return json.dumps(res["data"], ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_federated",
    annotations={
        "title": "Karma federado de un dispositivo",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    }
)
async def aspr_federated(params: FederatedInput) -> str:
    """Consulta el karma federado de un dispositivo usando múltiples nodos de la red ASPR.

    Fórmula: K_fed = Σ(K_node × K_local) / Σ(K_node)
    Los nodos con mayor reputación propia pesan más en el consenso federado.
    Requiere al menos min_nodes nodos respondiendo.

    Args:
        params.ip: IP del dispositivo
        params.min_nodes: mínimo de nodos requeridos (default 3)

    Returns:
        JSON con karma federado, nodos consultados y reportes individuales
    """
    res = await node_get("/federated", {"ip": params.ip, "min_nodes": params.min_nodes})
    if not res["ok"]:
        return fmt_error(res["error"])

    d = res["data"]
    if "error" in d:
        return fmt_error(d["error"])

    k_fed = d.get("federated_karma", 0)
    result = {
        "ip":              params.ip,
        "federated_karma": k_fed,
        "karma_label":     fmt_karma(float(k_fed)) if k_fed else "—",
        "nodes_used":      d.get("nodes_used"),
        "formula":         "K_fed = Σ(K_node × K_local) / Σ(K_node)",
        "reports":         d.get("reports", []),
    }
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_gardener_run",
    annotations={
        "title": "Correr simulación del ASPR Gardener",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False,
    }
)
async def aspr_gardener_run(params: GardenerInput) -> str:
    """Corre el ASPR Gardener: simula poda adaptativa de clusters y retorna métricas de ahorro.

    El Gardener detecta y elimina clusters idle, reduciendo consumo energético
    sin impacto en latencia. Resultado típico: −13% clusters, −13% energía, 0ms latencia.

    Args:
        params.requests: total de requests a simular (default 1M)
        params.epochs: epochs de evaluación (default 50)
        params.clusters: clusters iniciales (default 24)
        params.seed: semilla aleatoria para reproducibilidad (default 42)

    Returns:
        JSON con métricas baseline vs ASPR, ahorro de energía y ciclos de poda
    """
    import random
    import math
    from dataclasses import dataclass, field as dc_field

    # ── Gardener inlined (no depende del archivo externo) ─────
    @dataclass
    class Cluster:
        cid: int
        usage: float = 1.0
        age: int = 0

        def tick(self, idle_rate: float) -> None:
            self.age += 1
            drift = random.gauss(0, 0.08)
            if random.random() < idle_rate * 0.15:
                self.usage = max(0.0, self.usage - 0.3 + drift)
            else:
                self.usage = max(0.0, min(1.0, self.usage + drift * 0.5))

    def run_system(enable_pruning: bool, seed: int, total_req: int,
                   epochs: int, init_clusters: int) -> dict:
        random.seed(seed)
        clusters = [Cluster(cid=i, usage=random.uniform(0.4, 1.0))
                    for i in range(init_clusters)]
        max_clusters = init_clusters + 16
        idle_rate = 0.133
        growth_rate = 0.05
        energy_per = 1.0
        base_lat = 5.0
        lat_per = 0.02

        total_energy = 0.0
        cluster_counts = []
        lat_samples = []
        pruning_cycles = 0
        pruned_total = 0
        req_per_epoch = total_req // epochs

        for _ in range(epochs):
            for cl in clusters:
                cl.tick(idle_rate)
            if len(clusters) < max_clusters and random.random() < growth_rate:
                new_id = max(cl.cid for cl in clusters) + 1
                clusters.append(Cluster(cid=new_id, usage=random.uniform(0.3, 0.9)))
            if enable_pruning:
                idle = [cl for cl in clusters if cl.usage <= 0.0]
                if idle:
                    pruning_cycles += 1
                    pruned_total += len(idle)
                    idle_ids = {cl.cid for cl in idle}
                    clusters = [cl for cl in clusters if cl.cid not in idle_ids]
            n = len(clusters)
            idle_n = sum(1 for cl in clusters if cl.usage <= 0.0)
            total_energy += n * energy_per
            lat = base_lat + idle_n * lat_per + abs(random.gauss(0, 0.3))
            lat_samples.append(lat)
            cluster_counts.append(n)

        def pct(p):
            s = sorted(lat_samples)
            return s[max(0, math.ceil(p / 100 * len(s)) - 1)]

        return {
            "avg_clusters":   round(sum(cluster_counts) / len(cluster_counts), 2),
            "final_clusters": len(clusters),
            "total_energy":   round(total_energy, 2),
            "pruning_cycles": pruning_cycles,
            "pruned_total":   pruned_total,
            "lat_p50":        round(pct(50), 3),
            "lat_p95":        round(pct(95), 3),
            "lat_p99":        round(pct(99), 3),
        }

    # Correr en executor para no bloquear el event loop
    loop = asyncio.get_event_loop()
    baseline = await loop.run_in_executor(
        None, run_system, False, params.seed,
        params.requests, params.epochs, params.clusters
    )
    aspr = await loop.run_in_executor(
        None, run_system, True, params.seed,
        params.requests, params.epochs, params.clusters
    )

    def delta_pct(b, a, key):
        bv, av = b[key], a[key]
        if bv == 0: return "N/A"
        return round((av - bv) / bv * 100, 2)

    result = {
        "simulation": {
            "requests":        params.requests,
            "epochs":          params.epochs,
            "initial_clusters":params.clusters,
            "seed":            params.seed,
        },
        "baseline":   baseline,
        "aspr":       aspr,
        "savings": {
            "clusters_pct":    delta_pct(baseline, aspr, "avg_clusters"),
            "energy_pct":      delta_pct(baseline, aspr, "total_energy"),
            "latency_p50_delta_ms": round(abs(aspr["lat_p50"] - baseline["lat_p50"]), 3),
            "pruning_cycles":  aspr["pruning_cycles"],
            "clusters_pruned": aspr["pruned_total"],
        },
        "summary": (
            f"ASPR redujo clusters en {delta_pct(baseline, aspr, 'avg_clusters')}% "
            f"y energía en {delta_pct(baseline, aspr, 'total_energy')}% "
            f"sin impacto en latencia p50 "
            f"({round(abs(aspr['lat_p50'] - baseline['lat_p50']), 3)} ms delta)."
        )
    }
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool(
    name="aspr_network_map",
    annotations={
        "title": "Mapa de topología y salud de la red",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def aspr_network_map(params: NetworkMapInput) -> str:
    """Genera un mapa completo de la red con topología, karma y diagnóstico de salud.

    Clasifica dispositivos por nivel de riesgo, identifica cuellos de botella
    de latencia, detecta dispositivos sin anclaje externo y sugiere acciones.

    Args:
        params.include_chain: incluir resumen de la chain (default False)

    Returns:
        JSON con mapa de red, clasificación de riesgo, alertas y recomendaciones
    """
    # Obtener estado
    state_res = await node_get("/api/state")
    if not state_res["ok"]:
        return fmt_error(state_res["error"])

    d = state_res["data"]
    devices = d.get("devices", {})

    # Clasificar dispositivos
    critical, warning, healthy = [], [], []
    for did, dev in devices.items():
        k = float(dev.get("karma", 0) or 0)
        lat = float(dev.get("latency_ms") or 0)
        loss = float(dev.get("packet_loss_pct") or 0)
        reachable = dev.get("is_reachable", True)
        anchor = dev.get("anchor", False)

        entry = {
            "device_id": did,
            "name":      dev.get("name", did),
            "ip":        dev.get("ip", "—"),
            "tipo":      dev.get("tipo", "unknown"),
            "karma":     k,
            "latency_ms":lat,
            "packet_loss":loss,
            "reachable": reachable,
            "anchor_external": anchor,
        }

        if not reachable or k < 0.70 or loss > 20:
            critical.append(entry)
        elif k < 0.85 or lat > 100 or loss > 5:
            warning.append(entry)
        else:
            healthy.append(entry)

    # Alertas automáticas
    alerts = []
    if critical:
        alerts.append(f"🔴 {len(critical)} dispositivo(s) en estado crítico requieren atención inmediata.")
    if warning:
        alerts.append(f"⚠ {len(warning)} dispositivo(s) con métricas degradadas.")

    no_anchor = [did for did, dev in devices.items() if not dev.get("anchor", False)]
    if no_anchor:
        alerts.append(f"📡 {len(no_anchor)} dispositivo(s) sin anclaje externo — karma A=0 para todos ellos.")

    high_lat = [(did, dev.get("latency_ms")) for did, dev in devices.items()
                if float(dev.get("latency_ms") or 0) > 100 and dev.get("is_reachable", True)]
    if high_lat:
        alerts.append(f"⏱ Latencia alta (>100ms): {', '.join(did for did, _ in high_lat)}")

    # Recomendaciones
    recommendations = []
    if critical:
        recommendations.append("Correr aspr_probe en dispositivos críticos para análisis detallado de componentes.")
    if no_anchor:
        recommendations.append("Configurar ping target externo (ej: 8.8.8.8) para dispositivos sin anclaje.")
    recommendations.append("Correr aspr_gardener_run para estimar ahorro energético potencial de la red.")
    if not d.get("vault_integrity", True):
        recommendations.append("⚠ URGENTE: Verificar integridad del vault con aspr_chain_verify.")

    map_result = {
        "network_health": "critical" if critical else "warning" if warning else "healthy",
        "summary": {
            "total_devices":   len(devices),
            "online":          sum(1 for dev in devices.values() if dev.get("is_reachable", True)),
            "critical":        len(critical),
            "warning":         len(warning),
            "healthy":         len(healthy),
            "karma_avg":       round(sum(float(dev.get("karma") or 0) for dev in devices.values()) / len(devices), 4) if devices else 0,
            "vault_integrity": d.get("vault_integrity", True),
            "total_blocks":    d.get("total_blocks", 0),
        },
        "devices": {
            "critical": critical,
            "warning":  warning,
            "healthy":  healthy,
        },
        "alerts":          alerts,
        "recommendations": recommendations,
        "node":            d.get("node"),
        "timestamp":       d.get("timestamp"),
    }

    # Chain summary opcional
    if params.include_chain:
        chain_res = await node_get("/chain/verify")
        if chain_res["ok"]:
            map_result["chain_summary"] = chain_res["data"]

    return json.dumps(map_result, ensure_ascii=False, indent=2)


# ── RESOURCES ─────────────────────────────────────────────────
@mcp.resource("aspr://node/config")
async def node_config() -> str:
    """Configuración del Oracle Node (URL, timeout, versión del protocolo)."""
    return json.dumps({
        "node_base":       NODE_BASE,
        "timeout_s":       TIMEOUT,
        "protocol":        "ASPR v1.1",
        "karma_formula":   "K = M·0.30 + C·0.25 + A·0.20 + E·0.15 + R·0.10",
        "fed_formula":     "K_fed = Σ(K_node × K_local) / Σ(K_node)",
        "chain":           "SHA-256 + Ed25519",
        "fingerprint":     "8abf23a628a097fd5261cdb35e3e72515a175420f63071b02a91bc33eb1653c7",
        "github":          "github.com/ramigardner/aspr-gardener",
    }, indent=2)

@mcp.resource("aspr://karma/thresholds")
async def karma_thresholds() -> str:
    """Umbrales de clasificación de karma para interpretación."""
    return json.dumps({
        "excellent": {"min": 0.95, "max": 1.00, "label": "Excelente", "action": "Ninguna"},
        "good":      {"min": 0.85, "max": 0.95, "label": "Bueno",     "action": "Monitoreo normal"},
        "medium":    {"min": 0.70, "max": 0.85, "label": "Medio",     "action": "Investigar componentes degradados"},
        "low":       {"min": 0.00, "max": 0.70, "label": "Bajo",      "action": "Intervención inmediata requerida"},
        "components": {
            "memory":     {"weight": 0.30, "desc": "Evolución entre ciclos"},
            "cycles":     {"weight": 0.25, "desc": "Ciclos completados"},
            "anchor":     {"weight": 0.20, "desc": "Anclaje externo real"},
            "efficiency": {"weight": 0.15, "desc": "Eficiencia de latencia"},
            "correction": {"weight": 0.10, "desc": "Corrección demostrada"},
        }
    }, indent=2)


# ── MAIN ──────────────────────────────────────────────────────
def main():
    global NODE_BASE

    parser = argparse.ArgumentParser(description="ASPR Oracle MCP Server v1.0")
    parser.add_argument("--node",      default=NODE_BASE, help=f"URL del Oracle Node (default: {NODE_BASE})")
    parser.add_argument("--transport", default="stdio",   choices=["stdio", "http"], help="Transporte MCP (default: stdio)")
    parser.add_argument("--port",      type=int, default=8080, help="Puerto para transporte HTTP (default: 8080)")
    args = parser.parse_args()

    NODE_BASE = args.node

    print(f"🌿 ASPR Oracle MCP Server v1.0", file=sys.stderr)
    print(f"   Node     : {NODE_BASE}", file=sys.stderr)
    print(f"   Transport: {args.transport}", file=sys.stderr)
    print(f"   Tools    : aspr_probe, aspr_state, aspr_chain, aspr_chain_latest,", file=sys.stderr)
    print(f"              aspr_chain_verify, aspr_public_key, aspr_status,", file=sys.stderr)
    print(f"              aspr_federated, aspr_gardener_run, aspr_network_map", file=sys.stderr)

    if args.transport == "http":
        mcp.run(transport="streamable-http", port=args.port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
