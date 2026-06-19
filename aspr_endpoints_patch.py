#!/usr/bin/env python3
"""
ASPR GARDENER — PARCHE DE ENDPOINTS v2
=======================================
Agrega 4 endpoints nuevos al servidor existente.

INSTRUCCIONES:
1. Abrí tu archivo principal del servidor (aspr_gardener.py o aspr_live.py)
2. Buscá la clase Handler y su método do_GET
3. Pegá el BLOQUE A dentro de la clase Handler (nuevo método)
4. Pegá el BLOQUE B dentro de do_GET, ANTES del else final que sirve el HTML
5. Agregá las importaciones del BLOQUE C al inicio del archivo si no las tenés

Compatible con: karma_integrado_por_capas.py + ghost_balancer_v2.py
"""

# ============================================================
# BLOQUE C — IMPORTACIONES (agregar al inicio del archivo)
# ============================================================
# from urllib.parse import urlparse, parse_qs
# from cryptography.hazmat.primitives import serialization
# from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
# import base64

# ============================================================
# BLOQUE A — Método helper (agregar dentro de la clase Handler)
# ============================================================

BLOQUE_A = '''
    def _json(self, status: int, data: dict):
        """Envía respuesta JSON con CORS habilitado para agentes externos."""
        body = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)
'''

# ============================================================
# BLOQUE B — Endpoints nuevos (agregar dentro de do_GET)
# ============================================================

BLOQUE_B = '''
            # ── /public-key ─────────────────────────────────────────
            # Expone clave pública Ed25519 + fingerprint SHA-256.
            # Los clientes verifican el fingerprint contra el README
            # del repo GitHub antes de confiar en el nodo.
            elif self.path == "/public-key":
                try:
                    pub_pem = aspr.private_key.public_key().public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo
                    ).decode("utf-8")
                    fingerprint = hashlib.sha256(pub_pem.encode()).hexdigest()
                    self._json(200, {
                        "node": "ASPR Oracle Node v2.0",
                        "algorithm": "Ed25519",
                        "public_key_pem": pub_pem,
                        "fingerprint_sha256": fingerprint,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "verify_at": "https://github.com/ramigardner/aspr-gardener#public-key",
                        "note": "Verificá que fingerprint_sha256 coincida con el README antes de confiar."
                    })
                except Exception as ex:
                    self._json(500, {"error": str(ex)})

            # ── /chain/latest ────────────────────────────────────────
            # Último bloque de la chain, firmado con Ed25519.
            # Ideal para checkpointing automático (cron cada hora).
            # Cualquier agente puede verificar que la chain
            # existía en este momento y no fue alterada después.
            elif self.path == "/chain/latest":
                chain = aspr.vault._chain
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
                        "vault_integrity": aspr.vault.verify_integrity(),
                    }
                    # Firmar solo los campos de datos (no la firma misma)
                    msg = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
                    sig = aspr.private_key.sign(msg)
                    payload["signature"] = base64.b64encode(sig).decode()
                    payload["public_key"] = aspr.private_key.public_key().public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo
                    ).decode()
                    self._json(200, payload)

            # ── /chain?last=N ────────────────────────────────────────
            # Últimos N bloques (máx 100, default 10).
            # Permite auditoría parcial sin exponer toda la chain.
            elif self.path.startswith("/chain/verify"):
                parsed = urlparse(self.path)
                params = parse_qs(parsed.query)
                from_hash = params.get("from", [None])[0]
                chain = aspr.vault._chain
                integrity_ok = aspr.vault.verify_integrity()
                result = {
                    "node": "ASPR Oracle Node v2.0",
                    "endpoint": "chain/verify",
                    "total_blocks": len(chain),
                    "integrity_ok": integrity_ok,
                    "chain_tip": chain[-1]["entry_hash"] if chain else None,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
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
                        result["warning"] = (
                            "Hash no encontrado en la chain. "
                            "O la chain fue reseteada, o el hash es incorrecto."
                        )
                # Firmar el resultado
                msg_fields = {k: v for k, v in result.items()}
                msg = json.dumps(msg_fields, sort_keys=True, ensure_ascii=False).encode()
                sig = aspr.private_key.sign(msg)
                result["signature"] = base64.b64encode(sig).decode()
                self._json(200, result)

            elif self.path.startswith("/chain"):
                parsed = urlparse(self.path)
                params = parse_qs(parsed.query)
                try:
                    n = min(int(params.get("last", [10])[0]), 100)
                except (ValueError, IndexError):
                    n = 10
                chain = aspr.vault._chain
                blocks = chain[-n:] if chain else []
                tip = chain[-1]["entry_hash"] if chain else None
                ts = datetime.now(timezone.utc).isoformat()
                payload = {
                    "node": "ASPR Oracle Node v2.0",
                    "endpoint": "chain",
                    "requested": n,
                    "returned": len(blocks),
                    "total_blocks": len(chain),
                    "chain_tip": tip,
                    "timestamp": ts,
                    "blocks": blocks,
                }
                # La firma cubre solo el resumen, no los bloques completos
                summary = {
                    "chain_tip": tip,
                    "total_blocks": len(chain),
                    "returned": len(blocks),
                    "timestamp": ts,
                }
                msg = json.dumps(summary, sort_keys=True, ensure_ascii=False).encode()
                sig = aspr.private_key.sign(msg)
                payload["signature"] = base64.b64encode(sig).decode()
                self._json(200, payload)
'''

# ============================================================
# CLIENTE DE VERIFICACIÓN — para otros agentes o IAs
# Guardá esto como: aspr_client.py
# ============================================================

CLIENTE = '''#!/usr/bin/env python3
"""
ASPR Client — Verificador de nodo ASPR Oracle
Uso: python aspr_client.py
"""
import requests, json, hashlib, base64
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.exceptions import InvalidSignature

ORACLE = "https://desktop-be9om4d.tail2e4caf.ts.net"

# Fingerprint publicado en el README del repo (actualizarlo cuando cambie la clave)
EXPECTED_FINGERPRINT = ""  # <-- pegar el valor de /public-key aquí

def verificar_firma(public_key_pem: str, payload: dict, signature_b64: str) -> bool:
    pk = load_pem_public_key(public_key_pem.encode())
    sig = base64.b64decode(signature_b64)
    msg = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
    try:
        pk.verify(sig, msg)
        return True
    except InvalidSignature:
        return False

def paso1_obtener_clave():
    print("\\n[1/4] Obteniendo clave pública del nodo...")
    r = requests.get(f"{ORACLE}/public-key", timeout=5).json()
    fp = r["fingerprint_sha256"]
    print(f"  Fingerprint: {fp}")
    if EXPECTED_FINGERPRINT and fp != EXPECTED_FINGERPRINT:
        print("  ❌ FINGERPRINT NO COINCIDE — posible ataque MITM")
        return None, None
    print("  ✅ Fingerprint OK (verificá manualmente contra el README si es primera vez)")
    return r["public_key_pem"], fp

def paso2_ultimo_bloque(pub_pem: str):
    print("\\n[2/4] Obteniendo último bloque de la chain...")
    data = requests.get(f"{ORACLE}/chain/latest", timeout=5).json()
    sig = data.pop("signature")
    pk_recibida = data.pop("public_key")
    # Verificar que la clave incrustada coincide con la obtenida en /public-key
    if pk_recibida.strip() != pub_pem.strip():
        print("  ❌ Clave pública no coincide entre /public-key y /chain/latest")
        return None
    ok = verificar_firma(pub_pem, data, sig)
    if ok:
        print(f"  ✅ Firma válida — bloque #{data['block_index']} | hash: {data['entry_hash'][:16]}...")
        print(f"  Total bloques en chain: {data['total_blocks']}")
        print(f"  Integridad vault: {data['vault_integrity']}")
    else:
        print("  ❌ Firma inválida — no confiar en este nodo")
    return data["entry_hash"] if ok else None

def paso3_verificar_desde_hash(pub_pem: str, hash_conocido: str):
    print(f"\\n[3/4] Verificando integridad desde hash conocido...")
    data = requests.get(f"{ORACLE}/chain/verify?from={hash_conocido}", timeout=5).json()
    sig = data.pop("signature")
    ok = verificar_firma(pub_pem, data, sig)
    if ok:
        if data.get("from_hash_found"):
            print(f"  ✅ Hash encontrado en bloque #{data['from_hash_index']}")
            print(f"  Bloques desde ese punto: {data['blocks_since']}")
            print(f"  Chain íntegra: {data['chain_unbroken']}")
        else:
            print(f"  ⚠️  {data.get('warning', 'Hash no encontrado')}")
    else:
        print("  ❌ Firma inválida en /chain/verify")

def paso4_dispositivos():
    print("\\n[4/4] Consultando dispositivos monitoreados...")
    data = requests.get(f"{ORACLE}/verify?ip=192.168.1.1", timeout=5).json()
    if data.get("found"):
        d = data["data"]
        print(f"  Dispositivo: {d['name']} | karma: {d['karma']:.4f}")
        print(f"  Online: {d['online']} | latencia: {d['latency_ms']}ms")
        print(f"  Crisis: {d['crisis_type'] or 'ninguna'}")
    else:
        print("  Dispositivo no encontrado")

if __name__ == "__main__":
    print("=" * 55)
    print("  ASPR Oracle Client — Verificador de Nodo")
    print("=" * 55)
    pub_pem, _ = paso1_obtener_clave()
    if not pub_pem:
        exit(1)
    tip_hash = paso2_ultimo_bloque(pub_pem)
    if tip_hash:
        paso3_verificar_desde_hash(pub_pem, tip_hash)
    paso4_dispositivos()
    print("\\n✅ Verificación completa.")
'''

if __name__ == "__main__":
    print("=" * 60)
    print("  ASPR GARDENER — PARCHE DE ENDPOINTS v2")
    print("=" * 60)
    print()
    print("PASOS:")
    print("  1. Agregá _json() como método de la clase Handler")
    print("  2. Pegá los elif de BLOQUE_B dentro de do_GET")
    print("     ANTES del else que sirve el HTML")
    print("  3. Guardá aspr_client.py para que otros agentes")
    print("     puedan conectarse y verificar tu nodo")
    print()
    print("ENDPOINTS NUEVOS:")
    print("  GET /public-key        → clave Ed25519 + fingerprint")
    print("  GET /chain/latest      → último bloque firmado")
    print("  GET /chain?last=N      → últimos N bloques")
    print("  GET /chain/verify?from=HASH → verifica integridad")
    print()

    # Guardar el cliente en un archivo separado
    with open("aspr_client.py", "w", encoding="utf-8") as f:
        f.write(CLIENTE)
    print("✅ aspr_client.py generado en el directorio actual.")
    print()
    print("BLOQUE A (método helper para Handler):")
    print(BLOQUE_A)
    print()
    print("BLOQUE B (endpoints para do_GET):")
    print(BLOQUE_B)
