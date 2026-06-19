#!/usr/bin/env python3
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
    print("\n[1/4] Obteniendo clave pública del nodo...")
    r = requests.get(f"{ORACLE}/public-key", timeout=5).json()
    fp = r["fingerprint_sha256"]
    print(f"  Fingerprint: {fp}")
    if EXPECTED_FINGERPRINT and fp != EXPECTED_FINGERPRINT:
        print("  ❌ FINGERPRINT NO COINCIDE — posible ataque MITM")
        return None, None
    print("  ✅ Fingerprint OK (verificá manualmente contra el README si es primera vez)")
    return r["public_key_pem"], fp

def paso2_ultimo_bloque(pub_pem: str):
    print("\n[2/4] Obteniendo último bloque de la chain...")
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
    print(f"\n[3/4] Verificando integridad desde hash conocido...")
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
    print("\n[4/4] Consultando dispositivos monitoreados...")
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
    print("\n✅ Verificación completa.")
