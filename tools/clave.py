"""
Herramientas de la clave de datos de Consulta de Fletes.

  python tools/clave.py nueva
      Genera una clave AES-256 nueva (base64). Cópiela a:
        - Databricks: secret fletes/clave_datos
        - Cloudflare: secret DATA_KEY del Worker
      No la guarde en el repositorio ni la envíe por correo o chat.

  python tools/clave.py recifrar data/fletes.enc.json
      Pide la clave vieja y la nueva (sin mostrarlas) y vuelve a cifrar el
      archivo con la nueva. Sirve para el cambio de clave sin esperar a que
      Databricks publique tarifas nuevas.

  python tools/clave.py probar data/fletes.enc.json
      Verifica que una clave abre el archivo (muestra fecha y número de tarifas).

Requiere: pip install cryptography
"""
import base64
import getpass
import gzip
import json
import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _key(prompt):
    raw = getpass.getpass(prompt).strip()
    k = base64.b64decode(raw)
    if len(k) != 32:
        sys.exit("La clave debe ser de 32 bytes en base64.")
    return k


def _open(path, key):
    with open(path, encoding="utf-8") as f:
        enc = json.load(f)
    plain = AESGCM(key).decrypt(base64.b64decode(enc["iv"]), base64.b64decode(enc["ct"]), None)
    return enc, plain


def nueva():
    print(base64.b64encode(os.urandom(32)).decode())


def probar(path):
    enc, plain = _open(path, _key("Clave: "))
    data = json.loads(gzip.decompress(plain))
    print(f"OK · actualizado {enc.get('act')} · {data.get('n')} tarifas")


def recifrar(path):
    old = _key("Clave VIEJA: ")
    new = _key("Clave NUEVA: ")
    if old == new:
        sys.exit("La clave nueva es igual a la vieja.")
    enc, plain = _open(path, old)
    iv = os.urandom(12)
    enc["iv"] = base64.b64encode(iv).decode()
    enc["ct"] = base64.b64encode(AESGCM(new).encrypt(iv, plain, None)).decode()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(enc, f)
    _open(path, new)  # verificación
    print(f"Listo: {path} quedó cifrado con la clave nueva ({enc.get('n')} tarifas, {enc.get('act')}).")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "nueva":
        nueva()
    elif cmd in ("recifrar", "probar") and len(sys.argv) > 2:
        (recifrar if cmd == "recifrar" else probar)(sys.argv[2])
    else:
        print(__doc__)
