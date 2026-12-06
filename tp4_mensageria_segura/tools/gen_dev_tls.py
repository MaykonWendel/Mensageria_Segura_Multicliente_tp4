#!/usr/bin/env python3
"""Gera uma AC de desenvolvimento e um certificado TLS para 'localhost'.

    python tools/gen_dev_tls.py
    python server.py --tls-cert certs/dev-tls.crt --tls-key certs/dev-tls.key ...
    python client.py --host localhost --cafile certs/dev-ca.crt ...

Use isto só para ensaiar. Na apresentação do TP4 o certificado deve ser do Let's Encrypt
(ver docs/GUIA_LETSENCRYPT_E_GOOGLE.md).
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import devca  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="certs")
    ap.add_argument("--host", action="append", default=None, help="hostname no SAN (repetível; padrão: localhost)")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    hosts = a.host or ["localhost"]
    paths = {k: os.path.join(a.out, v) for k, v in
             {"ca": "dev-ca.crt", "crt": "dev-tls.crt", "key": "dev-tls.key"}.items()}
    if not a.force and any(os.path.exists(p) for p in paths.values()):
        print("[ERRO] arquivos dev-* já existem (use --force)")
        return 1
    os.makedirs(a.out, exist_ok=True)
    ca_key, ca_cert = devca.make_ca()
    key, cert = devca.issue_server_cert(ca_key, ca_cert, hostnames=hosts)
    devca.write_pem(paths["ca"], ca_cert)
    devca.write_pem(paths["crt"], cert)
    devca.write_pem(paths["key"], key, private=True)
    print(f"AC de desenvolvimento : {paths['ca']}  (o cliente confia nela com --cafile)")
    print(f"Certificado TLS       : {paths['crt']}  (hostnames: {', '.join(hosts)})")
    print(f"Chave TLS             : {paths['key']}  (segredo)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
