"""Contextos TLS 1.3 para servidor e cliente (TP4).

SERVIDOR: certificado X.509 (no TP4, emitido pelo Let's Encrypt) + TLS 1.3 obrigatório.
CLIENTE : valida a cadeia de confiança (repositório de ACs do sistema) E o hostname;
          TLS 1.3 obrigatório. `cafile`/`cadata` existem apenas para ACs privadas de
          desenvolvimento (ex.: certs/dev-ca.crt) e NÃO devem ser usados com Let's Encrypt.

Observação: a biblioteca ssl do Python não permite escolher as suítes do TLS 1.3. Todas
elas são AEAD (TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256);
a negociada pode ser vista com `describe()`.
"""
from __future__ import annotations

import ssl
from typing import Optional


def server_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3        # TLS 1.3 obrigatório
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


def client_context(cafile: Optional[str] = None, cadata: Optional[str] = None) -> ssl.SSLContext:
    """Contexto do cliente: CERT_REQUIRED + check_hostname (padrão do create_default_context)."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cafile, cadata=cadata)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3        # TLS 1.3 obrigatório
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    return ctx


def describe(ssl_object) -> str:
    """Ex.: 'TLSv1.3 / TLS_AES_256_GCM_SHA384' (útil em log e na demonstração)."""
    if ssl_object is None:
        return "sem TLS"
    cipher = ssl_object.cipher()
    return f"{ssl_object.version()} / {cipher[0] if cipher else '?'}"
