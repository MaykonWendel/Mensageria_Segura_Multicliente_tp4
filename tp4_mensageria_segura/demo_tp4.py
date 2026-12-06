#!/usr/bin/env python3
"""Demonstração automática do TP4 (TLS 1.3 + login Google + E2E do TP3).

    python demo_tp4.py

Roda em uma máquina só, sem internet: usa uma AC de desenvolvimento (TLS) e um Google
simulado (emite ID Tokens RS256 e publica um JWKS). Ao final, todas as verificações do
enunciado do TP4 aparecem com ✔/✘.

Para o teste com o Google e o Let's Encrypt REAIS, siga docs/GUIA_LETSENCRYPT_E_GOOGLE.md.
"""
from __future__ import annotations

import asyncio
import logging
import ssl
import sys
import tempfile

from client import HandshakeError, SecureClient
from common import certs, devca, framing, protocol, tls_utils
from common.oidc import AuthPolicy, IdTokenVerifier, JwksCache
from common.oidc_client import AuthResult
from server import RelayServer
from tests.fake_google import FakeGoogle

GREEN, RED, BOLD, DIM, RESET = "\033[32m", "\033[31m", "\033[1m", "\033[2m", "\033[0m"
results: list[tuple[str, bool]] = []


def title(text: str) -> None:
    print(f"\n{BOLD}== {text} =={RESET}")


def check(name: str, ok, detail: str = "") -> None:
    ok = bool(ok)
    results.append((name, ok))
    mark = f"{GREEN}✔ PASSOU{RESET}" if ok else f"{RED}✘ FALHOU{RESET}"
    print(f"  {mark}  {name}" + (f"  {DIM}{detail}{RESET}" if detail else ""))


async def wait_until(cond, timeout=3.0):
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        if cond():
            return True
        await asyncio.sleep(0.01)
    return cond()


class Sniffer:
    """Um 'espião' entre cliente e servidor: grava os bytes que passam pela rede."""

    def __init__(self, target_port):
        self.target, self.data, self.server = target_port, bytearray(), None

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def _handle(self, cr, cw):
        sr, sw = await asyncio.open_connection("127.0.0.1", self.target)

        async def pipe(r, w):
            try:
                while chunk := await r.read(65536):
                    self.data += chunk
                    w.write(chunk)
                    await w.drain()
            except Exception:
                pass
            w.close()
        await asyncio.gather(pipe(cr, sw), pipe(sr, cw))


async def main() -> int:
    logging.getLogger().setLevel(logging.CRITICAL)
    print("Preparando: AC de desenvolvimento, certificado TLS, par RSA do TP3 e Google simulado...")
    tmp = tempfile.TemporaryDirectory()
    ca_key, ca_cert = devca.make_ca()
    key, crt = devca.issue_server_cert(ca_key, ca_cert, hostnames=["localhost"])
    other_key, other_crt = devca.issue_server_cert(ca_key, ca_cert, hostnames=["outro.exemplo"])
    for name, k, c in (("ok", key, crt), ("other", other_key, other_crt)):
        devca.write_pem(f"{tmp.name}/{name}.crt", c)
        devca.write_pem(f"{tmp.name}/{name}.key", k, private=True)
    ca_pem = devca.cert_pem(ca_cert)
    rsa_key, rsa_cert = certs.generate_self_signed("tp4-demo")
    google = FakeGoogle()

    def client_ctx(trust=True):
        return tls_utils.client_context(cadata=ca_pem if trust else None)

    def make_server(policy=None, relay_hook=None, tls_name="ok", auth_timeout=5.0):
        verifier = IdTokenVerifier(google.client_id, JwksCache(fetch=lambda url: google.jwks(), min_refresh=0))
        return RelayServer(rsa_key, certs.cert_to_der(rsa_cert), host="127.0.0.1", port=0,
                           ssl_context=tls_utils.server_context(f"{tmp.name}/{tls_name}.crt", f"{tmp.name}/{tls_name}.key"),
                           verifier=verifier, policy=policy or AuthPolicy(), relay_hook=relay_hook,
                           auth_timeout=auth_timeout)

    issued: list[str] = []

    def provider(email, **kw):
        sub = kw.pop("sub", "sub-" + email)

        async def provide(nonce):
            tok = google.make_token(nonce, email=email, sub=sub, **kw)
            issued.append(tok)
            return AuthResult(tok, email, sub)
        return provide

    def new_client(port, email, ctx="default", hostname="localhost", **kw):
        return SecureClient("127.0.0.1", port, rsa_cert, ssl_context=client_ctx() if ctx == "default" else ctx,
                            server_hostname=hostname, auth_provider=provider(email, **kw))

    seen: list[bytes] = []
    server = make_server(relay_hook=seen.append)
    port = await server.start()
    open_clients: list[SecureClient] = []

    async def login(email, **kw):
        c = new_client(port, email, **kw)
        await c.connect()
        open_clients.append(c)
        return c

    async def refused(coro_factory, expect=""):
        try:
            await coro_factory()
            return False, "conectou"
        except HandshakeError as exc:
            return (expect.lower() in str(exc).lower()), str(exc)
        except (ssl.SSLError, ConnectionError) as exc:
            return True, type(exc).__name__

    try:
        # ------------------------------------------------------------ TLS
        title("1. TLS 1.3 (protege o transporte e esconde os metadados)")
        a = await login("alice@ufc.br")
        version, cipher = a.tls_info.split(" / ")
        check("TLS 1.3 negociado com cifra AEAD", version == "TLSv1.3" and ("GCM" in cipher or "CHACHA20" in cipher), a.tls_info)

        ctx12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx12.load_verify_locations(cadata=ca_pem)
        ctx12.minimum_version = ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
        try:
            await asyncio.open_connection("127.0.0.1", port, ssl=ctx12, server_hostname="localhost")
            check("cliente limitado a TLS 1.2 é recusado", False)
        except (ssl.SSLError, ConnectionError):
            check("cliente limitado a TLS 1.2 é recusado", True)

        ok, why = await refused(lambda: new_client(port, "x@ufc.br", hostname="servidor-errado.exemplo").connect(), "certificado TLS")
        check("hostname diferente do certificado é rejeitado", ok, why)
        ok, why = await refused(lambda: new_client(port, "x@ufc.br", ctx=client_ctx(trust=False)).connect(), "certificado TLS")
        check("certificado de AC não confiável é rejeitado", ok, why)
        plain = SecureClient("127.0.0.1", port, rsa_cert)
        ok, why = await refused(lambda: plain.connect())
        check("cliente sem TLS não consegue falar com o servidor", ok)

        # ------------------------------------------------------------ login
        title("2. Login Google (OIDC): servidor valida o ID Token e guarda a identidade")
        b = await login("bruno@alu.ufc.br")
        await wait_until(lambda: b.client_id in a.peers and a.client_id in b.peers)
        sa, sb = server.sessions[a.client_id], server.sessions[b.client_id]
        check("usuários autenticados e registrados em `sessions` com e-mail e sub",
              (sa.email, sb.email) == ("alice@ufc.br", "bruno@alu.ufc.br") and sa.google_sub and sb.google_sub,
              f"{sa.email} (sub {sa.google_sub}) | {sb.email}")
        check("cliente guarda id_token, e-mail e sub em `auth`", a.auth["email"] == "alice@ufc.br" and "id_token" in a.auth)

        title("3. Usuário NÃO autenticado é rejeitado")
        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=client_ctx(), server_hostname="localhost")
        await framing.read_frame(r)
        w.write(framing.encode_frame(protocol.T_HELLO, bytes(protocol.ID_LEN + protocol.PK_LEN)))
        await w.drain()
        closed = (await asyncio.wait_for(r.read(100), 3)) == b""
        check("pular o login e ir direto ao HELLO: conexão encerrada", closed and len(server.sessions) == 2)

        bad = {"token de outro aplicativo (aud errado)": dict(aud="outro-app.apps.googleusercontent.com"),
               "token expirado (exp)": dict(iat_delta=-7200, exp_delta=-3600),
               "assinatura de outra chave": dict(key=google.other_key),
               "e-mail não verificado": dict(email_verified=False),
               "emissor falso (iss)": dict(iss="https://evil.example.com")}
        for name, kw in bad.items():
            ok, why = await refused(lambda kw=kw: new_client(port, "fraude@ufc.br", **kw).connect(), "recusada")
            check(f"{name}: recusado", ok and len(server.sessions) == 2, why)

        stolen = issued[0]                         # token da alice, "roubado" da conexão dela

        async def replay(nonce):
            return AuthResult(stolen, "alice@ufc.br", "sub-alice@ufc.br")
        ok, why = await refused(lambda: SecureClient("127.0.0.1", port, rsa_cert, ssl_context=client_ctx(),
                                                     server_hostname="localhost", auth_provider=replay).connect(), "recusada")
        check("replay de token roubado em outra conexão: recusado (nonce amarrado à conexão)", ok, why)

        # ------------------------------------------------------------ E2E
        title("4. O E2E do TP3 continua funcionando dentro do TLS")
        text = "Segredo do TP4: a prova é na sexta!"
        await a.send_message(a.peers[b.client_id], text)
        await wait_until(lambda: b.messages)
        check("B decifra a mensagem de A", bool(b.messages) and b.messages[0][1] == text)
        check("o servidor só repassou bytes cifrados", bool(seen) and all(text.encode() not in f for f in seen))

        # ------------------------------------------------------------ política
        title("5. Política de autorização")
        await server.stop()
        for c in open_clients:
            await c.close()
        open_clients.clear()
        server = make_server(policy=AuthPolicy(allowed_domains=["ufc.br"], blocked_emails=["banido@ufc.br"], max_per_user=1))
        port = await server.start()
        ok1 = (await login("ok@ufc.br")).connected
        check("domínio permitido (ufc.br) entra", ok1)
        ok, why = await refused(lambda: new_client(port, "intruso@gmail.com").connect(), "não autorizado")
        check("domínio não permitido (gmail.com) é recusado", ok, why)
        ok, why = await refused(lambda: new_client(port, "banido@ufc.br").connect(), "não autorizado")
        check("e-mail bloqueado é recusado", ok, why)
        ok, why = await refused(lambda: new_client(port, "ok@ufc.br").connect(), "limite")
        check("2ª conexão do mesmo usuário (limite = 1) é recusada", ok, why)

        # ------------------------------------------------------------ metadados
        title("6. Metadados na rede: TLS esconde o que o TP3 mostrava")
        await server.stop()
        for c in open_clients:
            await c.close()
        open_clients.clear()
        server = make_server()
        port = await server.start()
        sniff = Sniffer(port)
        sport = await sniff.start()
        spy_client = new_client(sport, "espiado@ufc.br")
        await spy_client.connect()
        open_clients.append(spy_client)
        await asyncio.sleep(0.2)
        wire = bytes(sniff.data)
        check("com TLS o espião não vê client_id nem a chave pública efêmera",
              spy_client.client_id not in wire and spy_client.public_key not in wire,
              f"{len(wire)} bytes capturados, todos cifrados pelo TLS")
    finally:
        for c in open_clients:
            await c.close()
        await server.stop()
        tmp.cleanup()

    passed = sum(ok for _, ok in results)
    print(f"\n{BOLD}Resumo: {passed}/{len(results)} verificações passaram.{RESET}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
