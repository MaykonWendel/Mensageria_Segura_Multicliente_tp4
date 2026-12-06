import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import certs  # noqa: E402
from server import RelayServer  # noqa: E402
from client import SecureClient  # noqa: E402


@pytest.fixture(scope="session")
def rsa_material():
    """Par RSA + certificado gerados uma única vez (a geração é lenta)."""
    key, cert = certs.generate_self_signed("tp3-test")
    return key, cert


@pytest.fixture(scope="session")
def other_cert():
    """Um segundo certificado, diferente do pinado (para testar pinning)."""
    return certs.generate_self_signed("impostor")


async def wait_until(cond, timeout=3.0, step=0.01):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if cond():
            return True
        await asyncio.sleep(step)
    return cond()


class Env:
    """Ambiente de teste: servidor em porta efêmera + fábrica de clientes."""

    def __init__(self, rsa_material, **server_kwargs):
        self.key, self.cert = rsa_material
        self.server = RelayServer(self.key, certs.cert_to_der(self.cert), port=0, **server_kwargs)
        self.clients = []

    async def __aenter__(self):
        self.port = await self.server.start()
        return self

    async def __aexit__(self, *exc):
        for c in self.clients:
            await c.close()
        await self.server.stop()

    async def client(self, cert=None, port=None, client_id=None):
        c = SecureClient("127.0.0.1", port or self.port, cert or self.cert, client_id=client_id)
        await c.connect()
        self.clients.append(c)
        return c

    async def pair(self):
        a, b = await self.client(), await self.client()
        assert await wait_until(lambda: b.client_id in a.peers and a.client_id in b.peers)
        return a, b


# ============================================================ TP4: fixtures
import ssl as _ssl  # noqa: E402

from common import devca, tls_utils  # noqa: E402
from tests.fake_google import FakeGoogle  # noqa: E402


@pytest.fixture(scope="session")
def fake_google():
    return FakeGoogle()


class DevTLS:
    """AC de desenvolvimento + certificado de servidor para 'localhost' (arquivos temporários)."""

    def __init__(self, directory):
        import os
        self.ca_key, self.ca_cert = devca.make_ca()
        self.dir = str(directory)
        self.cert_path, self.key_path = self._issue("tls", ["localhost"])
        self.expired_cert_path, self.expired_key_path = self._issue("expired", ["localhost"], expired=True)
        self.other_host_cert_path, self.other_host_key_path = self._issue("other", ["outro.exemplo"])
        self.ca_pem = devca.cert_pem(self.ca_cert)

    def _issue(self, name, hosts, expired=False):
        import os
        key, cert = devca.issue_server_cert(self.ca_key, self.ca_cert, hostnames=hosts, expired=expired)
        c, k = os.path.join(self.dir, f"{name}.crt"), os.path.join(self.dir, f"{name}.key")
        devca.write_pem(c, cert)
        devca.write_pem(k, key, private=True)
        return c, k

    def server_ctx(self, which="ok"):
        paths = {"ok": (self.cert_path, self.key_path), "expired": (self.expired_cert_path, self.expired_key_path),
                 "other": (self.other_host_cert_path, self.other_host_key_path)}[which]
        return tls_utils.server_context(*paths)

    def client_ctx(self, trust_ca=True):
        return tls_utils.client_context(cadata=self.ca_pem if trust_ca else None)


@pytest.fixture(scope="session")
def dev_tls(tmp_path_factory):
    return DevTLS(tmp_path_factory.mktemp("devtls"))


class Recorder:
    """Proxy TCP que grava tudo o que passa entre cliente e servidor (um 'espião' na rede)."""

    def __init__(self, target_port):
        self.target_port = target_port
        self.data = bytearray()
        self._server = None

    async def start(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self._server.sockets[0].getsockname()[1]

    async def stop(self):
        self._server.close()

    async def _handle(self, cr, cw):
        sr, sw = await asyncio.open_connection("127.0.0.1", self.target_port)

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


class TLSEnv:
    """Servidor TP4 (TLS 1.3 + login Google simulado) em porta efêmera + fábrica de clientes."""

    def __init__(self, rsa_material, dev_tls, fake_google, *, tls=True, auth=True, policy=None,
                 tls_which="ok", auth_timeout=5.0, **server_kwargs):
        from common.oidc import AuthPolicy, IdTokenVerifier, JwksCache
        self.key, self.cert = rsa_material
        self.dev_tls, self.fake = dev_tls, fake_google
        self.tls = tls
        verifier = None
        if auth:
            verifier = IdTokenVerifier(fake_google.client_id,
                                       JwksCache(fetch=lambda url: fake_google.jwks(), min_refresh=0))
        self.server = RelayServer(self.key, certs.cert_to_der(self.cert), host="127.0.0.1", port=0,
                                  ssl_context=dev_tls.server_ctx(tls_which) if tls else None,
                                  verifier=verifier, policy=policy or AuthPolicy(), auth_timeout=auth_timeout,
                                  **server_kwargs)
        self.clients = []
        self.issued_tokens = []          # tokens emitidos (para testes de replay)

    async def __aenter__(self):
        self.port = await self.server.start()
        return self

    async def __aexit__(self, *exc):
        for c in self.clients:
            await c.close()
        await self.server.stop()

    def provider(self, email="aluno@ufc.br", **token_kw):
        from common.oidc_client import AuthResult
        sub = token_kw.pop("sub", "sub-" + email)

        async def provide(nonce):
            tok = self.fake.make_token(nonce, email=email, sub=sub, **token_kw)
            self.issued_tokens.append(tok)
            return AuthResult(id_token=tok, email=email, sub=sub)
        return provide

    def new_client(self, email="aluno@ufc.br", *, provider=None, ctx="default", port=None, hostname="localhost",
                   client_id=None, **token_kw):
        if ctx == "default":
            ctx = self.dev_tls.client_ctx() if self.tls else None
        prov = provider if provider is not None else (self.provider(email, **token_kw) if self.server.verifier else None)
        host = "127.0.0.1" if port else hostname
        return SecureClient(host, port or self.port, self.cert, client_id=client_id, ssl_context=ctx,
                            server_hostname=hostname if self.tls else None, auth_provider=prov)

    async def client(self, email="aluno@ufc.br", **kw):
        c = self.new_client(email, **kw)
        await c.connect()
        self.clients.append(c)
        return c

    async def pair(self, email_a="alice@ufc.br", email_b="bruno@ufc.br"):
        a, b = await self.client(email_a), await self.client(email_b)
        assert await wait_until(lambda: b.client_id in a.peers and a.client_id in b.peers)
        return a, b
