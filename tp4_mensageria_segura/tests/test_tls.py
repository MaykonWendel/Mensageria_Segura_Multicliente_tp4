"""TLS 1.3: versão, validação de certificado/hostname, recusa de TLS antigo e proteção de metadados."""
import asyncio
import ssl

import pytest

from client import HandshakeError, SecureClient
from common import tls_utils
from tests.conftest import Recorder, TLSEnv, wait_until

AEAD_SUITES = {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"}


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 30))


def tls_env(rsa_material, dev_tls, fake_google, **kw):
    return TLSEnv(rsa_material, dev_tls, fake_google, auth=False, **kw)


def test_contexts_enforce_tls13_and_certificate_validation(dev_tls):
    s, c = dev_tls.server_ctx(), dev_tls.client_ctx()
    assert s.minimum_version == c.minimum_version == ssl.TLSVersion.TLSv1_3
    assert c.verify_mode == ssl.CERT_REQUIRED and c.check_hostname is True


def test_tls13_is_negotiated_with_aead_suite(rsa_material, dev_tls, fake_google):
    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google) as env:
            a = await env.client()
            version, cipher = a.tls_info.split(" / ")
            assert version == "TLSv1.3" and cipher in AEAD_SUITES
    run(go())


def test_e2e_messages_work_inside_tls(rsa_material, dev_tls, fake_google):
    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google) as env:
            a, b = await env.pair()
            await a.send_message(a.peers[b.client_id], "olá por dentro do TLS")
            assert await wait_until(lambda: b.messages)
            assert b.messages[0][1] == "olá por dentro do TLS"
    run(go())


def test_tls12_only_client_is_refused(rsa_material, dev_tls, fake_google):
    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google) as env:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cadata=dev_tls.ca_pem)
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            with pytest.raises((ssl.SSLError, ConnectionError)):       # o servidor aborta o handshake
                await asyncio.open_connection("127.0.0.1", env.port, ssl=ctx, server_hostname="localhost")
            a = await env.client()                      # o servidor segue atendendo clientes TLS 1.3
            assert a.tls_info.startswith("TLSv1.3")
    run(go())


def test_hostname_mismatch_is_rejected(rsa_material, dev_tls, fake_google):
    """O certificado é de 'outro.exemplo'; o cliente quer falar com 'localhost'."""
    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google, tls_which="other") as env:
            with pytest.raises(HandshakeError, match="certificado TLS"):
                await env.client()
            ok = await env.client(hostname="outro.exemplo", port=env.port)   # nome certo: funciona
            assert ok.tls_info.startswith("TLSv1.3")
    run(go())


def test_certificate_from_untrusted_ca_is_rejected(rsa_material, dev_tls, fake_google):
    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google) as env:
            ctx = tls_utils.client_context()                     # só as ACs do sistema (não inclui a de teste)
            with pytest.raises(HandshakeError, match="certificado TLS"):
                await env.client(ctx=ctx)
    run(go())


def test_expired_certificate_is_rejected(rsa_material, dev_tls, fake_google):
    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google, tls_which="expired") as env:
            with pytest.raises(HandshakeError, match="certificado TLS"):
                await env.client()
    run(go())


def test_plaintext_client_cannot_talk_to_tls_server(rsa_material, dev_tls, fake_google):
    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google) as env:
            plain = SecureClient("127.0.0.1", env.port, env.cert)          # sem TLS
            with pytest.raises(HandshakeError):
                await plain.connect()
            assert env.server.sessions == {}
            assert (await env.client()).tls_info                           # servidor continua de pé
    run(go())


def test_tls_client_cannot_talk_to_plaintext_server(rsa_material, dev_tls, fake_google):
    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google, tls=False) as env:
            c = SecureClient("localhost", env.port, env.cert, ssl_context=dev_tls.client_ctx())
            with pytest.raises(HandshakeError):
                await c.connect()
    run(go())


def test_tls_hides_metadata_that_plaintext_exposes(rsa_material, dev_tls, fake_google):
    """O que o TP3 mostrava a quem escuta a rede (client_id, pk_C, texto) fica oculto com TLS."""
    async def sniff(tls):
        async with tls_env(rsa_material, dev_tls, fake_google, tls=tls) as env:
            rec = Recorder(env.port)
            rport = await rec.start()
            ctx = dev_tls.client_ctx() if tls else None
            a = SecureClient("127.0.0.1", rport, env.cert, ssl_context=ctx,
                             server_hostname="localhost" if tls else None)
            await a.connect()
            env.clients.append(a)
            b = await env.client()
            assert await wait_until(lambda: b.client_id in a.peers)
            await a.send_message(a.peers[b.client_id], "SEGREDO-VISIVEL-NA-REDE")
            assert await wait_until(lambda: b.messages)
            await asyncio.sleep(0.1)
            await rec.stop()
            return bytes(rec.data), a
    seen_tls, a_tls = run(sniff(True))
    seen_plain, a_plain = run(sniff(False))
    # sem TLS: o espião vê o client_id e a chave pública efêmera (metadados) do cliente
    assert a_plain.client_id in seen_plain and a_plain.public_key in seen_plain
    # com TLS: não vê nada disso
    assert a_tls.client_id not in seen_tls and a_tls.public_key not in seen_tls
    assert b"SEGREDO-VISIVEL-NA-REDE" not in seen_tls and b"SEGREDO-VISIVEL-NA-REDE" not in seen_plain


def test_server_logs_negotiated_tls(rsa_material, dev_tls, fake_google, caplog):
    import logging

    async def go():
        async with tls_env(rsa_material, dev_tls, fake_google) as env:
            await env.client()
    with caplog.at_level(logging.INFO):
        run(go())
    assert "TLSv1.3" in caplog.text
