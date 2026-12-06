"""TP4 de ponta a ponta: TLS 1.3 + login Google (simulado) + handshake e mensagens E2E do TP3."""
import asyncio
import logging

import pytest

from client import HandshakeError
from common import framing, protocol
from common.oidc import AuthPolicy
from common.oidc_client import LoginError
from tests.conftest import TLSEnv, wait_until


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 30))


def env(rsa_material, dev_tls, fake_google, **kw):
    return TLSEnv(rsa_material, dev_tls, fake_google, **kw)


async def raw_tls(env):
    """Conexão TLS crua (sem SecureClient): para simular clientes mal-comportados."""
    return await asyncio.open_connection("127.0.0.1", env.port, ssl=env.dev_tls.client_ctx(),
                                         server_hostname="localhost")


async def closed_within(reader, seconds=3.0):
    try:
        data = await asyncio.wait_for(reader.read(65536), seconds)
        return data == b""
    except (ConnectionError, OSError):
        return True
    except asyncio.TimeoutError:
        return False


# ================================================================ caminho feliz
def test_authenticated_users_exchange_e2e_messages(rsa_material, dev_tls, fake_google):
    captured = []

    async def go():
        async with env(rsa_material, dev_tls, fake_google, relay_hook=captured.append) as e:
            a, b = await e.pair()
            assert a.tls_info.startswith("TLSv1.3")
            await a.send_message(a.peers[b.client_id], "mensagem entre usuários autenticados")
            assert await wait_until(lambda: b.messages)
            assert b.messages[0][1] == "mensagem entre usuários autenticados"
            # o E2E do TP3 continua cego para o servidor: nada em claro nos bytes repassados
            assert captured and all(b"autenticados" not in f for f in captured)
    run(go())


def test_session_table_stores_verified_identity(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            a, b = await e.pair("alice@ufc.br", "bruno@alu.ufc.br")
            sa, sb = e.server.sessions[a.client_id], e.server.sessions[b.client_id]
            assert (sa.email, sa.google_sub) == ("alice@ufc.br", "sub-alice@ufc.br")
            assert (sb.email, sb.google_sub) == ("bruno@alu.ufc.br", "sub-bruno@alu.ufc.br")
            assert a.auth["email"] == "alice@ufc.br" and a.auth["google_sub"] and a.auth["id_token"].count(".") == 2
    run(go())


def test_three_users_still_get_all_peers(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            cs = [await e.client(f"u{i}@ufc.br") for i in range(3)]
            assert await wait_until(lambda: all(len(c.peers) == 2 for c in cs))
    run(go())


# ================================================================ usuário não autenticado
def test_client_without_login_support_is_rejected_with_clear_message(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            c = e.new_client(provider=None)
            c._auth_provider = None
            with pytest.raises(HandshakeError, match="exige login"):
                await c.connect()
            assert e.server.sessions == {}
    run(go())


def test_raw_client_skipping_auth_is_dropped(rsa_material, dev_tls, fake_google):
    """Tenta o HELLO do TP3 direto, sem se autenticar: nunca é registrado."""
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            r, w = await raw_tls(e)
            ftype, _ = await framing.read_frame(r)
            assert ftype == protocol.T_AUTH_CHALLENGE
            w.write(framing.encode_frame(protocol.T_HELLO, bytes(protocol.ID_LEN + protocol.PK_LEN)))
            await w.drain()
            assert await closed_within(r)
            assert e.server.sessions == {}
    run(go())


def test_garbage_instead_of_token_is_dropped(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            r, w = await raw_tls(e)
            await framing.read_frame(r)
            w.write(framing.encode_frame(protocol.T_AUTH, b"isto-nao-e-um-jwt"))
            await w.drain()
            ftype, payload = await framing.read_frame(r)
            assert ftype == protocol.T_AUTH_FAIL
            assert protocol.parse_auth_fail(payload)[0] == protocol.AUTH_ERR_TOKEN
            assert await closed_within(r)
    run(go())


def test_non_ascii_token_is_dropped(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            r, w = await raw_tls(e)
            await framing.read_frame(r)
            w.write(framing.encode_frame(protocol.T_AUTH, "tokém.ação.inválida".encode("utf-8")))
            await w.drain()
            ftype, _ = await framing.read_frame(r)
            assert ftype == protocol.T_AUTH_FAIL
    run(go())


def test_oversized_auth_frame_is_dropped_without_reading_it(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            r, w = await raw_tls(e)
            await framing.read_frame(r)
            w.write((5001).to_bytes(4, "big") + bytes([protocol.T_AUTH]) + b"A" * 5000)
            await w.drain()
            assert await closed_within(r)
            assert e.server.sessions == {}
    run(go())


def test_client_that_never_answers_the_challenge_times_out(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google, auth_timeout=0.5) as e:
            r, w = await raw_tls(e)
            await framing.read_frame(r)                     # recebe o desafio e... fica quieto
            assert await closed_within(r, 3.0)
            assert e.server._connections == 0
    run(go())


# ================================================================ tokens inválidos pela pilha inteira
BAD_TOKENS = {
    "audiência de outro app": dict(aud="outro-app.apps.googleusercontent.com"),
    "token expirado": dict(iat_delta=-7200, exp_delta=-3600),
    "emissor falso": dict(iss="https://evil.example.com"),
    "e-mail não verificado": dict(email_verified=False),
    "sem nonce": dict(extra={"nonce": None}),
}


@pytest.mark.parametrize("why", list(BAD_TOKENS))
def test_invalid_token_is_refused_and_user_never_registered(rsa_material, dev_tls, fake_google, why):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            with pytest.raises(HandshakeError, match="autenticação recusada"):
                await e.client(**BAD_TOKENS[why])
            assert e.server.sessions == {} and e.server._user_conns == {}
            assert (await e.client()).connected                      # e um token bom continua passando
    run(go())


def test_token_signed_with_attackers_key_is_refused(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            with pytest.raises(HandshakeError, match="autenticação recusada"):
                await e.client(key=fake_google.other_key)
    run(go())


def test_error_sent_to_client_is_generic(rsa_material, dev_tls, fake_google):
    """O servidor loga o motivo exato, mas não o entrega a quem não passou na autenticação."""
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            with pytest.raises(HandshakeError) as ei:
                await e.client(extra={"nonce": "outro"})
            msg = str(ei.value).lower()
            assert "nonce" not in msg and "assinatura" not in msg and "inválido" in msg
    run(go())


def test_token_replay_on_another_connection_is_refused(rsa_material, dev_tls, fake_google):
    """Vale um token roubado? Não: ele está amarrado ao nonce da conexão original."""
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            victim = await e.client("vitima@ufc.br")
            stolen = e.issued_tokens[-1]
            from common.oidc_client import AuthResult

            async def replay(nonce):                          # ignora o nonce novo e reapresenta o token
                return AuthResult(id_token=stolen, email="vitima@ufc.br", sub="sub-vitima@ufc.br")
            with pytest.raises(HandshakeError, match="autenticação recusada"):
                await e.client(provider=replay)
            assert len(e.server.sessions) == 1 and victim.client_id in e.server.sessions
    run(go())


def test_login_failure_on_client_side_closes_cleanly(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            async def cancelled(nonce):
                raise LoginError("usuário cancelou")
            with pytest.raises(HandshakeError, match="login Google não concluído"):
                await e.client(provider=cancelled)
            assert await wait_until(lambda: e.server._connections == 0)
    run(go())


# ================================================================ política de autorização
def test_domain_allowlist_is_enforced(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google, policy=AuthPolicy(allowed_domains=["ufc.br"])) as e:
            assert (await e.client("ok@ufc.br")).connected
            with pytest.raises(HandshakeError, match="não autorizado"):
                await e.client("intruso@gmail.com")
    run(go())


def test_blocked_user_is_refused(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google, policy=AuthPolicy(blocked_emails=["banido@ufc.br"])) as e:
            with pytest.raises(HandshakeError, match="não autorizado"):
                await e.client("banido@ufc.br")
            assert (await e.client("outro@ufc.br")).connected
    run(go())


def test_per_user_connection_limit_and_release(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google, policy=AuthPolicy(max_per_user=1)) as e:
            first = await e.client("a@ufc.br")
            with pytest.raises(HandshakeError, match="limite"):
                await e.client("a@ufc.br")                    # mesma conta, 2ª conexão
            assert (await e.client("b@ufc.br")).connected     # outra conta: livre
            await first.close()
            assert await wait_until(lambda: "sub-a@ufc.br" not in e.server._user_conns)
            assert (await e.client("a@ufc.br")).connected     # vaga liberada
    run(go())


def test_user_slot_is_released_if_connection_drops_after_auth(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google, policy=AuthPolicy(max_per_user=1)) as e:
            r, w = await raw_tls(e)
            ftype, payload = await framing.read_frame(r)
            tok = fake_google.make_token(payload.decode(), email="x@ufc.br", sub="sub-x")
            w.write(framing.encode_frame(protocol.T_AUTH, tok.encode()))
            await w.drain()
            assert (await framing.read_frame(r))[0] == protocol.T_AUTH_OK
            w.close()                                         # some antes do HELLO
            assert await wait_until(lambda: e.server._user_conns == {} and e.server._connections == 0)
            assert (await e.client("x@ufc.br")).connected
    run(go())


def test_concurrent_logins_cannot_bypass_the_limit(rsa_material, dev_tls, fake_google):
    async def go():
        async with env(rsa_material, dev_tls, fake_google, policy=AuthPolicy(max_per_user=1)) as e:
            clients = [e.new_client("mesmo@ufc.br") for _ in range(4)]
            results = await asyncio.gather(*(c.connect() for c in clients), return_exceptions=True)
            e.clients += [c for c, r in zip(clients, results) if r is None]
            assert sum(r is None for r in results) == 1       # exatamente uma passou
    run(go())


# ================================================================ logs
def test_tokens_never_appear_in_server_or_client_logs(rsa_material, dev_tls, fake_google, caplog):
    async def go():
        async with env(rsa_material, dev_tls, fake_google) as e:
            a, b = await e.pair()
            await a.send_message(a.peers[b.client_id], "oi")
            await wait_until(lambda: b.messages)
            with pytest.raises(HandshakeError):
                await e.client(aud="outro-app")
            return list(e.issued_tokens)
    with caplog.at_level(logging.DEBUG):
        tokens = run(go())
    assert tokens
    for t in tokens:
        assert t not in caplog.text and t.split(".")[1] not in caplog.text
    assert "autenticação recusada" in caplog.text               # o motivo é logado (sem o token)
    assert "aud" in caplog.text


def test_log_filter_redacts_jwt_if_one_slips_through():
    from common.log_utils import NoBinaryArgsFilter
    jwt_like = "eyJhbGciOiJSUzI1NiIsImtpZCI6IjEifQ.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlLWJhc2U2NHVybA"
    rec = logging.LogRecord("t", logging.INFO, __file__, 1, "token recebido: %s", (jwt_like,), None)
    NoBinaryArgsFilter().filter(rec)
    assert jwt_like not in rec.getMessage() and "JWT REDIGIDO" in rec.getMessage()
