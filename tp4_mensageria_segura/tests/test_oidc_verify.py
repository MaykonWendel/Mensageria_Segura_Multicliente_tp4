"""Validação do ID Token no servidor: cada checagem do OIDC tem um teste que a derruba."""
import asyncio
import json

import pytest

from common import protocol
from common.oidc import IdTokenVerifier, JwksCache, TokenError, fetch_jwks_sync
from tests.fake_google import CLIENT_ID

NONCE = "nonce-de-desafio-0123456789abcdef"


def run(coro):
    return asyncio.run(coro)


def make_verifier(fake, **kw):
    cache = kw.pop("cache", None) or JwksCache(fetch=lambda url: fake.jwks(), min_refresh=0)
    return IdTokenVerifier(fake.client_id, cache, **kw)


def expect_error(fake, token, code=None, contains="", **kw):
    v = make_verifier(fake, **kw)
    with pytest.raises(TokenError) as ei:
        run(v.verify(token, NONCE))
    if code is not None:
        assert ei.value.code == code, ei.value.detail
    assert contains in ei.value.detail
    assert not token or token not in ei.value.detail   # o token nunca vai para mensagens/logs
    return ei.value


# ------------------------------------------------------------------ caminho feliz
def test_valid_token_returns_identity(fake_google):
    ident = run(make_verifier(fake_google).verify(
        fake_google.make_token(NONCE, email="Aluno@UFC.br", sub="123"), NONCE))
    assert (ident.sub, ident.email) == ("123", "aluno@ufc.br")      # e-mail normalizado


@pytest.mark.parametrize("iss", ["accounts.google.com", "https://accounts.google.com"])
def test_both_google_issuers_are_accepted(fake_google, iss):
    run(make_verifier(fake_google).verify(fake_google.make_token(NONCE, iss=iss), NONCE))


def test_email_verified_as_string_true_is_accepted(fake_google):
    run(make_verifier(fake_google).verify(fake_google.make_token(NONCE, email_verified="true"), NONCE))


# ------------------------------------------------------------------ 1) formato
@pytest.mark.parametrize("bad", ["", "abc", "a.b", "a.b.c.d", "....", "x" * 5000, "eyJhbGciOiJSUzI1NiJ9.e30."])
def test_malformed_tokens_are_rejected(fake_google, bad):
    expect_error(fake_google, bad, protocol.AUTH_ERR_TOKEN)


def test_non_string_token_is_rejected(fake_google):
    with pytest.raises(TokenError):
        run(make_verifier(fake_google).verify(None, NONCE))


# ------------------------------------------------------------------ 2) algoritmo
def test_alg_none_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, alg="none"), protocol.AUTH_ERR_TOKEN, "algoritmo")


def test_hs256_key_confusion_attack_is_rejected(fake_google):
    expect_error(fake_google, fake_google.forge_hs256(NONCE), protocol.AUTH_ERR_TOKEN, "algoritmo")


# ------------------------------------------------------------------ 3/4) chave e assinatura
def test_unknown_kid_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, kid="kid-inexistente"), protocol.AUTH_ERR_TOKEN, "kid")


def test_signature_by_another_key_is_rejected(fake_google):
    tok = fake_google.make_token(NONCE, key=fake_google.other_key)          # kid legítimo, chave do atacante
    expect_error(fake_google, tok, protocol.AUTH_ERR_TOKEN, "assinatura")


def test_tampered_payload_is_rejected(fake_google):
    import base64
    head, payload, sig = fake_google.make_token(NONCE, email="aluno@ufc.br").split(".")
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    data["email"] = "diretor@ufc.br"                                        # tenta trocar a identidade
    forged = base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    expect_error(fake_google, f"{head}.{forged}.{sig}", protocol.AUTH_ERR_TOKEN, "assinatura")


# ------------------------------------------------------------------ 5) iss
def test_wrong_issuer_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, iss="https://evil.example.com"), protocol.AUTH_ERR_TOKEN, "iss")


def test_missing_issuer_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, omit=("iss",)), protocol.AUTH_ERR_TOKEN, "iss")


# ------------------------------------------------------------------ 6) aud
def test_token_issued_for_another_app_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, aud="outro-app.apps.googleusercontent.com"),
                 protocol.AUTH_ERR_TOKEN, "aud")


def test_missing_audience_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, omit=("aud",)), protocol.AUTH_ERR_TOKEN, "aud")


def test_audience_list_requires_matching_azp(fake_google):
    ok = fake_google.make_token(NONCE, aud=[CLIENT_ID, "outro"])
    run(make_verifier(fake_google).verify(ok, NONCE))
    bad = fake_google.make_token(NONCE, aud=[CLIENT_ID, "outro"], extra={"azp": "outro"})
    expect_error(fake_google, bad, protocol.AUTH_ERR_TOKEN, "aud")


# ------------------------------------------------------------------ 7) exp
def test_expired_token_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, iat_delta=-7200, exp_delta=-3600),
                 protocol.AUTH_ERR_EXPIRED, "expirado")


def test_small_clock_skew_is_tolerated(fake_google):
    run(make_verifier(fake_google).verify(fake_google.make_token(NONCE, exp_delta=-30), NONCE))   # leeway = 60 s


def test_missing_or_invalid_exp_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, omit=("exp",)), protocol.AUTH_ERR_TOKEN, "exp")
    expect_error(fake_google, fake_google.make_token(NONCE, extra={"exp": "amanhã"}), protocol.AUTH_ERR_TOKEN, "exp")
    expect_error(fake_google, fake_google.make_token(NONCE, extra={"exp": True}), protocol.AUTH_ERR_TOKEN, "exp")


# ------------------------------------------------------------------ 8) iat
def test_too_old_token_is_rejected_even_if_not_expired(fake_google):
    tok = fake_google.make_token(NONCE, iat_delta=-3000, exp_delta=3600)    # emitido há 50 min
    expect_error(fake_google, tok, protocol.AUTH_ERR_EXPIRED, "antigo")


def test_token_from_the_future_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, iat_delta=+3600, exp_delta=7200),
                 protocol.AUTH_ERR_TOKEN, "futuro")


def test_missing_iat_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, omit=("iat",)), protocol.AUTH_ERR_TOKEN, "iat")


# ------------------------------------------------------------------ 9) nonce
def test_wrong_nonce_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token("nonce-de-outra-conexao"), protocol.AUTH_ERR_TOKEN, "nonce")


def test_missing_nonce_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(None), protocol.AUTH_ERR_TOKEN, "nonce")


# ------------------------------------------------------------------ 10) sub / 11) e-mail
def test_missing_sub_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, omit=("sub",)), protocol.AUTH_ERR_TOKEN, "sub")


def test_missing_email_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, omit=("email",)), protocol.AUTH_ERR_EMAIL, "e-mail")


def test_unverified_email_is_rejected(fake_google):
    expect_error(fake_google, fake_google.make_token(NONCE, email_verified=False), protocol.AUTH_ERR_EMAIL, "verificado")
    expect_error(fake_google, fake_google.make_token(NONCE, omit=("email_verified",)), protocol.AUTH_ERR_EMAIL, "verificado")


@pytest.mark.parametrize("email", ["sem-arroba", "a@b@c.com", ""])
def test_invalid_email_shape_is_rejected(fake_google, email):
    expect_error(fake_google, fake_google.make_token(NONCE, email=email), protocol.AUTH_ERR_EMAIL)


# ------------------------------------------------------------------ JWKS
def test_jwks_rotation_new_kid_triggers_one_refresh(fake_google):
    calls = []
    clock = [0.0]

    def fetch(url):
        calls.append(url)
        return fake_google.jwks()

    cache = JwksCache(fetch=fetch, min_refresh=60, clock=lambda: clock[0])
    v = make_verifier(fake_google, cache=cache)
    run(v.verify(fake_google.make_token(NONCE), NONCE))
    assert len(calls) == 1
    new_kid, new_key = fake_google.rotate("kid-rotacionado")
    try:
        clock[0] = 100.0                                                    # passou o intervalo mínimo
        run(v.verify(fake_google.make_token(NONCE, key=new_key, kid=new_kid), NONCE))
        assert len(calls) == 2                                              # recarregou ao ver o kid novo
    finally:
        fake_google.published.pop(new_kid, None)


def test_unknown_kid_flood_does_not_cause_refresh_storm(fake_google):
    calls = []
    clock = [0.0]

    def fetch(url):
        calls.append(1)
        return fake_google.jwks()

    cache = JwksCache(fetch=fetch, min_refresh=60, clock=lambda: clock[0])
    v = make_verifier(fake_google, cache=cache)
    for i in range(20):                                                     # atacante varia o kid a cada tentativa
        with pytest.raises(TokenError):
            run(v.verify(fake_google.make_token(NONCE, kid=f"kid-falso-{i}"), NONCE))
    assert len(calls) == 1                                                  # só 1 download no intervalo


def test_jwks_fetch_failure_keeps_old_keys(fake_google):
    state = {"fail": False}
    clock = [0.0]

    def fetch(url):
        if state["fail"]:
            raise OSError("rede fora do ar")
        return fake_google.jwks()

    cache = JwksCache(fetch=fetch, ttl=10, min_refresh=0, clock=lambda: clock[0])
    v = make_verifier(fake_google, cache=cache)
    run(v.verify(fake_google.make_token(NONCE), NONCE))
    state["fail"] = True
    clock[0] = 50.0                                                         # TTL vencido e rede caiu
    run(v.verify(fake_google.make_token(NONCE), NONCE))                     # continua funcionando com o cache


def test_jwks_ttl_expiry_triggers_refresh(fake_google):
    calls = []
    clock = [0.0]
    cache = JwksCache(fetch=lambda url: calls.append(1) or fake_google.jwks(), ttl=10, min_refresh=0,
                      clock=lambda: clock[0])
    v = make_verifier(fake_google, cache=cache)
    run(v.verify(fake_google.make_token(NONCE), NONCE))
    clock[0] = 5.0
    run(v.verify(fake_google.make_token(NONCE), NONCE))
    assert len(calls) == 1
    clock[0] = 20.0
    run(v.verify(fake_google.make_token(NONCE), NONCE))
    assert len(calls) == 2


def test_jwks_over_plain_http_is_refused_except_loopback():
    with pytest.raises(ValueError):
        fetch_jwks_sync("http://www.googleapis.com/oauth2/v3/certs")


def test_jwks_downloaded_over_http_loopback(fake_google):
    from tests.fake_google import FakeGoogleHTTP
    srv = FakeGoogleHTTP(fake_google).start()
    try:
        cache = JwksCache(url=srv.jwks_url)                                 # usa o download real (urllib)
        v = IdTokenVerifier(fake_google.client_id, cache)
        run(v.verify(fake_google.make_token(NONCE), NONCE))
    finally:
        srv.stop()


def test_verifier_requires_audience():
    with pytest.raises(ValueError):
        IdTokenVerifier("")
