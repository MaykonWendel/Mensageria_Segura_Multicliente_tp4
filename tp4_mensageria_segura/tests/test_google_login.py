"""Fluxo de login do cliente (Authorization Code + PKCE) contra o Google simulado."""
import hashlib
import json

import jwt
import pytest

from common.oidc_client import (AuthResult, GoogleLogin, LoginError, OAuthConfig, load_oauth_file,
                                pkce_challenge)
from tests.fake_google import CLIENT_ID, CLIENT_SECRET, FakeGoogleHTTP

NONCE = "nonce-do-servidor-0123456789abcdef"


@pytest.fixture
def web(fake_google):
    srv = FakeGoogleHTTP(fake_google).start()
    yield srv
    srv.stop()


def make_login(web, **kw):
    cfg = OAuthConfig(client_id=CLIENT_ID, client_secret=kw.pop("secret", CLIENT_SECRET),
                      auth_endpoint=web.auth_url, token_endpoint=web.token_url)
    return GoogleLogin(cfg, open_browser=web.browser, timeout=kw.pop("timeout", 5.0), **kw)


def test_pkce_rfc7636_appendix_b_vector():
    # vetor oficial da RFC 7636, Apêndice B
    assert pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_full_login_returns_id_token_bound_to_server_nonce(web):
    res = make_login(web).run(NONCE)
    assert isinstance(res, AuthResult) and res.email == "aluno@ufc.br" and res.sub
    assert jwt.decode(res.id_token, options={"verify_signature": False})["nonce"] == NONCE


def test_authorization_request_carries_pkce_state_and_nonce(web):
    make_login(web).run(NONCE)
    q = web.last_auth_request
    assert q["response_type"] == "code" and q["code_challenge_method"] == "S256"
    assert q["nonce"] == NONCE                                      # o nonce do SERVIDOR vai para o Google
    assert len(q["state"]) >= 24 and "openid" in q["scope"] and "email" in q["scope"]
    assert q["redirect_uri"].startswith("http://127.0.0.1:") and q["redirect_uri"].endswith("/callback")


def test_token_exchange_sends_matching_code_verifier(web):
    make_login(web).run(NONCE)
    t = web.last_token_request
    verifier = t["code_verifier"]
    assert 43 <= len(verifier) <= 128
    expected = pkce_challenge(verifier)
    assert expected == web.last_auth_request["code_challenge"]      # challenge = SHA256(verifier)
    assert t["client_secret"] == CLIENT_SECRET and t["grant_type"] == "authorization_code"


def test_every_login_uses_fresh_state_verifier_and_port(web):
    make_login(web).run(NONCE)
    first = (web.last_auth_request["state"], web.last_token_request["code_verifier"])
    make_login(web).run(NONCE)
    second = (web.last_auth_request["state"], web.last_token_request["code_verifier"])
    assert first[0] != second[0] and first[1] != second[1]


def test_state_mismatch_aborts_login(web):
    web.tamper_state = True
    with pytest.raises(LoginError, match="state"):
        make_login(web).run(NONCE)
    assert web.last_token_request == {}                             # nem chegou a trocar o code


def test_user_cancel_is_reported(web):
    web.deny = True
    with pytest.raises(LoginError, match="access_denied"):
        make_login(web).run(NONCE)


def test_timeout_when_user_never_finishes_login(web):
    login = GoogleLogin(OAuthConfig(CLIENT_ID, CLIENT_SECRET, web.auth_url, web.token_url),
                        open_browser=lambda url: None, timeout=0.6)
    with pytest.raises(LoginError, match="tempo esgotado"):
        login.run(NONCE)


def test_wrong_client_secret_is_rejected_by_provider(web):
    with pytest.raises(LoginError, match="invalid_grant"):
        make_login(web, secret="segredo-errado").run(NONCE)


def test_nonce_in_id_token_must_match_challenge(web):
    web.nonce_override = "outro-nonce-qualquer"
    with pytest.raises(LoginError, match="nonce"):
        make_login(web).run(NONCE)


def test_loopback_server_is_closed_after_login(web):
    import socket
    make_login(web).run(NONCE)
    port = int(web.last_auth_request["redirect_uri"].split(":")[2].split("/")[0])
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1)


def test_load_oauth_file_google_format(tmp_path):
    p = tmp_path / "client_secret.json"
    p.write_text(json.dumps({"installed": {"client_id": "abc.apps.googleusercontent.com", "client_secret": "xyz",
                                           "auth_uri": "https://a", "token_uri": "https://t"}}))
    cfg = load_oauth_file(str(p))
    assert (cfg.client_id, cfg.client_secret, cfg.token_endpoint) == ("abc.apps.googleusercontent.com", "xyz", "https://t")
    p.write_text("{}")
    with pytest.raises(ValueError):
        load_oauth_file(str(p))
