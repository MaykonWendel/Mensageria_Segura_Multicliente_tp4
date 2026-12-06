"""Google simulado para os testes (nada aqui fala com a internet).

FakeGoogle    : emite ID Tokens RS256 (válidos ou deliberadamente inválidos) e publica um JWKS.
FakeGoogleHTTP: servidor HTTP local com /auth, /token e /jwks, que valida PKCE de verdade
                (S256) como o Google faria. Serve para testar o fluxo de login completo.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

CLIENT_ID = "tp4-teste.apps.googleusercontent.com"
CLIENT_SECRET = "segredo-de-teste"
UNSET = object()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FakeGoogle:
    def __init__(self, client_id: str = CLIENT_ID, client_secret: str = CLIENT_SECRET):
        self.client_id = client_id
        self.client_secret = client_secret
        self.key = rsa.generate_private_key(65537, 2048)
        self.kid = "kid-teste-1"
        self.other_key = rsa.generate_private_key(65537, 2048)     # chave "do atacante"
        self.published: dict[str, object] = {self.kid: self.key}   # kid -> chave privada publicada

    # ---------------------------------------------------------------- JWKS
    def jwks(self) -> dict:
        keys = []
        for kid, priv in self.published.items():
            jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
            jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
            keys.append(jwk)
        return {"keys": keys}

    def rotate(self, new_kid: str = "kid-teste-2"):
        """Simula a rotação de chaves do Google: publica uma chave nova."""
        key = rsa.generate_private_key(65537, 2048)
        self.published[new_kid] = key
        return new_kid, key

    # ---------------------------------------------------------------- tokens
    def make_token(self, nonce, *, email="aluno@ufc.br", sub="100000000000000000001",
                   email_verified=True, aud=None, iss="https://accounts.google.com",
                   iat_delta=0, exp_delta=3600, key=None, kid=None, alg="RS256",
                   name="Aluno de Teste", omit=(), extra=None) -> str:
        now = int(time.time())
        payload = {
            "iss": iss, "aud": aud if aud is not None else self.client_id, "azp": self.client_id,
            "sub": sub, "email": email, "email_verified": email_verified, "name": name,
            "iat": now + iat_delta, "exp": now + exp_delta,
        }
        if nonce is not None:
            payload["nonce"] = nonce
        payload.update(extra or {})
        for k in omit:
            payload.pop(k, None)
        headers = {"kid": kid or self.kid}
        if alg == "none":
            return jwt.encode(payload, None, algorithm="none", headers=headers)
        return jwt.encode(payload, key or self.key, algorithm=alg, headers=headers)

    def forge_hs256(self, nonce, **kw) -> str:
        """Ataque de 'confusão de algoritmo': HS256 usando a chave PÚBLICA como segredo HMAC."""
        pub_pem = self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
        good = self.make_token(nonce, **kw)
        _, payload_b64, _ = good.split(".")
        header_b64 = b64url(json.dumps({"alg": "HS256", "typ": "JWT", "kid": self.kid}).encode())
        signing_input = f"{header_b64}.{payload_b64}".encode()
        sig = hmac.new(pub_pem, signing_input, hashlib.sha256).digest()
        return f"{header_b64}.{payload_b64}.{b64url(sig)}"


class FakeGoogleHTTP:
    """Servidor OAuth/OIDC de mentira em 127.0.0.1 (para GoogleLogin)."""

    def __init__(self, google: FakeGoogle):
        self.google = google
        self.codes: dict[str, dict] = {}
        self.last_auth_request: dict = {}
        self.last_token_request: dict = {}
        # comportamentos injetáveis
        self.deny = False                 # usuário clica em "Cancelar"
        self.tamper_state = False         # resposta com state trocado (simula CSRF)
        self.nonce_override = None        # token emitido com outro nonce
        self.email = "aluno@ufc.br"
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, status, obj):
                body = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
                if parsed.path == "/jwks":
                    return self._json(200, outer.google.jwks())
                if parsed.path != "/auth":
                    self.send_response(404)
                    self.end_headers()
                    return
                outer.last_auth_request = q
                required = ("client_id", "redirect_uri", "state", "nonce", "code_challenge")
                ok = (q.get("response_type") == "code" and q.get("code_challenge_method") == "S256"
                      and all(k in q for k in required) and q["client_id"] == outer.google.client_id
                      and q["redirect_uri"].startswith("http://127.0.0.1:") and "openid" in q.get("scope", ""))
                if not ok:
                    return self._json(400, {"error": "invalid_request"})
                if outer.deny:
                    loc = q["redirect_uri"] + "?" + urllib.parse.urlencode({"error": "access_denied", "state": q["state"]})
                else:
                    code = secrets.token_urlsafe(16)
                    outer.codes[code] = {"challenge": q["code_challenge"], "nonce": q["nonce"],
                                         "redirect_uri": q["redirect_uri"]}
                    state = "estado-adulterado" if outer.tamper_state else q["state"]
                    loc = q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": state})
                self.send_response(302)
                self.send_header("Location", loc)
                self.end_headers()

            def do_POST(self):  # noqa: N802
                if self.path != "/token":
                    self.send_response(404)
                    self.end_headers()
                    return
                n = int(self.headers.get("Content-Length", "0"))
                form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}
                outer.last_token_request = form
                info = outer.codes.pop(form.get("code", ""), None)        # code é de uso único
                if (info is None or form.get("grant_type") != "authorization_code"
                        or form.get("client_id") != outer.google.client_id
                        or form.get("client_secret") != outer.google.client_secret
                        or form.get("redirect_uri") != info["redirect_uri"]):
                    return self._json(400, {"error": "invalid_grant"})
                verifier = form.get("code_verifier", "")
                challenge = b64url(hashlib.sha256(verifier.encode()).digest())      # PKCE S256
                if not (43 <= len(verifier) <= 128) or not hmac.compare_digest(challenge, info["challenge"]):
                    return self._json(400, {"error": "invalid_grant", "error_description": "PKCE"})
                nonce = outer.nonce_override or info["nonce"]
                return self._json(200, {"id_token": outer.google.make_token(nonce, email=outer.email, sub="sub-" + outer.email),
                                        "token_type": "Bearer"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def auth_url(self):
        return self.base + "/auth"

    @property
    def token_url(self):
        return self.base + "/token"

    @property
    def jwks_url(self):
        return self.base + "/jwks"

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()

    def browser(self, url: str):
        """'Navegador' de teste: segue o redirect do /auth até o callback do cliente."""
        import urllib.request

        def go():
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except Exception:
                pass
        threading.Thread(target=go, daemon=True).start()
