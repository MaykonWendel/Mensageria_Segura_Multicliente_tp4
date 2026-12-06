"""Login Google no cliente: OAuth 2.0 Authorization Code + PKCE (RFC 7636) + OIDC.

Fluxo (aplicativo de computador, "installed app"):

    1. gera code_verifier (aleatório) e code_challenge = BASE64URL(SHA256(code_verifier))
    2. sobe um servidor HTTP temporário em 127.0.0.1:<porta livre>  (redirect_uri = loopback)
    3. abre o navegador em accounts.google.com com:
         scope=openid email profile, state (anti-CSRF), nonce (vem do SERVIDOR de mensagens),
         code_challenge + code_challenge_method=S256
    4. o usuário faz login; o Google redireciona o navegador para o loopback com ?code=...&state=...
    5. confere o state e troca o code por tokens no endpoint de token, enviando o code_verifier
       (é isso que prova que quem troca o code é quem iniciou o fluxo)
    6. recebe o ID Token e confere que o nonce é o do desafio

O nonce usado aqui é o que o SERVIDOR de mensagens emitiu nesta conexão: assim o ID Token
só serve para esta conexão (um token roubado não pode ser reaproveitado em outra).

Nada neste módulo escreve tokens, client_secret ou code_verifier em log.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable, Optional

import jwt

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPES = "openid email profile"


class LoginError(Exception):
    """O login não foi concluído (cancelado, expirou, state/nonce inválidos...)."""


@dataclass
class OAuthConfig:
    client_id: str
    client_secret: str = ""
    auth_endpoint: str = GOOGLE_AUTH_URL
    token_endpoint: str = GOOGLE_TOKEN_URL
    scopes: str = SCOPES


@dataclass
class AuthResult:
    id_token: str
    email: str
    sub: str
    name: str = ""


def load_oauth_file(path: str) -> OAuthConfig:
    """Lê o JSON baixado do Google Cloud Console (chave 'installed' ou 'web')."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    section = data.get("installed") or data.get("web")
    if not section or "client_id" not in section:
        raise ValueError("arquivo de credenciais OAuth inválido (esperado 'installed' ou 'web')")
    return OAuthConfig(client_id=section["client_id"], client_secret=section.get("client_secret", ""),
                       auth_endpoint=section.get("auth_uri", GOOGLE_AUTH_URL),
                       token_endpoint=section.get("token_uri", GOOGLE_TOKEN_URL))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pkce_challenge(verifier: str) -> str:
    """code_challenge = BASE64URL(SHA256(code_verifier))   (método S256)."""
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


_PAGE = """<!doctype html><html lang="pt-br"><meta charset="utf-8"><title>{title}</title>
<body style="font-family:sans-serif;max-width:32rem;margin:4rem auto;text-align:center">
<h2>{title}</h2><p>{msg}</p></body></html>"""


class _CallbackServer(HTTPServer):
    result: Optional[dict] = None


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (nome exigido pelo http.server)
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/callback":
            self.send_response(404)
            self.end_headers()
            return
        params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        ok = "code" in params and "error" not in params
        body = _PAGE.format(title="Login concluído" if ok else "Login não concluído",
                            msg="Você já pode fechar esta aba e voltar ao terminal." if ok
                            else "Volte ao terminal para ver o motivo.").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        self.server.result = params       # type: ignore[attr-defined]

    def log_message(self, *args):         # silencioso: a URL do callback contém o "code"
        pass


class GoogleLogin:
    def __init__(self, config: OAuthConfig, open_browser: Callable[[str], object] = webbrowser.open,
                 timeout: float = 180.0, prompt: str = "select_account",
                 announce: Optional[Callable[[str], None]] = None):
        self.config = config
        self._open_browser = open_browser
        self.timeout = timeout
        self.prompt = prompt
        self._announce = announce or (lambda msg: None)

    # ------------------------------------------------------------------ API
    def run(self, nonce: str) -> AuthResult:
        """Bloqueante (rode em thread). `nonce` é o desafio emitido pelo servidor de mensagens."""
        verifier = secrets.token_urlsafe(64)             # 86 caracteres (RFC 7636: 43..128)
        state = secrets.token_urlsafe(24)
        httpd = _CallbackServer(("127.0.0.1", 0), _Handler)
        httpd.timeout = 0.5
        try:
            redirect_uri = f"http://127.0.0.1:{httpd.server_address[1]}/callback"
            url = self.config.auth_endpoint + "?" + urllib.parse.urlencode({
                "response_type": "code",
                "client_id": self.config.client_id,
                "redirect_uri": redirect_uri,
                "scope": self.config.scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": pkce_challenge(verifier),
                "code_challenge_method": "S256",
                "prompt": self.prompt,
            })
            self._announce(f"Abrindo o navegador para login Google. Se não abrir, acesse:\n{url}")
            try:
                self._open_browser(url)
            except Exception:
                pass                                       # o usuário pode abrir a URL manualmente
            params = self._wait_callback(httpd)
        finally:
            httpd.server_close()

        if "error" in params:
            raise LoginError(f"login recusado pelo provedor: {params['error']}")
        if not hmac.compare_digest(params.get("state", ""), state):
            raise LoginError("state inválido na resposta (possível CSRF); login abortado")
        code = params.get("code")
        if not code:
            raise LoginError("a resposta do provedor não trouxe o code")
        id_token = self._exchange_code(code, verifier, redirect_uri)
        return self._check_and_extract(id_token, nonce)

    # ------------------------------------------------------------------ passos
    def _wait_callback(self, httpd: _CallbackServer) -> dict:
        deadline = time.monotonic() + self.timeout
        while httpd.result is None:
            if time.monotonic() > deadline:
                raise LoginError("tempo esgotado esperando o login no navegador")
            httpd.handle_request()
        return httpd.result

    def _exchange_code(self, code: str, verifier: str, redirect_uri: str) -> str:
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                "client_id": self.config.client_id, "code_verifier": verifier}
        if self.config.client_secret:          # clientes "Desktop" do Google exigem o secret (não é sigiloso)
            form["client_secret"] = self.config.client_secret
        req = urllib.request.Request(self.config.token_endpoint, data=urllib.parse.urlencode(form).encode(),
                                     headers={"Content-Type": "application/x-www-form-urlencoded"},
                                     method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:     # noqa: S310
                data = json.loads(resp.read(1 << 20))
        except urllib.error.HTTPError as exc:
            try:
                err = json.loads(exc.read(4096)).get("error", "erro")
            except Exception:
                err = "erro"
            raise LoginError(f"o provedor recusou a troca do code ({exc.code}: {err})") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise LoginError(f"falha de rede ao trocar o code: {type(exc).__name__}") from None
        token = data.get("id_token")
        if not isinstance(token, str) or not token:
            raise LoginError("a resposta do provedor não trouxe id_token")
        return token

    def _check_and_extract(self, id_token: str, nonce: str) -> AuthResult:
        """O token veio direto do endpoint de token, via TLS (OIDC Core 3.1.3.7): aqui só
        conferimos o nonce e extraímos dados para exibição. QUEM valida de fato é o servidor."""
        try:
            claims = jwt.decode(id_token, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise LoginError("id_token ilegível") from None
        got = claims.get("nonce")
        if not isinstance(got, str) or not hmac.compare_digest(got.encode(), nonce.encode()):
            raise LoginError("o nonce do id_token não confere com o desafio do servidor")
        return AuthResult(id_token=id_token, email=str(claims.get("email", "")),
                          sub=str(claims.get("sub", "")), name=str(claims.get("name", "")))
