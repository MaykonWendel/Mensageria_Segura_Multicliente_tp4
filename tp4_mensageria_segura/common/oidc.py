"""Validação de ID Tokens OIDC (Google) no servidor + política de autorização.

O servidor NUNCA confia no que o cliente diz sobre si mesmo: só aceita a identidade que
está dentro de um ID Token assinado pelo Google e validado aqui, passo a passo:

    1. formato do JWT (3 partes, tamanho máximo)
    2. algoritmo == RS256 (bloqueia "none" e confusão RS256/HS256) e presença do "kid"
    3. chave pública do Google escolhida pelo "kid" no JWKS
    4. assinatura RS256 válida
    5. iss  == accounts.google.com | https://accounts.google.com
    6. aud  == client_id da NOSSA aplicação (um token emitido para outro app é recusado)
    7. exp  não expirado
    8. iat  presente, não no futuro e não velho demais
    9. nonce == desafio emitido pelo servidor NESTA conexão (impede replay de token roubado)
   10. sub  presente (identificador único e estável do usuário Google)
   11. email presente e email_verified == true

Depois, AuthPolicy aplica as regras de autorização (domínios, bloqueios, limite por usuário).

Este módulo nunca registra o token em log.
"""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Optional

import jwt
from jwt.algorithms import RSAAlgorithm

from . import protocol

log = logging.getLogger("oidc")

GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
MAX_JWKS_BYTES = 256 * 1024


class TokenError(Exception):
    """Falha de autenticação/autorização.

    code   -> protocol.AUTH_ERR_* (vai ao cliente, em forma genérica)
    detail -> motivo preciso, SÓ para o log do servidor (nunca contém o token)
    """

    def __init__(self, code: int, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Identity:
    sub: str                 # identificador único e estável do usuário no Google
    email: str               # e-mail VERIFICADO
    name: str = ""
    picture: str = ""


# ====================================================================== JWKS
def fetch_jwks_sync(url: str, timeout: float = 5.0) -> dict:
    """Baixa o JWKS. Exige https, exceto para loopback (testes locais)."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    is_loopback = host == "localhost"
    try:
        is_loopback = is_loopback or ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    if parsed.scheme != "https" and not (parsed.scheme == "http" and is_loopback):
        raise ValueError("a URL do JWKS deve ser https")
    with urllib.request.urlopen(url, timeout=timeout) as resp:   # noqa: S310 (esquema validado acima)
        data = resp.read(MAX_JWKS_BYTES + 1)
    if len(data) > MAX_JWKS_BYTES:
        raise ValueError("JWKS grande demais")
    return json.loads(data)


class JwksCache:
    """Cache das chaves públicas do emissor (kid -> chave RSA).

    - recarrega quando o TTL vence;
    - se aparece um "kid" desconhecido (rotação de chaves do Google), recarrega UMA vez,
      com intervalo mínimo entre recargas (um atacante não consegue forçar downloads em massa).
    """

    def __init__(self, url: str = GOOGLE_JWKS_URL, fetch: Optional[Callable[[str], dict]] = None,
                 ttl: float = 3600.0, min_refresh: float = 60.0,
                 clock: Callable[[], float] = time.monotonic):
        self.url = url
        self._fetch = fetch or fetch_jwks_sync
        self._ttl = ttl
        self._min_refresh = min_refresh
        self._clock = clock
        self._keys: dict[str, object] = {}
        self._loaded_at: Optional[float] = None
        self._last_attempt: Optional[float] = None
        self._lock = asyncio.Lock()

    async def get_key(self, kid: str):
        now = self._clock()
        if kid in self._keys and self._loaded_at is not None and now - self._loaded_at < self._ttl:
            return self._keys[kid]
        async with self._lock:
            now = self._clock()
            stale = self._loaded_at is None or now - self._loaded_at >= self._ttl
            unknown = kid not in self._keys
            can_try = self._last_attempt is None or now - self._last_attempt >= self._min_refresh
            if (stale or unknown) and can_try:
                await self._refresh()
        key = self._keys.get(kid)
        if key is None:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "chave de assinatura (kid) desconhecida")
        return key

    async def _refresh(self) -> None:
        self._last_attempt = self._clock()
        try:
            jwks = await asyncio.to_thread(self._fetch, self.url)
            keys = {}
            for jwk in jwks.get("keys", []):
                if jwk.get("kty") != "RSA" or not jwk.get("kid"):
                    continue
                if jwk.get("alg", "RS256") != "RS256":
                    continue
                keys[jwk["kid"]] = RSAAlgorithm.from_jwk(json.dumps(jwk))
            if not keys:
                raise ValueError("JWKS sem chaves RSA utilizáveis")
            self._keys = keys
            self._loaded_at = self._clock()
            log.info("JWKS atualizado: %d chave(s)", len(keys))
        except Exception as exc:   # rede fora do ar, JSON ruim...: mantém as chaves antigas
            log.warning("falha ao atualizar o JWKS (%s); mantendo cache anterior", type(exc).__name__)


# ====================================================================== validação do token
class IdTokenVerifier:
    def __init__(self, audience: str, jwks: Optional[JwksCache] = None,
                 issuers: tuple[str, ...] = GOOGLE_ISSUERS, max_age: float = 600.0,
                 leeway: float = 60.0, clock: Callable[[], float] = time.time):
        if not audience:
            raise ValueError("audience (client_id do Google) é obrigatório")
        self.audience = audience
        self.jwks = jwks or JwksCache()
        self.issuers = issuers
        self.max_age = max_age       # idade máxima do token (iat), em segundos
        self.leeway = leeway         # tolerância a diferença de relógio
        self._clock = clock

    async def verify(self, token: str, expected_nonce: str) -> Identity:
        # 1) formato -----------------------------------------------------------------------
        if (not isinstance(token, str) or not token or len(token) > protocol.AUTH_MAX_TOKEN
                or token.count(".") != 2):
            raise TokenError(protocol.AUTH_ERR_TOKEN, "formato de JWT inválido")

        # 2) algoritmo e kid (lidos do cabeçalho, ainda sem confiar) --------------------------
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "cabeçalho JWT ilegível") from None
        if header.get("alg") != "RS256":
            raise TokenError(protocol.AUTH_ERR_TOKEN, f"algoritmo não permitido: {str(header.get('alg'))[:20]}")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "JWT sem kid")

        # 3) chave pública do emissor --------------------------------------------------------
        key = await self.jwks.get_key(kid)

        # 4) assinatura (RS256). As demais validações são feitas abaixo, uma a uma. ----------
        try:
            claims = jwt.decode(
                token, key, algorithms=["RS256"],
                options={"verify_signature": True, "verify_exp": False, "verify_nbf": False,
                         "verify_iat": False, "verify_aud": False, "verify_iss": False})
        except jwt.InvalidSignatureError:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "assinatura do JWT inválida") from None
        except jwt.PyJWTError:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "JWT malformado") from None
        if not isinstance(claims, dict):
            raise TokenError(protocol.AUTH_ERR_TOKEN, "payload do JWT inválido")

        now = self._clock()

        # 5) emissor -----------------------------------------------------------------------
        if claims.get("iss") not in self.issuers:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "iss inválido")

        # 6) audiência: o token precisa ter sido emitido PARA esta aplicação -----------------
        aud = claims.get("aud")
        if isinstance(aud, str):
            aud_ok = aud == self.audience
        elif isinstance(aud, list) and aud:
            aud_ok = self.audience in aud and claims.get("azp") == self.audience
        else:
            aud_ok = False
        if not aud_ok:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "aud não corresponde ao client_id da aplicação")

        # 7) expiração -----------------------------------------------------------------------
        exp = claims.get("exp")
        if not _is_number(exp):
            raise TokenError(protocol.AUTH_ERR_TOKEN, "exp ausente ou inválido")
        if now > exp + self.leeway:
            raise TokenError(protocol.AUTH_ERR_EXPIRED, "token expirado (exp)")

        # 8) emissão: não pode ser do futuro nem antiga demais --------------------------------
        iat = claims.get("iat")
        if not _is_number(iat):
            raise TokenError(protocol.AUTH_ERR_TOKEN, "iat ausente ou inválido")
        if iat > now + self.leeway:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "iat no futuro")
        if now - iat > self.max_age + self.leeway:
            raise TokenError(protocol.AUTH_ERR_EXPIRED, "token antigo demais (iat)")

        # 9) nonce: precisa ser exatamente o desafio desta conexão -----------------------------
        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not hmac.compare_digest(nonce.encode(), expected_nonce.encode()):
            raise TokenError(protocol.AUTH_ERR_TOKEN, "nonce não confere (possível replay de token)")

        # 10) identificador único do usuário ---------------------------------------------------
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            raise TokenError(protocol.AUTH_ERR_TOKEN, "sub ausente")

        # 11) e-mail só é confiável se o Google o verificou -----------------------------------
        email = claims.get("email")
        verified = claims.get("email_verified")
        if not isinstance(email, str) or email.count("@") != 1 or not email:
            raise TokenError(protocol.AUTH_ERR_EMAIL, "e-mail ausente")
        if verified is not True and verified != "true":
            raise TokenError(protocol.AUTH_ERR_EMAIL, "e-mail não verificado (email_verified)")

        return Identity(sub=sub, email=email.lower(),
                        name=str(claims.get("name", ""))[:100], picture=str(claims.get("picture", ""))[:300])


def _is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


# ====================================================================== autorização
@dataclass
class AuthPolicy:
    """Quem pode usar o servidor, além de estar autenticado.

    allowed_domains / allowed_emails: se algum dos dois estiver preenchido, o usuário precisa
                                      casar com um deles. Vazios = qualquer conta Google verificada.
    blocked_emails / blocked_subs:    bloqueio explícito (vale sempre, mesmo se permitido acima).
    max_per_user:                     conexões simultâneas por usuário (0 = sem limite).
    """
    allowed_domains: frozenset = field(default_factory=frozenset)
    allowed_emails: frozenset = field(default_factory=frozenset)
    blocked_emails: frozenset = field(default_factory=frozenset)
    blocked_subs: frozenset = field(default_factory=frozenset)
    max_per_user: int = 0

    def __post_init__(self):
        norm = lambda items: frozenset(i.strip().lower() for i in items if i and i.strip())
        self.allowed_domains = norm(self.allowed_domains)
        self.allowed_emails = norm(self.allowed_emails)
        self.blocked_emails = norm(self.blocked_emails)
        self.blocked_subs = frozenset(s.strip() for s in self.blocked_subs if s and s.strip())

    def check(self, ident: Identity, current_connections: int = 0) -> None:
        email = ident.email.lower()
        domain = email.rpartition("@")[2]           # comparação EXATA do domínio (não endswith)
        if email in self.blocked_emails or ident.sub in self.blocked_subs:
            raise TokenError(protocol.AUTH_ERR_POLICY, "usuário bloqueado")
        if self.allowed_domains or self.allowed_emails:
            if email not in self.allowed_emails and domain not in self.allowed_domains:
                raise TokenError(protocol.AUTH_ERR_POLICY, f"usuário/domínio não permitido ({domain})")
        if self.max_per_user and current_connections >= self.max_per_user:
            raise TokenError(protocol.AUTH_ERR_LIMIT, "limite de conexões por usuário")
