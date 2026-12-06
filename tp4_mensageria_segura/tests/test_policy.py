"""Política de autorização: domínios, e-mails, bloqueios e limite por usuário."""
import pytest

from common import protocol
from common.oidc import AuthPolicy, Identity, TokenError


def ident(email, sub="1"):
    return Identity(sub=sub, email=email)


def denied(policy, who, conns=0, code=protocol.AUTH_ERR_POLICY):
    with pytest.raises(TokenError) as ei:
        policy.check(who, conns)
    assert ei.value.code == code
    return ei.value


def test_empty_policy_accepts_any_verified_user():
    AuthPolicy().check(ident("qualquer@gmail.com"))


def test_allowed_domain_matches_exactly():
    p = AuthPolicy(allowed_domains=["ufc.br"])
    p.check(ident("fulano@ufc.br"))
    p.check(ident("FULANO@UFC.BR"))                                # sem diferenciar maiúsculas
    denied(p, ident("fulano@gmail.com"))
    denied(p, ident("fulano@evil-ufc.br"))                         # não basta terminar com o texto
    denied(p, ident("fulano@ufc.br.evil.com"))
    denied(p, ident("fulano@alu.ufc.br"))                          # subdomínio precisa ser listado


def test_multiple_domains_and_email_allowlist():
    p = AuthPolicy(allowed_domains=["ufc.br", "alu.ufc.br"], allowed_emails=["visitante@gmail.com"])
    p.check(ident("a@alu.ufc.br"))
    p.check(ident("visitante@gmail.com"))
    denied(p, ident("outro@gmail.com"))


def test_blocklist_wins_over_allowlist():
    p = AuthPolicy(allowed_domains=["ufc.br"], blocked_emails=["banido@ufc.br"])
    p.check(ident("ok@ufc.br"))
    denied(p, ident("banido@ufc.br"))
    denied(p, ident("BANIDO@ufc.br"))


def test_blocklist_by_sub_survives_email_change():
    p = AuthPolicy(blocked_subs=["999"])
    denied(p, ident("novo-email@gmail.com", sub="999"))
    p.check(ident("novo-email@gmail.com", sub="1000"))


def test_per_user_connection_limit():
    p = AuthPolicy(max_per_user=2)
    p.check(ident("a@ufc.br"), 0)
    p.check(ident("a@ufc.br"), 1)
    denied(p, ident("a@ufc.br"), 2, protocol.AUTH_ERR_LIMIT)


def test_limit_zero_means_unlimited():
    AuthPolicy(max_per_user=0).check(ident("a@ufc.br"), 1000)


def test_values_are_normalized_when_built():
    p = AuthPolicy(allowed_domains=[" UFC.br ", ""], blocked_emails=[" Mau@UFC.br"])
    assert p.allowed_domains == frozenset({"ufc.br"}) and p.blocked_emails == frozenset({"mau@ufc.br"})
