# Roteiro da apresentação do TP4 (dupla) e perguntas prováveis

Tempo sugerido: 20 min. O professor quer ver **TLS 1.3 com Let's Encrypt (25%)**, **login Google/OIDC (35%)**,
**integração com o TP3 (25%)** e a **demonstração (15%)**. Cada aluno apresenta partes diferentes do código.

## Divisão

| | Integrante 1 | Integrante 2 |
|---|---|---|
| Fala | Visão geral das 3 camadas · **TLS 1.3 + Let's Encrypt** · integração com o TP3 · estruturas de dados | **OAuth2/OIDC**: PKCE, login, **validação do ID Token** · política de autorização · segurança dos logs |
| Código | `common/tls_utils.py`; `server.py` L153 (`ssl=`); `client.py` L155–167; `Session` (`google_sub`, `email`, L62–63); `_user_conns` (L136) | `common/oidc_client.py` (`GoogleLogin.run`); `common/oidc.py` `IdTokenVerifier.verify` (L158–250) e `AuthPolicy` (L252); `server._authenticate` (L230); `client._authenticate` (L178) |

## Sequência

1. **(Ambos, 1 min)** Objetivo: o TP3 não muda; o TP4 acrescenta TLS 1.3 por fora e login Google por dentro (diagrama do README).
2. **(Int. 1, 4 min) TLS.** Por que TLS se o E2E já cifra? Porque o E2E não protege os **metadados** (quem conecta, `client_id`,
   `pk_C`, tamanhos) nem autentica o servidor perante a internet, e o ID Token também precisa de um canal seguro. Mostre
   `tls_utils.py`: `minimum_version = TLSv1_3`, `CERT_REQUIRED` e `check_hostname`. Mostre o print do `openssl s_client`
   (Let's Encrypt, `Verify return code: 0`).
3. **(Int. 1, 2 min) Integração.** Ordem: TLS → desafio → AUTH → AUTH_OK → HELLO do TP3. Mostre `sessions` com `google_sub`/`email`.
4. **(Int. 2, 5 min) OIDC.** Fluxo PKCE (README §2 e `GoogleLogin.run`): `code_verifier`/`code_challenge`, `state`, `nonce` do servidor.
   Depois a tabela das 11 checagens (README §3) apontando `oidc.py`.
5. **(Int. 2, 1 min) Política e logs.** `--allowed-domains`, `--blocked-emails`, `--max-per-user`; token nunca vai para o log.
6. **(Int. 1 conduz, Int. 2 digita, 6 min) Demonstração** (abaixo).
7. **(Int. 2, 1 min)** Encerramento: garantias e limitações.

## Demonstração ao vivo (ambiente real)

Preparação: certificado do Let's Encrypt emitido, projeto Google criado, e-mails de teste cadastrados
(`docs/GUIA_LETSENCRYPT_E_GOOGLE.md`). Deixe o `python demo_tp4.py` testado como Plano B.

```text
T1  python server.py --host 0.0.0.0 --port 8443 --tls-cert ... --tls-key ... --oidc-client-id ... --allowed-domains ufc.br,gmail.com --show-ciphertext
T2  python client.py --host msg.seudominio.com.br --cert certs/server.crt --oauth-file client_secret.json     (usuário A)
T3  idem                                                                                                       (usuário B)
```

1. **TLS 1.3 + certificado válido.** `openssl s_client -connect HOST:8443 -servername HOST -tls1_3` → `TLSv1.3` e
   `Verify return code: 0 (ok)`. Depois `... -tls1_2` → falha (`no peer certificate available`). No cliente: linha `Canal seguro: TLSv1.3 / TLS_AES_...`.
2. **Login Google.** Em T2 o navegador abre; após o login: `Autenticado no Google como: voce@...`. No servidor:
   `usuário autenticado: ...` e `registrado ... usuário=...` (a tabela `sessions` ganhando e-mail e sub).
3. **E2E continua funcionando.** `/peers` e `/msg` entre A e B; o servidor mostra só ciphertext (`--show-ciphertext`).
4. **Usuário não autenticado é rejeitado** (mostre pelo menos dois):
   - cliente **sem login**: `python client.py --host HOST --no-auth` → `o servidor exige login Google`;
   - e-mail **fora da política**: logar com uma conta de outro domínio → `usuário não autorizado neste servidor`;
   - conexão TLS que **não envia token**: `openssl s_client -connect HOST:8443 -tls1_3` e ficar parado → o servidor encerra
     após `--auth-timeout` (180 s por padrão; suba o servidor com `--auth-timeout 20` só para esta demonstração);
     nada é registrado em `sessions`;
   - (Plano B) `python demo_tp4.py`, seção 3: aud errado, token expirado, assinatura inválida, e-mail não verificado,
     replay de token roubado.
5. **TLS esconde os metadados (opcional, impressiona).** Wireshark em `lo`/placa, filtro `tcp.port == 8443`:
   rode antes servidor e cliente com `--no-tls --no-auth` (modo TP3): *Follow TCP Stream* mostra o `client_id` e a `pk_C`
   em claro. Depois com TLS: só *Application Data* cifrado.
6. **Fechar:** `python demo_tp4.py` (21 ✔) e `pytest -q` (169 passed).

## Perguntas prováveis

**Se o E2E já cifra, para que TLS?** Para esconder metadados (quem fala com o servidor, `client_id`, `pk_C`, tipos e tamanhos
de frame), autenticar o servidor pela cadeia de uma AC pública e proteger o ID Token em trânsito. O E2E protege o
*conteúdo*; o TLS protege o *canal*.

**Por que o servidor precisa validar o ID Token se ele veio do Google?** Ele não vem do Google até o servidor: vem do
**cliente**, que não é confiável. A assinatura RS256 prova que o Google emitiu aquilo; `aud`, `iss`, `exp`, `iat` e `nonce`
provam que é para esta aplicação, atual e desta conexão.

**Para que serve o `aud`?** Impede aceitar um token que o Google emitiu para **outro** aplicativo (o usuário logou lá).
Sem isso, qualquer site que consiga um ID Token do usuário poderia se passar por ele aqui.

**Para que serve o `nonce`? Por que vem do servidor?** Amarra o token a *esta* conexão. Um ID Token roubado não pode ser
reapresentado em outra conexão, porque o desafio de lá é diferente (há teste: `test_token_replay_on_another_connection_is_refused`).

**Por que o TLS é necessário para o login ser seguro?** Um servidor falso poderia repassar o desafio de um servidor real,
colher o token do usuário e usá-lo no real. O TLS com validação de certificado **e hostname** garante que o cliente está
mesmo falando com o servidor real, então esse repasse não acontece.

**Para que serve o PKCE?** O `code` volta pelo navegador para `127.0.0.1`; outro programa na máquina poderia interceptá-lo.
Com PKCE, quem troca o `code` precisa conhecer o `code_verifier`, que só o cliente original tem.

**Por que `email_verified`?** O e-mail só é confiável se o Google o confirmou. A política de domínio usa o e-mail verificado.

**Por que comparar o domínio por igualdade e não com `endswith`?** `evil-ufc.br` termina com `ufc.br`, mas não é `ufc.br`.

**Por que ID Token e não Access Token?** Queremos *autenticação* (quem é o usuário), não acesso a APIs do Google.

**E se o Google rotacionar as chaves?** O `kid` do token é desconhecido, o servidor recarrega o JWKS uma vez (com intervalo
mínimo, para um atacante não provocar uma enxurrada de downloads) e continua.

**O que acontece quando o token expira durante a sessão?** Validamos `exp` na entrada; a sessão aberta continua. É uma
limitação conhecida (exigiria reautenticação periódica).

**O servidor guarda o token?** Não. Guarda só `google_sub` e `email`, e o token nunca vai para o log (o filtro de logs ainda
redige qualquer JWT que escape).

**Por que manter o RSA-PSS e o certificado pinado do TP3?** Defesa em profundidade: o TLS autentica o *canal*; a assinatura RSA-PSS
amarra as chaves do handshake do E2E. Se o TLS fosse terminado num proxy intermediário, o pinning ainda protegeria o E2E.

**O servidor ainda pode ler as mensagens?** Não: a chave E2E só existe nos clientes (verifique com `grep -n aead server.py`).
O login Google responde *quem pode usar* o servidor; não muda *quem pode ler* as mensagens.

**Qual a limitação que sobrou do TP3?** O servidor distribui as chaves públicas; um servidor malicioso poderia trocá-las. A
defesa é comparar os fingerprints por outro canal.
