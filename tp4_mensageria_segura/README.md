# TP4 — Mensageria Segura com TLS 1.3 e Login Google (OAuth2/OIDC)

Disciplina: Segurança da Informação — Prof. Michel Sales · UFC Campus Quixadá

Extensão do TP3 (mensageria E2E com ECDHE + RSA-PSS + HKDF + AES-128-GCM). O E2E **não muda**;
o TP4 coloca duas camadas por fora dele:

```
┌──────────────────────────── TLS 1.3 (certificado do Let's Encrypt) ───────────────────────────┐
│  1. servidor envia um nonce de desafio                                                         │
│  2. cliente faz login no Google (Authorization Code + PKCE) usando esse nonce                  │
│  3. cliente envia o ID Token; o servidor VALIDA (assinatura, iss, aud, exp, iat, nonce, ...)   │
│  ┌──────────────────── handshake do TP3 + mensagens E2E (inalterados) ─────────────────────┐   │
│  │  HELLO → ECDHE + RSA-PSS → HKDF → AES-128-GCM com nonce, seq_no e anti-replay           │   │
│  └─────────────────────────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────────────────────────┘
```

| Camada | O que garante |
|---|---|
| **TLS 1.3** | confidencialidade e integridade do transporte; o servidor é autenticado pela cadeia do Let's Encrypt **e** pelo hostname; metadados (`client_id`, `pk_C`, tamanhos, tipos de frame) deixam de ser visíveis na rede |
| **OIDC (Google)** | quem se conecta é um usuário Google real e verificado; o servidor guarda `google_sub` e `email` em cada sessão e aplica uma política de autorização |
| **E2E (TP3)** | só o destinatário decifra; o servidor continua sendo apenas um relay |

## 1. Como executar

### 1.1 Teste rápido, sem internet (Google simulado + AC de desenvolvimento)

```bash
pip install -r requirements.txt
python demo_tp4.py        # 21 verificações do enunciado do TP4
pytest -q                 # 169 testes (70 do TP3 + 99 do TP4)
```

### 1.2 Ensaio local com a CLI (TLS de desenvolvimento, sem Google)

```bash
python tools/gen_cert.py          # par RSA do TP3 (certs/server.key e server.crt)
python tools/gen_dev_tls.py       # AC e certificado TLS de desenvolvimento para "localhost"
python server.py --tls-cert certs/dev-tls.crt --tls-key certs/dev-tls.key --no-auth
python client.py  --cafile certs/dev-ca.crt --no-auth        # em outro terminal (x2)
```
`--no-auth` e `--no-tls` existem **só** para desenvolvimento/comparação e imprimem um aviso.

### 1.3 Execução real (Let's Encrypt + Google) — é o que vale na apresentação

Siga **`docs/GUIA_LETSENCRYPT_E_GOOGLE.md`** (domínio, `certbot`, projeto no Google Cloud, credenciais). Depois:

```bash
# SERVIDOR (na máquina do domínio)
python server.py --host 0.0.0.0 --port 8443 \
    --tls-cert /caminho/fullchain.pem --tls-key /caminho/privkey.pem \
    --oidc-client-id SEU_ID.apps.googleusercontent.com \
    --allowed-domains ufc.br,alu.ufc.br --max-per-user 3 --show-ciphertext

# CLIENTE (um terminal por usuário; use o NOME do servidor, não o IP)
python client.py --host seu.dominio.com --port 8443 --cert certs/server.crt \
    --oauth-file client_secret_XXXX.json
```

O cliente abre o navegador para o login Google; ao terminar, mostra `Canal seguro: TLSv1.3 / ...` e
`Autenticado no Google como: voce@...`. Os comandos de chat são os do TP3 (`/peers`, `/msg`, ...).

## 2. Protocolo

Após o TLS, **o servidor fala primeiro**:

| Tipo | Nome | Sentido | Conteúdo |
|---|---|---|---|
| `0x03` | AUTH_CHALLENGE | S→C | nonce aleatório (43 caracteres) |
| `0x04` | AUTH | C→S | ID Token (JWT, até 4096 bytes) |
| `0x05` | AUTH_OK | S→C | — |
| `0x06` | AUTH_FAIL | S→C | `código(1) ‖ mensagem genérica` |
| `0x01…0x20` | tipos do TP3 | | HELLO, HELLO_REPLY, controle e E2E (inalterados) |

Fluxo: `TCP → TLS 1.3 → AUTH_CHALLENGE → (login no navegador) → AUTH → AUTH_OK → HELLO do TP3 …`

**Por que o nonce vem do servidor (e não do cliente):** o Google coloca no ID Token o `nonce` pedido na
autorização. Como o servidor exige que ele seja o desafio *desta* conexão, o token só vale para ela: se
alguém roubar um ID Token, não consegue reapresentá-lo em outra conexão (`tests/test_auth_integration.py::
test_token_replay_on_another_connection_is_refused`). Sem isso, o ID Token seria um bearer token reutilizável.

## 3. Validação do ID Token (`common/oidc.py`, `IdTokenVerifier.verify`, L158–250)

| # | Checagem | Linhas | Ataque que impede |
|---|---|---|---|
| 1 | formato (3 partes, ≤ 4096 B) | 159 | lixo / DoS por tamanho |
| 2 | `alg == RS256` e `kid` presente | 164 | `alg: none` e confusão RS256/HS256 |
| 3 | chave pública do Google pelo `kid` (JWKS com cache e TTL) | 175 | chave arbitrária fornecida pelo atacante |
| 4 | assinatura RS256 | 178 | token forjado ou alterado |
| 5 | `iss` ∈ {`accounts.google.com`, `https://accounts.google.com`} | 193 | emissor falso |
| 6 | `aud` == `client_id` da aplicação (`azp` se `aud` for lista) | 197 | token emitido para **outro** app |
| 7 | `exp` não vencido (tolerância de 60 s) | 208 | token expirado |
| 8 | `iat` presente, não futuro e com idade ≤ 10 min | 215 | token antigo / relógio adulterado |
| 9 | `nonce` == desafio da conexão (comparação em tempo constante) | 224 | **replay** de token roubado |
| 10 | `sub` presente | 229 | identidade sem identificador |
| 11 | `email` presente e `email_verified == true` | 234 | e-mail não confirmado pelo Google |

Cada checagem tem pelo menos um teste que a derruba (`tests/test_oidc_verify.py`, 43 testes). As chaves do
JWKS são baixadas por `https` (loopback é a única exceção, para os testes), ficam em cache e só são
recarregadas se o `kid` for desconhecido e passado o intervalo mínimo — um atacante que varia o `kid` não
consegue causar uma enxurrada de downloads. Falha de rede ao atualizar mantém o cache anterior.

O servidor **nunca registra o ID Token em log** (e o filtro de logs redige qualquer JWT que escape).
A mensagem enviada ao cliente é genérica (`token de identidade inválido`); o motivo exato vai só para o log.

## 4. Política de autorização (`AuthPolicy`, `common/oidc.py` L252–)

| Flag do servidor | Efeito |
|---|---|
| `--allowed-domains ufc.br,alu.ufc.br` | só e-mails desses domínios (comparação **exata** do domínio; `evil-ufc.br` não passa) |
| `--allowed-emails a@x.com,b@y.com` | lista de e-mails específicos |
| `--blocked-emails mau@ufc.br` | bloqueio explícito (vale sempre) |
| `--max-per-user N` | conexões simultâneas por usuário (padrão 5; a vaga é reservada **antes** de qualquer `await`) |
| `--max-token-age S` | idade máxima do token em segundos (padrão 600) |

## 5. Estruturas de dados

**Servidor** — `sessions: dict[client_id → Session]` ganhou dois campos: `google_sub` e `email`
(`server.py` L62–63), preenchidos a partir do token **validado**. Além disso, `_user_conns: dict[google_sub →
int]` (L136) controla o limite por usuário. O servidor guarda só `sub` e `email`; **o token é descartado**.

**Cliente** — `SecureClient.auth = {"id_token", "email", "google_sub"}` (`client.py` L109) e
`tls_info` (versão e suíte negociadas).

## 6. Testes e mapa da rubrica

| Rubrica | Onde está | Testes |
|---|---|---|
| **TLS 1.3 com Let's Encrypt (25%)** | `common/tls_utils.py`; `server.py` L153; `client.py` L155–167 | `tests/test_tls.py` (11): TLS 1.3 + suíte AEAD; TLS 1.2 recusado; hostname errado, AC não confiável e certificado vencido rejeitados; cliente sem TLS recusado; **TLS esconde os metadados que o TP3 expunha** |
| **OIDC / ID Token (35%)** | `common/oidc.py`, `common/oidc_client.py` | `test_oidc_verify.py` (43), `test_google_login.py` (12: PKCE/RFC 7636, state, nonce), `test_policy.py` (8) |
| **Integração com o TP3 (25%)** | `server._authenticate` (L230), `client._authenticate` (L178), `Session` | `test_auth_integration.py` (25) + os 70 testes do TP3, que continuam passando |
| **Demonstração (15%)** | `demo_tp4.py`, `docs/ROTEIRO_APRESENTACAO_TP4.md` | 21 verificações |

Além dos testes, apliquei **testes de mutação**: removi de propósito, uma por vez, 19 proteções (nonce, aud,
iss, exp, iat, assinatura, `alg`, `email_verified`, bloqueio, limite por usuário, TLS ≥ 1.3, `check_hostname`,
`state`, PKCE, nonce no cliente, redação de JWT, exigência de AUTH...) e a suíte falhou em **todas**.

## 7. Decisões e limitações (para a apresentação)

- **Fluxo PKCE com redirecionamento em loopback** (`http://127.0.0.1:<porta>/callback`), recomendado para
  aplicativos de computador. O `client_secret` de clientes "Desktop" do Google não é realmente sigiloso, mas
  mesmo assim não vai para o git (`.gitignore`) nem para os logs.
- **A autenticação acontece na conexão.** Uma sessão aberta continua válida depois que o ID Token expira
  (o enunciado pede validar `exp` na entrada). Para encerrar sessões longas seria preciso reautenticar.
- **O TP3 continua com a mesma limitação:** o servidor distribui as chaves públicas dos clientes, então um servidor
  *malicioso* poderia trocá-las; a defesa continua sendo comparar fingerprints (`/fp`, `/peers`). O login Google
  resolve outro problema: *quem* pode usar o servidor.
- **Não há revogação de ID Token** (o Google não oferece para ID Tokens); o limite é o `exp` e a idade máxima.
- **Suíte TLS 1.3:** a biblioteca `ssl` do Python não permite escolhê-la. Todas as suítes do TLS 1.3 são AEAD
  (AES-GCM ou ChaCha20); a negociada aparece no cliente e no log do servidor.
- **Domínio e e-mail:** a política usa o e-mail **verificado** pelo Google, nunca um campo enviado pelo cliente.
- O servidor registra o **e-mail** na entrada/saída (auditoria) — é dado pessoal; nunca registra token, `client_secret`
  nem `code_verifier`.

## 8. Estrutura

```
server.py            servidor (TLS, desafio/AUTH, política, handshake e relay do TP3)
client.py            SecureClient (TLS + login + TP3) e CLI
common/
  oidc.py            IdTokenVerifier, JwksCache, AuthPolicy        ← TP4
  oidc_client.py     GoogleLogin (PKCE, loopback), load_oauth_file ← TP4
  tls_utils.py       contextos TLS 1.3 de servidor e cliente        ← TP4
  devca.py           AC de desenvolvimento (testes/ensaio)          ← TP4
  protocol.py, framing.py, crypto.py, channel.py, certs.py, log_utils.py   (TP3, com acréscimos)
tools/               gen_cert.py (RSA do TP3), gen_dev_tls.py, framing_attack.py (fala sem TLS: use o servidor com --no-tls --no-auth)
tests/               169 testes; fake_google.py = Google simulado (JWKS, tokens, /auth, /token com PKCE)
demo.py              demo do TP3        demo_tp4.py   demo do TP4
docs/                GUIA_LETSENCRYPT_E_GOOGLE.md · ROTEIRO_APRESENTACAO_TP4.md · README_TP3.md · ROTEIRO_..._TP3.md
```
