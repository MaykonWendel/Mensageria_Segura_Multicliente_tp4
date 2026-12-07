# TP4 — Mensageria Segura com TLS 1.3 e Login Google (OAuth 2.0 / OIDC)

Disciplina: Segurança da Informação — UFC Campus Quixadá
Autor: [@MaykonWendel](https://github.com/MaykonWendel)

Extensão do TP3 (mensageria E2E multicliente com ECDHE + RSA-PSS + HKDF + AES-128-GCM). O protocolo E2E **não muda**.
O TP4 acrescenta duas camadas por fora dele: **TLS 1.3** no transporte e **autenticação de usuários via Google (OIDC)**.

---

## 1. Visão geral

```
┌──────────────────────── TLS 1.3 (certificado Let's Encrypt) ────────────────────────┐
│  1. servidor envia um nonce de desafio                                              │
│  2. cliente faz login no Google (Authorization Code + PKCE) usando esse nonce       │
│  3. cliente envia o ID Token; o servidor VALIDA (assinatura, iss, aud, exp, ...)    │
│  ┌──────────────── handshake do TP3 + mensagens E2E (inalterados) ───────────────┐  │
│  │  HELLO → ECDHE + RSA-PSS → HKDF → AES-128-GCM (nonce, seq_no, anti-replay)    │  │
│  └───────────────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

| Camada | O que garante |
|---|---|
| **TLS 1.3** | Confidencialidade e integridade do transporte. O servidor é autenticado pela cadeia do Let's Encrypt **e** pelo hostname. Metadados do TP3 (`client_id`, chave pública efêmera, tamanhos, tipos de frame) deixam de ser visíveis na rede. |
| **OIDC (Google)** | Quem se conecta é um usuário Google real e verificado. O servidor guarda `google_sub` e `email` em cada sessão e aplica uma política de autorização. |
| **E2E (TP3)** | Só o destinatário decifra. O servidor continua sendo apenas um relay de bytes cifrados. |

### Requisitos do enunciado e onde são atendidos

| Requisito | Atendimento |
|---|---|
| TLS 1.3 obrigatório | `common/tls_utils.py` fixa `minimum_version = TLSv1_3` no servidor e no cliente |
| Certificado X.509 do Let's Encrypt | Emitido para o domínio do servidor (seção 5) |
| Verificação de hostname e cadeia da AC | O cliente usa `ssl.create_default_context()` (`CERT_REQUIRED` + `check_hostname`) |
| Cipher suite AES-GCM | Negociado: `TLS_AES_256_GCM_SHA384` |
| Authorization Code + PKCE | `common/oidc_client.py` (PKCE S256, `state`, `nonce`) |
| Escopos `openid email profile` | `common/oidc_client.py` |
| Validação completa do ID Token com JWKS | `common/oidc.py` (seção 7) |
| `iss`, `aud`, `exp`, `iat`, `nonce`, `email_verified` | `common/oidc.py` (seção 7) |
| `sessions` com `google_sub` e `email` | `server.py` (seção 9) |
| Cliente com `auth = {id_token, email, google_sub}` | `client.py` (seção 9) |
| E2E do TP3 intacto | X25519, HKDF-SHA256, AES-128-GCM, nonce = IV_base ‖ seq_no |

---

## 2. Estrutura do projeto

```
server.py            servidor (TLS, desafio/AUTH, política de autorização, handshake e relay do TP3)
client.py            SecureClient (TLS + login Google + TP3) e CLI
common/
  oidc.py            IdTokenVerifier, JwksCache, AuthPolicy                 (TP4)
  oidc_client.py     GoogleLogin (PKCE, loopback), load_oauth_file          (TP4)
  tls_utils.py       contextos TLS 1.3 de servidor e cliente                (TP4)
  devca.py           AC de desenvolvimento (testes e ensaio local)          (TP4)
  protocol.py, framing.py, crypto.py, channel.py, certs.py, log_utils.py    (TP3, com acréscimos)
tools/
  gen_cert.py        par RSA do TP3 (certs/server.key e certs/server.crt)
  gen_dev_tls.py     AC e certificado TLS de desenvolvimento para "localhost"
  framing_attack.py  fala com o servidor sem TLS (use o servidor com --no-tls --no-auth)
tests/               suíte pytest; fake_google.py simula o Google (JWKS, tokens, /auth, /token com PKCE)
demo.py              demonstração do TP3
demo_tp4.py          demonstração do TP4 (verificações do enunciado)
docs/                GUIA_LETSENCRYPT_E_GOOGLE.md · ROTEIRO_APRESENTACAO_TP4.md · README_TP3.md
```

---

## 3. Instalação (Windows / PowerShell)

Requisitos: Python 3.10 ou superior.

```powershell
cd caminho\para\tp4_mensageria_segura
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Se o PowerShell bloquear a ativação do ambiente, rode uma vez:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Em Linux/macOS: `python3 -m venv .venv && source .venv/bin/activate`.

---

## 4. Teste rápido, sem internet

Usa um Google simulado e uma AC de desenvolvimento. É o "Plano B" caso a rede falhe na apresentação.

```powershell
python demo_tp4.py        # termina com: Resumo: 21/21 verificações passaram.
python -m pytest -q       # suíte completa
```

A saída do `demo_tp4.py` tem seis seções:

| # | Seção | O que prova |
|---|---|---|
| 1 | TLS 1.3 | TLS 1.3 com cifra AEAD; TLS 1.2, hostname errado, AC desconhecida e cliente sem TLS são recusados |
| 2 | Login Google (OIDC) | Servidor valida o ID Token e guarda a identidade em `sessions`; cliente guarda `auth` |
| 3 | Usuário não autenticado | Pular o login, token de outro app, expirado, assinatura falsa, e-mail não verificado, emissor falso e replay são recusados |
| 4 | E2E do TP3 dentro do TLS | O destinatário decifra; o servidor só repassa bytes cifrados |
| 5 | Política de autorização | Domínio permitido entra; domínio fora, e-mail bloqueado e excesso de conexões são recusados |
| 6 | Metadados na rede | Com TLS, um espião não vê `client_id` nem a chave pública efêmera |

> **Nota (Python 3.13):** o Python 3.13 ativa a verificação X.509 estrita, que exige a extensão
> *Authority Key Identifier* nos certificados. O `common/devca.py` foi ajustado para emiti-la
> (e o *Subject Key Identifier*). Sem isso, o demo falhava com `Missing Authority Key Identifier`.

---

## 5. Execução real (Let's Encrypt + Google)

Esta é a execução que vale na apresentação. O guia detalhado está em
[`docs/GUIA_LETSENCRYPT_E_GOOGLE.md`](docs/GUIA_LETSENCRYPT_E_GOOGLE.md). Abaixo, o caminho usado
neste projeto: tudo na máquina local, sem VPS.

### 5.1 Domínio gratuito (DuckDNS)

1. Em <https://www.duckdns.org>, crie um subdomínio, por exemplo `SEU_SUBDOMINIO.duckdns.org`.
2. Aponte-o para o próprio computador (`127.0.0.1`):
   `https://www.duckdns.org/update?domains=SEU_SUBDOMINIO&token=SEU_TOKEN&ip=127.0.0.1` (deve responder `OK`).

O Let's Encrypt valida a posse do domínio pelo desafio **DNS-01** (registro TXT), que não exige porta aberta
na internet. Por isso o domínio pode apontar para `127.0.0.1` e o certificado continua sendo um Let's Encrypt real.

### 5.2 Certificado Let's Encrypt (WSL)

O `certbot` roda em Linux; no Windows, use o WSL (`wsl --install` em um PowerShell como administrador).
No Ubuntu:

```bash
sudo apt update && sudo apt install -y certbot
sudo certbot certonly --manual --preferred-challenges dns -d SEU_SUBDOMINIO.duckdns.org
```

O `certbot` mostra um valor para o registro `_acme-challenge`. **Antes de apertar Enter**, publique-o:

```
https://www.duckdns.org/update?domains=SEU_SUBDOMINIO&token=SEU_TOKEN&txt=VALOR_DO_CERTBOT&verbose=true
```

Confirme a propagação (PowerShell) e só então aperte Enter:

```powershell
nslookup -type=TXT _acme-challenge.SEU_SUBDOMINIO.duckdns.org 8.8.8.8
```

Copie os arquivos para a pasta `certs/` do projeto (o `-L` segue os atalhos do `certbot`):

```bash
DEST=/mnt/c/CAMINHO/DO/PROJETO/certs
sudo cp -L /etc/letsencrypt/live/SEU_SUBDOMINIO.duckdns.org/fullchain.pem $DEST/
sudo cp -L /etc/letsencrypt/live/SEU_SUBDOMINIO.duckdns.org/privkey.pem $DEST/
```

O certificado vale cerca de 90 dias; confira com `sudo certbot certificates`. A renovação manual é refeita
com o mesmo comando.

### 5.3 Credenciais do Google

1. No [Google Cloud Console](https://console.cloud.google.com/), crie um projeto.
2. Configure a tela de consentimento OAuth (tipo **Externo**, modo **Em teste**) e adicione os e-mails que vão
   logar em **Usuários de teste**.
3. Crie um **ID do cliente OAuth** do tipo **App para computador (Desktop app)** e baixe o JSON.
4. O **servidor** precisa só do `client_id` (termina em `.apps.googleusercontent.com`); o **cliente** lê o JSON
   com `--oauth-file`.

### 5.4 Subir servidor e clientes

```powershell
# par RSA do TP3 (uma vez)
python tools/gen_cert.py

# Terminal 1 — servidor
$CID = "SEU_ID.apps.googleusercontent.com"
python server.py --tls-cert certs/fullchain.pem --tls-key certs/privkey.pem `
    --oidc-client-id $CID --allowed-domains gmail.com

# Terminais 2 e 3 — um cliente por usuário (use o NOME do servidor, nunca o IP; sem --cafile)
python client.py --host SEU_SUBDOMINIO.duckdns.org --cert certs/server.crt `
    --oauth-file credentials/client_secret.json
```

O cliente abre o navegador para o login Google e depois mostra `Canal seguro: TLSv1.3 / ...` e
`Autenticado no Google como: voce@...`. Os comandos de chat são os do TP3 (`/help`, `/peers`, `/msg`, `/all`,
`/fp`, `/refresh`, `/quit`).

---

## 6. Protocolo

Depois do TLS, **o servidor fala primeiro**:

| Tipo | Nome | Sentido | Conteúdo |
|---|---|---|---|
| `0x03` | AUTH_CHALLENGE | S→C | nonce aleatório (43 caracteres) |
| `0x04` | AUTH | C→S | ID Token (JWT, até 4096 bytes) |
| `0x05` | AUTH_OK | S→C | — |
| `0x06` | AUTH_FAIL | S→C | `código(1) ‖ mensagem genérica` |
| `0x01…0x20` | tipos do TP3 | | HELLO, HELLO_REPLY, controle e E2E (inalterados) |

Fluxo: `TCP → TLS 1.3 → AUTH_CHALLENGE → (login no navegador) → AUTH → AUTH_OK → HELLO do TP3 …`

**Por que o nonce vem do servidor:** o Google coloca no ID Token o `nonce` informado na autorização. Como o servidor
exige que ele seja o desafio *daquela* conexão, o token só vale para ela. Se alguém roubar um ID Token, não consegue
reapresentá-lo em outra conexão. Sem isso, o ID Token seria um token reutilizável por quem o interceptasse.

> Observação: o enunciado descreve o cliente enviando o ID Token logo após o TLS. Este projeto acrescenta o passo
> `AUTH_CHALLENGE` antes, o que é compatível com o fluxo e fecha a brecha de replay.

---

## 7. Validação do ID Token (`common/oidc.py`)

| # | Checagem | Ataque que impede |
|---|---|---|
| 1 | Formato (3 partes, até 4096 bytes) | Lixo e DoS por tamanho |
| 2 | `alg == RS256` e `kid` presente | `alg: none` e confusão RS256/HS256 |
| 3 | Chave pública do Google pelo `kid` (JWKS com cache e TTL) | Chave arbitrária fornecida pelo atacante |
| 4 | Assinatura RS256 | Token forjado ou alterado |
| 5 | `iss` ∈ {`accounts.google.com`, `https://accounts.google.com`} | Emissor falso |
| 6 | `aud` == `client_id` da aplicação (`azp` se `aud` for lista) | Token emitido para **outro** aplicativo |
| 7 | `exp` não vencido (tolerância de 60 s) | Token expirado |
| 8 | `iat` presente, não futuro e com idade máxima de 10 min | Token antigo ou relógio adulterado |
| 9 | `nonce` == desafio da conexão (comparação em tempo constante) | **Replay** de token roubado |
| 10 | `sub` presente | Identidade sem identificador |
| 11 | `email` presente e `email_verified == true` | E-mail não confirmado pelo Google |

As chaves do JWKS são baixadas por `https`, ficam em cache e só são recarregadas se o `kid` for desconhecido e
passado um intervalo mínimo; assim, um atacante que varia o `kid` não provoca uma enxurrada de downloads.

O servidor **nunca registra o ID Token em log** (o filtro de logs redige qualquer JWT que escape). A mensagem
enviada ao cliente é genérica (`token de identidade inválido`); o motivo exato vai só para o log do servidor.

---

## 8. Política de autorização

| Opção do servidor | Efeito |
|---|---|
| `--allowed-domains ufc.br,alu.ufc.br` | Só e-mails desses domínios (comparação **exata** do domínio; `evil-ufc.br` não passa) |
| `--allowed-emails a@x.com,b@y.com` | Lista de e-mails específicos |
| `--blocked-emails mau@ufc.br` | Bloqueio explícito (vale sempre) |
| `--max-per-user N` | Conexões simultâneas por usuário (padrão 5; a vaga é reservada antes de qualquer `await`) |
| `--max-token-age S` | Idade máxima do token em segundos (padrão 600) |

A política usa o e-mail **verificado** pelo Google, nunca um campo enviado pelo cliente.

---

## 9. Estruturas de dados

**Servidor** — `sessions: dict[client_id → Session]` ganhou os campos `google_sub` e `email`, preenchidos a partir do
token **validado**. Além disso, `_user_conns: dict[google_sub → int]` controla o limite por usuário. O servidor
guarda só `sub` e `email`; o token é descartado.

**Cliente** — `SecureClient.auth = {"id_token", "email", "google_sub"}` e `tls_info` (versão e suíte negociadas).

---

## 10. Demonstrações para a apresentação

Em cada uma, pare o servidor com `Ctrl+C` e suba-o de novo com a opção indicada.

### 10.1 O servidor não consegue decifrar

```powershell
python server.py --tls-cert certs/fullchain.pem --tls-key certs/privkey.pem `
    --oidc-client-id $CID --allowed-domains gmail.com --show-ciphertext
```

Logue dois clientes (contas Google diferentes) e troque uma mensagem. O terminal do servidor mostra apenas
`ciphertext repassado (início): ...` e `relay ... (N bytes)`, sem o texto da mensagem.

### 10.2 Usuário não autorizado é rejeitado

```powershell
python server.py --tls-cert certs/fullchain.pem --tls-key certs/privkey.pem `
    --oidc-client-id $CID --allowed-domains gmail.com --blocked-emails alguem@gmail.com
```

Ao logar com o e-mail bloqueado, o cliente mostra
`[ERRO] autenticação recusada pelo servidor: usuário não autorizado neste servidor`.
Contas fora de **Usuários de teste** são barradas pelo próprio Google.

### 10.3 TLS protege os metadados

```powershell
python demo_tp4.py
```

A seção 6 da saída mostra que, com TLS, um espião na rede não vê o `client_id` nem a chave pública efêmera.

---

## 11. Resultados observados

| Verificação | Resultado |
|---|---|
| Versão e suíte negociadas (contexto padrão do Python, sem `--cafile`) | `TLSv1.3` / `TLS_AES_256_GCM_SHA384` |
| Emissor do certificado | Let's Encrypt |
| Conexão forçada a TLS 1.2 | Recusada: `SSLEOFError: UNEXPECTED_EOF_WHILE_READING` (o servidor encerra o handshake) |
| Validade do certificado | `sudo certbot certificates` (cerca de 90 dias) |
| Login Google real com dois usuários | Autenticados; mensagens E2E trocadas |
| Servidor com `--show-ciphertext` | Mostra só bytes cifrados repassados |
| Usuário bloqueado | `usuário não autorizado neste servidor` |
| `python demo_tp4.py` | Todas as verificações passaram |
| `python -m pytest -q` | Suíte completa passou |

---

## 12. Decisões e limitações

- **PKCE com redirecionamento em loopback** (`http://127.0.0.1:<porta>/callback`), recomendado para aplicativos de
  computador. O `client_secret` de clientes "Desktop" do Google não é realmente sigiloso, mas mesmo assim não vai
  para o git nem para os logs.
- **A autenticação acontece na conexão.** Uma sessão aberta continua válida depois que o ID Token expira (o
  enunciado pede validar `exp` na entrada). Encerrar sessões longas exigiria reautenticar.
- **Não há revogação de ID Token** (o Google não oferece para ID Tokens); o limite é o `exp` e a idade máxima.
- **Suíte TLS 1.3:** a biblioteca `ssl` do Python não permite escolhê-la. Todas as suítes do TLS 1.3 são AEAD
  (AES-GCM ou ChaCha20); a negociada aparece no cliente e no log do servidor.
- **Limitação herdada do TP3:** o servidor distribui as chaves públicas dos clientes, então um servidor
  *malicioso* poderia trocá-las. A defesa continua sendo comparar fingerprints (`/fp`, `/peers`). O login Google
  resolve outro problema: *quem* pode usar o servidor.
- **Domínio apontando para `127.0.0.1`:** serve para a demonstração local. Para clientes em outras máquinas, o
  servidor precisaria de IP público (por exemplo, uma VPS) e o domínio apontando para ele.
- O servidor registra o **e-mail** na entrada e na saída (auditoria), que é dado pessoal. Nunca registra token,
  `client_secret` nem `code_verifier`.

---

## 13. Segurança do repositório

Nunca versione:

- `certs/privkey.pem`, `certs/server.key`, `certs/dev-*.key` e qualquer `.pem` ou `.key`;
- `client_secret*.json` (credenciais do Google);
- `.env` e o token do DuckDNS.

O `.gitignore` já bloqueia esses arquivos. Antes de cada commit, confira:

```powershell
git status
git check-ignore -v credentials/client_secret.json certs/privkey.pem certs/server.key
```

O segundo comando deve listar os três como ignorados. Se algum segredo for enviado por engano, apagá-lo e subir de
novo não basta (ele permanece no histórico): revogue a credencial e gere uma nova.
