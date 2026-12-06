# Guia: Let's Encrypt (TLS) e Google Cloud (login) para o TP4

Estas duas configurações **só você pode fazer** (dependem de um domínio e da sua conta Google). Comece
cedo: a emissão do certificado e a aprovação do app podem levar um tempo. Enquanto isso, trabalhe com
`python demo_tp4.py` e com `tools/gen_dev_tls.py` (AC de desenvolvimento).

---

## Parte A: certificado TLS do Let's Encrypt

### A.1 O que o Let's Encrypt exige
- Um **nome de domínio** (ex.: `msg.seudominio.com.br`). **Não emite para IP nem para `localhost`.**
- O nome precisa **apontar para a máquina do servidor** (registro DNS tipo A com o IP público dela).
- Para provar que o domínio é seu, o `certbot` usa um desafio. O mais simples (HTTP-01) precisa que a
  **porta 80** da máquina esteja acessível pela internet **durante a emissão**.

### A.2 Onde rodar o servidor (escolha uma)
| Opção | Quando usar |
|---|---|
| **VPS / nuvem** (qualquer provedor com IP público) | a mais simples: tem IP público e você libera as portas no painel |
| Máquina em casa/laboratório com IP público e redirecionamento de portas | funciona se você controla o roteador (portas 80 e 8443) |
| Rede sem IP público (NAT/CGNAT da universidade ou operadora) | use o desafio **DNS-01** (`--manual --preferred-challenges dns`), que não precisa da porta 80 |

Domínio: um domínio próprio, ou um serviço gratuito de DNS dinâmico (ex.: DuckDNS) que crie um subdomínio
apontando para o seu IP. Confira se o provedor permite TXT/porta 80 conforme o desafio que for usar.

### A.3 Emitir o certificado (Linux, ex.: Ubuntu)
```bash
sudo apt update && sudo apt install -y certbot
sudo certbot certonly --standalone -d msg.seudominio.com.br      # precisa da porta 80 livre e acessível
```
Resultado (guarde estes caminhos):
```
/etc/letsencrypt/live/msg.seudominio.com.br/fullchain.pem    ← --tls-cert
/etc/letsencrypt/live/msg.seudominio.com.br/privkey.pem      ← --tls-key
```
Sem porta 80 acessível, use o DNS-01: `sudo certbot certonly --manual --preferred-challenges dns -d msg.seudominio.com.br`
e crie o registro TXT `_acme-challenge` que o certbot pedir.

No Windows, o caminho mais tranquilo é emitir o certificado em uma VPS/WSL (Linux) e rodar o servidor lá.

### A.4 Permissão dos arquivos
`privkey.pem` só é legível pelo root. Duas formas:
```bash
sudo python3 server.py ...                                  # (a) rodar o servidor como root (simples para a demo)
sudo cp /etc/letsencrypt/live/msg.../{fullchain,privkey}.pem certs/ && sudo chown $USER certs/*.pem   # (b) copiar
```
Em (b) lembre que o certificado vale ~90 dias e a cópia não se renova sozinha. **Nunca** versione `privkey.pem`
(o `.gitignore` já ignora `certs/*.pem`).

### A.5 Liberar as portas
- **80/tcp** só durante a emissão/renovação (HTTP-01).
- **8443/tcp** (ou a porta que usar com `--port`) para os clientes. Verifique o firewall do sistema e o do provedor.

### A.6 Conferir que o certificado está certo
```bash
openssl s_client -connect msg.seudominio.com.br:8443 -servername msg.seudominio.com.br -tls1_3 </dev/null 2>/dev/null \
  | grep -aE "Protocol|Cipher|Verify return code|subject=|issuer="
```
Você deve ver `TLSv1.3`, uma suíte `TLS_AES_...GCM...`, `Verify return code: 0 (ok)` e o emissor Let's Encrypt
(`-a` evita o aviso "binary file matches"). Tire um **print** disso para a apresentação. Para provar que o TLS 1.2 é
recusado: `openssl s_client -connect ...:8443 -tls1_2` deve falhar (aparece `no peer certificate available`).

### A.7 No cliente
Use sempre o **nome** do servidor: `python client.py --host msg.seudominio.com.br ...`. Com o IP, a validação do hostname
falha de propósito. **Não use `--cafile`** com o Let's Encrypt: o Python já confia nele pelo repositório do sistema.
Se aparecer `unable to get local issuer certificate` no macOS com Python da python.org, rode o
"Install Certificates.command" da instalação do Python.

---

## Parte B: login Google (OAuth 2.0 / OIDC)

> A interface do Google Cloud muda de nome com frequência (hoje aparece como "Google Auth Platform":
> Branding, Público-alvo/Audience e Clientes). Os conceitos abaixo se mantêm; procure pelos equivalentes.

### B.1 Criar o projeto
1. Entre em <https://console.cloud.google.com/> com a sua conta e **crie um projeto** (ex.: `tp4-mensageria`).

### B.2 Tela de consentimento OAuth
2. Abra **APIs e serviços → Tela de permissão OAuth** (ou **Google Auth Platform**).
3. Tipo de usuário: **Externo**. Preencha nome do app, e-mail de suporte e e-mail do desenvolvedor.
4. **Escopos:** `openid`, `.../auth/userinfo.email` e `.../auth/userinfo.profile` (são os escopos básicos; não exigem verificação do Google).
5. Deixe o app em **modo "Em teste" (Testing)** e, em **Usuários de teste**, **adicione os e-mails** que vão logar
   (os seus, do seu colega e, se quiser, o do professor).

> No modo Teste, **só os usuários da lista conseguem entrar**; os outros veem "acesso bloqueado". Isso ajuda a
> mostrar "usuário não autenticado é rejeitado" — mas a política do **servidor** (`--allowed-domains`, etc.) é a
> sua linha de defesa real e deve ser demonstrada também.
> O navegador pode mostrar o aviso "O Google não verificou este app": clique em **Avançado → continuar**.

### B.3 Criar a credencial
6. **Credenciais → Criar credenciais → ID do cliente OAuth**.
7. Tipo de aplicativo: **App para computador (Desktop app)**. Dê um nome e crie.
8. Clique em **Fazer download do JSON** → arquivo `client_secret_XXXX.json`.

Esse JSON é o que o cliente lê com `--oauth-file`. Guarde-o **fora do git** (`.gitignore` já ignora `client_secret*.json`).
O **servidor** precisa apenas do `client_id` (termina em `.apps.googleusercontent.com`):
`--oidc-client-id XXXX.apps.googleusercontent.com`  (ou a variável `GOOGLE_CLIENT_ID`).

### B.4 Primeiro teste real
```bash
# servidor
python server.py --host 0.0.0.0 --port 8443 --tls-cert certs/fullchain.pem --tls-key certs/privkey.pem \
    --oidc-client-id XXXX.apps.googleusercontent.com --allowed-domains gmail.com
# cliente (máquina com navegador)
python client.py --host msg.seudominio.com.br --port 8443 --cert certs/server.crt --oauth-file client_secret_XXXX.json
```
(`certs/server.crt` e `certs/server.key` são o par RSA do **TP3**: `python tools/gen_cert.py`; copie só o `.crt` para os clientes.)

### B.5 Problemas comuns
| Mensagem / sintoma | Causa e solução |
|---|---|
| `redirect_uri_mismatch` | a credencial não é do tipo **Desktop app** (clientes "Web" exigem URIs fixas) |
| `access_denied` / "acesso bloqueado" | o e-mail não está em **Usuários de teste** |
| `invalid_client` / `invalid_grant` ao trocar o code | `client_id`/`client_secret` do JSON errados ou de outro projeto |
| servidor recusa com "token de identidade inválido" | o servidor foi iniciado com um `--oidc-client-id` diferente do usado pelo cliente (`aud` não confere) |
| "token expirado" logo após o login | relógio da máquina do servidor ou do cliente errado: sincronize (NTP) |
| o navegador não abre | copie a URL que o cliente imprime e abra manualmente |
| `usuário não autorizado neste servidor` | a política do servidor (`--allowed-domains`, `--blocked-emails`) barrou o e-mail |

---

## Parte C: checklist antes da apresentação
- [ ] `openssl s_client ... -tls1_3` mostra `Verify return code: 0 (ok)` (print guardado)
- [ ] `python client.py ...` mostra `Canal seguro: TLSv1.3 / ...` e `Autenticado no Google como: ...`
- [ ] dois e-mails de teste conseguem logar; um terceiro (fora da lista/domínio) é recusado
- [ ] `python demo_tp4.py` e `pytest -q` passam na máquina da apresentação (Plano B, sem internet)
- [ ] certificado do Let's Encrypt dentro da validade (`sudo certbot certificates`)
- [ ] `client_secret*.json`, `privkey.pem` e `certs/server.key` **fora** do repositório
