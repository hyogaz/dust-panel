# Dust Panel — Hyoga OSINT Dashboard

Dashboard público com login de OSINT autorizado, com tema Hyoga em azul escuro/claro:

- **Frontend:** Next.js 14, Tailwind CSS, Leaflet e React Flow
- **Backend:** FastAPI com login JWT
- **Workers:** CLIs OSINT executadas fora do processo da API
- **Persistência/cache:** SQLite em volume Docker compartilhado entre API e workers
- **Deploy:** Docker Compose em máquina/VPS privada

> Este projeto é para investigar ativos próprios ou alvos com autorização explícita. Não use para perseguir pessoas, coletar credenciais vazadas, acessar contas de terceiros ou escanear infraestrutura sem permissão.

## Arquitetura

```text
Navegador
   |
   | http://127.0.0.1:3000
   v
web (Next.js) ----> api (FastAPI :8000) ----> SQLite (/data/osint.db)
                         ^                         ^
                         |                         |
                         +------ workers ----------+
                                  |
                                  +-- Maigret, Sherlock, Holehe,
                                      theHarvester, Subfinder, Assetfinder,
                                      Amass, gau, Photon, Nuclei, httpx,
                                      TruffleHog, SpiderFoot, ExifTool
                                      e APIs externas opcionais
```

Serviços do `docker-compose.yml`:

| Serviço | Função | Porta no host |
|---|---|---|
| `web` | Interface Next.js | `127.0.0.1:3000` por padrão |
| `api` | FastAPI, autenticação JWT, scans, mapa e graph | `127.0.0.1:8000` por padrão |
| `workers` | Execução das CLIs e módulos assíncronos | nenhuma |

Os volumes nomeados são:

- `hyoga-osint-data`: banco SQLite e cache compartilhados por `api` e `workers`
- `hyoga-osint-worker-home`: cache/configuração das ferramentas dos workers

## Rodar no GitHub Codespaces

O repositório público guarda o código, roda GitHub Actions e publica imagens no GHCR. Para executar o painel dentro do próprio GitHub, use **GitHub Codespaces**: ele cria uma máquina Linux ligada ao repositório, com Docker-in-Docker configurado em `.devcontainer/devcontainer.json` e as portas `3000`/`8000` encaminhadas como **Public**. Qualquer pessoa com o link vê a tela de login, mas só quem tem usuário e senha entra.

**GitHub Pages não executa este projeto.** Pages hospeda arquivos estáticos; ele não mantém FastAPI, workers, SQLite nem processos de scan rodando. GitHub Actions também não é um servidor permanente: os workflows aqui servem para testes/build e publicação de imagens.

Codespaces não é um servidor 24/7: ele consome a cota mensal da conta, pode parar por inatividade e precisa ser retomado para voltar a responder. Para uso contínuo, uma máquina/VPS privada com Tailscale/VPN continua sendo a opção mais estável. Veja [Deploy privado](#deploy-privado).

### Subir no Codespaces

1. Abra o repositório no GitHub.
2. Clique em **Code → Codespaces → Create codespace on main**.
3. No terminal do Codespace, rode:

```bash
./scripts/start-codespace.sh
```

O script pede a senha sem exibi-la, salva somente o hash no `.env` local do Codespace (`chmod 600`), gera o `JWT_SECRET`, calcula as URLs privadas das portas `3000`/`8000`, ajusta CORS e sobe `web`, `api` e `workers` com Docker Compose.

4. Na aba **PORTS**, confirme que `3000` e `8000` estão como **Public**. O painel continua protegido por login; use uma senha forte de pelo menos 16 caracteres.
5. Abra a URL da porta `3000` e faça login.

As chaves de API podem ser adicionadas depois no `.env` do Codespace ou como Codespaces secrets do repositório. Nunca commite o `.env`.

## Setup local

Pré-requisitos:

- Git
- Docker Engine ou Docker Desktop
- Docker Compose v2 (`docker compose`)

Clone o repositório e entre na pasta:

```bash
git clone git@github.com:hyogaz/dust-panel.git
cd dust-panel
```

Crie o arquivo local de segredos:

```bash
cp .env.example .env
chmod 600 .env
```

### 1. Defina usuário, hash da senha e segredo JWT

Edite o `.env` localmente. Não commite esse arquivo e não cole senha, hash, JWT secret ou chaves de API em chat, issue ou log.

Gere o hash da senha:

```bash
python3 backend/scripts/hash_password.py
```

Cole somente o hash gerado em `APP_PASSWORD_HASH`. Use uma senha longa, única e diferente das suas outras contas.

Gere um segredo JWT aleatório:

```bash
openssl rand -hex 32
```

Cole o resultado em `JWT_SECRET`. Se esse segredo vazar ou for trocado, tokens antigos deixam de ser aceitos e será necessário fazer login novamente.

Exemplo de estrutura, apenas com placeholders:

```dotenv
APP_USERNAME=hyoga
APP_PASSWORD_HASH=replace-with-generated-password-hash
JWT_SECRET=replace-with-a-long-random-secret
```

### 2. Adicione chaves de API opcionais

Todas as chaves abaixo são opcionais. Sem uma chave, o módulo correspondente deve retornar:

```json
{"status": "skipped", "reason": "no API key"}
```

Isso não deve quebrar o scan nem impedir os outros módulos de continuar.

| Módulo | Variável(is) no `.env` |
|---|---|
| Shodan | `SHODAN_API_KEY` |
| Censys | `CENSYS_API_ID`, `CENSYS_API_SECRET` |
| VirusTotal | `VIRUSTOTAL_API_KEY` |
| Intelligence X | `INTELX_API_KEY` e, se necessário, `INTELX_API_URL` |
| Etherscan | `ETHERSCAN_API_KEY` |
| Blockchair | `BLOCKCHAIR_API_KEY` |
| WhatsMyName | `WHATSMYNAME_API_KEY` |
| urlscan.io | `URLSCAN_API_KEY` |
| Have I Been Pwned | `HIBP_API_KEY` |
| AbuseIPDB | `ABUSEIPDB_API_KEY` |
| EmailRep | `EMAILREP_API_KEY` |
| AlienVault OTX | `OTX_API_KEY` |
| GreyNoise | `GREYNOISE_API_KEY` |
| IPinfo | `IPINFO_API_KEY` |
| SecurityTrails | `SECURITYTRAILS_API_KEY` |
| GitHub (opcional, só rate limit) | `GITHUB_TOKEN` |

Módulos locais ou sem chave continuam disponíveis conforme o tipo de alvo e a disponibilidade da ferramenta no container `workers`.

### 3. Suba os serviços

```bash
docker compose up -d --build
docker compose ps
```

Acesse:

- Dashboard: <http://127.0.0.1:3000>
- API: <http://127.0.0.1:8000>

Logs:

```bash
docker compose logs -f web api workers
```

Parar sem apagar os dados:

```bash
docker compose down
```

Atualizar depois de baixar código novo:

```bash
git pull
docker compose up -d --build
```

> `docker compose down -v` apaga também os volumes, incluindo o SQLite/cache. Use somente se quiser remover os dados locais de forma definitiva.

## Configuração de rede local

Por padrão, as portas são publicadas somente em `127.0.0.1`:

```dotenv
BIND_ADDRESS=127.0.0.1
WEB_PORT=3000
API_PORT=8000
NEXT_PUBLIC_API_URL=http://127.0.0.1:8000
CORS_ORIGINS=http://127.0.0.1:3000,http://localhost:3000
```

Não mude `BIND_ADDRESS` para `0.0.0.0` em uma VPS pública sem antes colocar VPN, firewall e/ou reverse proxy HTTPS com controle de acesso na frente. Login JWT sozinho não substitui isolamento de rede para uma ferramenta administrativa privada.

`NEXT_PUBLIC_API_URL` é incorporado ao bundle do Next.js durante o build. Se o dashboard for acessado por outro hostname privado, essa URL precisa ser alcançável pelo navegador e a imagem `web` precisa ser reconstruída:

```bash
docker compose up -d --build web
```

Também ajuste `CORS_ORIGINS` para a origem exata do frontend. Uma alternativa mais simples em deploy é publicar web e API atrás do mesmo reverse proxy/hostname, com a API em um caminho controlado pelo proxy.

## Módulos e comportamento sem chave

São 43 módulos no total. Categorias previstas:

- **Username:** Maigret, Sherlock (`sherlock`), Sherlock — perfil Bellingcat (`sherlock_bellingcat`), Sherlock — perfil Hackers Arise (`sherlock_hackers_arise`), WhatsMyName, GitHub (`github_profile`, sem chave; `GITHUB_TOKEN` opcional só aumenta o rate limit)
- **E-mail:** Holehe, Have I Been Pwned, Intelligence X, Gravatar, EmailRep
- **Domínio/DNS:** theHarvester, Subfinder, crt.sh, Cert Spotter, SecurityTrails, Assetfinder, Amass (passivo, desligado por padrão), Wayback Machine, gau (desligado por padrão), urlscan.io, Photon
- **IP/infraestrutura:** Shodan, Censys, AbuseIPDB, VirusTotal, URLhaus, AlienVault OTX, GreyNoise, IPinfo
- **Scan/vulnerabilidade:** Nuclei, httpx (probing HTTP ativo autorizado, desligado por padrão), TruffleHog, SpiderFoot
- **Metadados:** ExifTool
- **Blockchain:** Blockchair, Etherscan, Blockstream (somente Bitcoin)
- **Telefone:** PhoneInfoga, Numverify, Twilio Lookup — alvo em formato internacional E.164, ex.: `+55 11 99999-9999` (o `+` é obrigatório; número puro sem `+` continua sendo username)
- **Empresa:** Empresas no mapa (OSM) e Site da empresa — alvo no formato `empresas: padaria em Campinas` (aceita `empresa:`). Busca empresas do segmento na cidade no OpenStreetMap (Nominatim + Overpass, sem chave), mostra pin no mapa com endereço/telefone/site públicos, avalia a home do site (HTTPS, celular, velocidade, contato, tecnologia), calcula score de oportunidade (sem site = maior) e gera rascunho de proposta com links de WhatsApp/e-mail prontos pra revisar. **Nada é enviado automaticamente.** Raio e limite ajustáveis com `COMPANY_SEARCH_RADIUS_M` (padrão 5000) e `COMPANY_SEARCH_LIMIT` (padrão 50). O OpenStreetMap pode ter poucas empresas cadastradas em algumas cidades.

Os toggles `sherlock`, `sherlock_bellingcat` e `sherlock_hackers_arise` são separados na interface, mas usam a mesma instalação e o mesmo binário do `sherlock-project` oficial no container `workers`. Bellingcat e Hackers Arise são apenas perfis/configurações desse motor; não são ferramentas diferentes nem exigem instalação duplicada. Como os perfis podem encontrar os mesmos perfis públicos, resultados sobrepostos são deduplicados na apresentação/graph.

Regras operacionais:

- Módulo sem chave retorna `skipped` com motivo `no API key`.
- Módulo incompatível com o tipo de alvo deve ser ignorado ou marcado como não aplicável.
- Falha de um módulo não deve apagar resultados dos demais.
- Cache local de 24 horas reduz chamadas repetidas; ajuste com `CACHE_TTL_SECONDS`.
- `ALLOW_ACTIVE_SCAN=false` é o padrão seguro. Mesmo com `true`, scans ativos devem exigir confirmação/autorização por execução.
- Respeite limites e termos de cada API/ferramenta.

## Privacidade: o que sai da máquina

O banco, o cache e os resultados ficam no volume local do servidor. Porém, **não é verdade que nenhum dado sai do servidor** quando módulos externos são selecionados:

- APIs recebem o alvo necessário para a consulta, como domínio, IP, e-mail, username ou endereço de carteira.
- CLIs de username/e-mail consultam sites de terceiros.
- Ferramentas de domínio/IP consultam fontes públicas e, em módulos ativos, podem contatar o próprio alvo.
- Quando a geolocalização está ativa no scan, IPs encontrados são enviados ao provedor de geo configurado.
- Tiles do mapa são carregados pelo navegador a partir do provedor de mapas.

Para reduzir exposição:

1. Ative somente os módulos necessários.
2. Desative a geolocalização do scan se não quiser enviar IPs ao provedor de geo.
3. Não coloque chaves de API no frontend nem em variáveis `NEXT_PUBLIC_*`.
4. Mantenha `.env` fora do Git e com permissão `600`.
5. Apague scans/cache que não forem mais necessários.
6. Faça backup criptografado do volume se os resultados forem importantes.

Resultados de vazamentos devem ser tratados como metadados de exposição. O painel não deve exibir senhas, tokens ou segredos encontrados; achados sensíveis devem ser redigidos.

## Uso autorizado

Antes de executar um scan, confirme que:

- o alvo é seu, da sua organização ou está dentro de um escopo autorizado;
- módulos ativos, como Nuclei, probing com httpx e crawling com Photon, estão permitidos nesse escopo;
- a coleta é proporcional à finalidade;
- você não vai usar resultados para acessar contas, reutilizar credenciais ou expor dados pessoais de terceiros.

Se a finalidade for apenas verificar sua própria exposição, prefira módulos passivos e consultas oficiais às suas próprias contas/domínios.

## Deploy privado

### Opção recomendada: máquina/VPS + Tailscale ou VPN

1. Instale Docker e Docker Compose na máquina/VPS.
2. Clone o repositório ou baixe as imagens do GHCR.
3. Crie o `.env` somente nesse host, com `chmod 600`.
4. Mantenha `BIND_ADDRESS=127.0.0.1`.
5. Acesse o host pela sua rede Tailscale/WireGuard e use ACLs para limitar quem pode chegar às portas do painel.
6. Se publicar por hostname privado, ajuste `NEXT_PUBLIC_API_URL` e `CORS_ORIGINS`, depois reconstrua `web`.

Essa opção evita expor o painel diretamente à internet.

### Alternativa: VPS + reverse proxy HTTPS restrito

Use Caddy, Traefik ou Nginx com HTTPS e pelo menos uma camada adicional de acesso, como:

- Cloudflare Access ou outro provedor de identidade;
- allowlist de IPs;
- mTLS;
- VPN antes do proxy.

Feche no firewall as portas `3000` e `8000` para a internet. Publique somente `443` no reverse proxy e impeça acesso direto à origem fora do proxy/VPN. Sem isso, uma camada de acesso no domínio pode ser contornada pelo IP da VPS.

### Usando imagens do GHCR

O workflow `images.yml` publica imagens separadas:

```text
ghcr.io/hyogaz/dust-panel-web
ghcr.io/hyogaz/dust-panel-api
ghcr.io/hyogaz/dust-panel-workers
```

Confirme no GitHub a visibilidade dos pacotes GHCR. Em servidor privado, autentique no GHCR com um token de leitura guardado fora do repositório quando necessário.

Para usar imagens prontas em vez de build local, crie um `docker-compose.override.yml` somente no servidor:

```yaml
services:
  web:
    image: ghcr.io/hyogaz/dust-panel-web:latest
  api:
    image: ghcr.io/hyogaz/dust-panel-api:latest
  workers:
    image: ghcr.io/hyogaz/dust-panel-workers:latest
```

Depois:

```bash
docker compose pull
docker compose up -d --no-build
```

Atenção: a imagem `web` publicada pelo workflow usa `NEXT_PUBLIC_API_URL=http://127.0.0.1:8000`, adequada para acesso local no próprio host. Para hostname Tailscale/VPS ou proxy em outra origem, reconstrua a imagem web com a URL privada correta ou sirva API e frontend pela mesma origem via reverse proxy. Nenhuma chave de API ou segredo deve entrar como build arg.

## GitHub Actions

- `.github/workflows/ci.yml`: testes do backend, lint/typecheck quando configurados, build do frontend e validação do Compose com `.env.example`.
- `.github/workflows/images.yml`: build e publicação das imagens `web`, `api` e `workers` no GHCR usando `GITHUB_TOKEN`, sem segredos da aplicação.

Revise quem tem acesso de escrita ao repositório e confirme a visibilidade dos pacotes GHCR após a primeira publicação. Nunca commite `.env`, senhas, chaves ou resultados de scans.

## Backup e restauração do SQLite

Pare API e workers antes de copiar o volume para evitar backup inconsistente:

```bash
docker compose stop api workers
docker run --rm \
  -v hyoga-osint-data:/data:ro \
  -v "$PWD":/backup \
  alpine:3.20 \
  tar -czf /backup/hyoga-osint-data-backup.tar.gz -C /data .
docker compose start api workers
```

Guarde o backup criptografado e fora do repositório. Para restaurar, pare os serviços, restaure o conteúdo no volume `hyoga-osint-data`, ajuste permissões para UID/GID `10001` se necessário e suba os serviços novamente.

## Troubleshooting

### Módulo aparece como `skipped`

Verifique se a chave correspondente existe no `.env` do servidor e recrie `api`/`workers` depois de alterar o arquivo:

```bash
docker compose up -d --force-recreate api workers
```

Não coloque a chave no frontend.

### Serviço não fica `healthy`

```bash
docker compose ps
docker compose logs --tail=200 api workers web
```

Nos workers, o healthcheck também confirma se as CLIs principais estão presentes e se `/data` é gravável.

### Erro de permissão no SQLite

API e workers usam UID/GID `10001` por padrão para compartilhar o volume. Se você alterar `APP_UID`/`APP_GID`, ajuste também a propriedade dos volumes e garanta que os Dockerfiles de backend/frontend rodem como non-root compatível.

### Frontend chama a API errada

Confira `NEXT_PUBLIC_API_URL` no `.env`, reconstrua `web` e ajuste `CORS_ORIGINS`:

```bash
docker compose up -d --build web
```

### Porta já está em uso

Altere `WEB_PORT` ou `API_PORT` no `.env` e atualize `NEXT_PUBLIC_API_URL`/`CORS_ORIGINS` de forma consistente.

## Segurança operacional

- Use senha longa e única; troque qualquer senha fraca ou já compartilhada.
- Mantenha `.env`, senhas, chaves e resultados fora do repositório público.
- Não commite `.env`, banco SQLite, relatórios ou resultados de scan.
- Atualize imagens e ferramentas periodicamente.
- Para produção, fixe versões/commits revisados das ferramentas dos workers em vez de depender sempre de `latest`/HEAD.
- Revise logs sem expor alvos sensíveis, chaves ou tokens.
- Restrinja acesso ao host, ao Docker e aos backups: quem controla o Docker controla os segredos do `.env` e os dados do volume.
