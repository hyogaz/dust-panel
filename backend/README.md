# Dust Panel — backend

FastAPI privado para OSINT autorizado, com SQLite, cache de 24h, worker separado
e modo inline opcional. Nenhuma credencial fica no código: autenticação e chaves
são lidas apenas do ambiente.

## Execução local

```bash
cd backend
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python scripts/hash_password.py
```

Coloque o hash gerado e os demais valores no `.env` privado do deploy (não
commite esse arquivo):

```dotenv
APP_USERNAME=
APP_PASSWORD_HASH=
JWT_SECRET=
DATABASE_PATH=/data/osint.db
EXECUTION_MODE=queue
ALLOW_ACTIVE_SCAN=false
CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000
```

`APP_PASSWORD` em texto puro também é aceito apenas como fallback de ambiente;
`APP_PASSWORD_HASH` é o caminho preferido. O JWT expira em 24h por padrão.

API:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Worker (processa scans enfileirados no mesmo SQLite):

```bash
python -m app.worker
```

Para desenvolvimento sem worker, use `EXECUTION_MODE=inline`.

## Contratos

- `POST /api/login` — único endpoint `/api/*` sem Bearer.
- `GET /api/modules`
- `POST /api/scans` e `GET /api/scans`
- `GET /api/scans/{id}` e `DELETE /api/scans/{id}`
- `GET /api/scans/{id}/map` — lista de pontos `{lat,lng,ip,asn,tool,type,...}`.
- `GET /api/scans/{id}/graph` — `{nodes, edges}`.
- `POST /api/exif` — multipart com `file` e `authorized=true`.

Todo scan exige `authorized=true`. Nuclei/Photon/httpx só rodam com
`active_authorized=true` **e** `ALLOW_ACTIVE_SCAN=true`; caso contrário ficam
`skipped` sem interromper os demais módulos.

## Módulos e chaves

São 43 módulos: Maigret, Sherlock, Sherlock — perfil Bellingcat,
Sherlock — perfil Hackers Arise, WhatsMyName, GitHub, Holehe,
Have I Been Pwned, Intelligence X, Gravatar, EmailRep, theHarvester, Subfinder,
crt.sh, Cert Spotter, SecurityTrails, Assetfinder, Amass, Wayback Machine, gau,
urlscan.io, Photon, Shodan, Censys, AbuseIPDB, VirusTotal, URLhaus,
AlienVault OTX, GreyNoise, IPinfo, Nuclei, httpx, TruffleHog, SpiderFoot,
ExifTool, Blockchair, Etherscan, Blockstream, PhoneInfoga, Numverify e
Twilio Lookup (categoria `phone`; alvo E.164 com `+` obrigatório, ex.:
`+55 11 99999-9999` — número puro sem `+` continua username), Empresas no
mapa/OSM (`osm_companies`) e Site da empresa (`company_website`), categoria
`empresa`, alvo `company_query` no formato `empresas: <segmento> em <cidade>`
(ex.: `empresas: padaria em Campinas`). Sem chave: Nominatim (1 req/s) +
Overpass, entidades `company` com lat/lng pro mapa, score de oportunidade,
rascunho de proposta e links wa.me/mailto — nada é enviado automaticamente.
Envs: `COMPANY_SEARCH_RADIUS_M` (padrão 5000) e `COMPANY_SEARCH_LIMIT`
(padrão 50).

Chaves opcionais por ambiente:

```dotenv
WHATSMYNAME_API_KEY=
HIBP_API_KEY=
INTELX_API_KEY=
URLSCAN_API_KEY=
SHODAN_API_KEY=
CENSYS_API_ID=
CENSYS_API_SECRET=
ABUSEIPDB_API_KEY=
VIRUSTOTAL_API_KEY=
BLOCKCHAIR_API_KEY=
ETHERSCAN_API_KEY=
EMAILREP_API_KEY=
OTX_API_KEY=
GREYNOISE_API_KEY=
IPINFO_API_KEY=
SECURITYTRAILS_API_KEY=
NUMVERIFY_API_KEY=
TWILIO_ACCOUNT_SID=
TWILIO_AUTH_TOKEN=
# Opcional (só rate limit do módulo GitHub): GITHUB_TOKEN=
```

Sem a chave necessária, o módulo retorna `status="skipped"` e
`reason="no API key"`. Binário CLI ausente também vira `skipped` com o motivo.
Os demais módulos continuam.

### Sherlock — perfil Bellingcat

`sherlock_bellingcat` **não é outro motor**: usa o mesmo CLI oficial
`sherlock-project/sherlock` do módulo `sherlock`, com o perfil documentado no
Bellingcat Toolkit (`--print-found`, `--no-color`, `--csv`, timeout configurável
e NSFW desligado por padrão).

Referência: https://bellingcat.gitbook.io/toolkit/more/all-tools/sherlock

```dotenv
SHERLOCK_TIMEOUT_SECONDS=10
SHERLOCK_BELLINGCAT_TIMEOUT_SECONDS=30
SHERLOCK_BELLINGCAT_NSFW=false
# Opcional: SHERLOCK_BIN=/caminho/sherlock
# Opcional: SHERLOCK_BELLINGCAT_BIN=/caminho/sherlock
```

Ele é opt-in (`default_enabled=false`) para não duplicar a varredura por padrão.

### Sherlock — perfil Hackers Arise

`sherlock_hackers_arise` também **não é outro motor**: usa o mesmo CLI oficial
`sherlock-project/sherlock`, com `--csv`, `--print-found`, `--no-color` e
timeout configurável. Filtro de sites e proxy são opcionais e vêm só do
ambiente — proxy nunca é hardcoded, logado ou salvo nos resultados (só o
booleano `proxy_configured`).

Referência: https://hackers-arise.com/open-source-intelligenceosint-sherlock-the-ultimate-username-enumeration-tool/

```dotenv
SHERLOCK_HACKERS_ARISE_TIMEOUT_SECONDS=30
SHERLOCK_SITES=GitHub,Instagram
SHERLOCK_PROXY=
# Opcional: SHERLOCK_HACKERS_ARISE_BIN=/caminho/sherlock
```

São três toggles Sherlock no total (original + dois perfis opt-in) e, quando
rodam no mesmo scan, os perfis encontrados são deduplicados: uma entidade
lista todos os módulos que a encontraram.

## Privacidade e limites reais

- Intelligence X retorna somente metadados; preview/conteúdo vazado não é lido
  nem armazenado.
- TruffleHog e SpiderFoot redigem valores de segredos/credenciais.
- Logs registram módulo, status, contagem e duração — não alvo, senha ou chaves.
- APIs externas recebem o alvo consultado; “privado” significa painel e banco
  privados, não que uma API de terceiro não veja a consulta feita a ela.
- Com `geolocate=true`, IPs públicos são enviados ao `ip-api.com` para o mapa.
  Use `geolocate=false` para desligar essa etapa.
- CLI/API podem falhar por rate limit, mudança de formato ou ausência de
  binário/chave; isso aparece como `failed`/`skipped` por módulo, sem derrubar
  o scan inteiro.
- O score OPSEC é uma heurística de exposição por quantidade/tipo/severidade de
  resultados, não uma medida absoluta de risco.

## Testes

```bash
pip install -r requirements-dev.txt
pytest -q
ruff check app tests scripts
```
