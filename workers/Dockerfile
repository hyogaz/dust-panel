# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Ferramentas Go: Subfinder, Nuclei e TruffleHog
# ---------------------------------------------------------------------------
FROM golang:1.26-bookworm AS go-tools

ARG SUBFINDER_VERSION=latest
ARG NUCLEI_VERSION=latest
ARG TRUFFLEHOG_VERSION=v3.101.0

ENV CGO_ENABLED=0 \
    GOFLAGS=-buildvcs=false \
    GOPATH=/go

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}" && \
    go install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION}" && \
    git clone --depth 1 --branch "${TRUFFLEHOG_VERSION}" https://github.com/trufflesecurity/trufflehog.git /tmp/trufflehog && cd /tmp/trufflehog && go build -o /go/bin/trufflehog .

# ---------------------------------------------------------------------------
# Ferramentas Python em venvs isolados para evitar conflitos de dependências
# ---------------------------------------------------------------------------
FROM python:3.14-slim-bookworm AS python-tools

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      git \
      libffi-dev \
      libssl-dev libxml2-dev libxslt1-dev zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

# Dependências do backend/worker.
COPY backend/requirements.txt /tmp/backend-requirements.txt
RUN python -m venv /opt/venvs/backend && \
    /opt/venvs/backend/bin/pip install --upgrade pip setuptools wheel && \
    /opt/venvs/backend/bin/pip install -r /tmp/backend-requirements.txt

# CLIs Python publicadas no PyPI.
# Uma única instalação/binário do sherlock-project oficial atende aos três
# toggles do dashboard: `sherlock`, `sherlock_bellingcat` e
# `sherlock_hackers_arise`. Os dois últimos são perfis/configurações do
# mesmo motor, não ferramentas separadas.
RUN python -m venv /opt/venvs/maigret && \
    /opt/venvs/maigret/bin/pip install --upgrade pip && \
    /opt/venvs/maigret/bin/pip install maigret && \
    python -m venv /opt/venvs/sherlock && \
    /opt/venvs/sherlock/bin/pip install --upgrade pip && \
    /opt/venvs/sherlock/bin/pip install sherlock-project && \
    python -m venv /opt/venvs/holehe && \
    /opt/venvs/holehe/bin/pip install --upgrade pip && \
    /opt/venvs/holehe/bin/pip install holehe

# theHarvester, Photon e SpiderFoot são instalados a partir dos repositórios
# upstream. Para produção, fixe commits/tags revisados em vez de usar HEAD.
RUN git clone --depth 1 https://github.com/laramies/theHarvester.git /opt/theHarvester && \
    python -m venv /opt/venvs/theharvester && \
    /opt/venvs/theharvester/bin/pip install --upgrade pip && \
    /opt/venvs/theharvester/bin/pip install /opt/theHarvester && \
    git clone --depth 1 https://github.com/s0md3v/Photon.git /opt/photon && \
    python -m venv /opt/venvs/photon && \
    /opt/venvs/photon/bin/pip install --upgrade pip && \
    /opt/venvs/photon/bin/pip install -r /opt/photon/requirements.txt && \
    git clone --depth 1 https://github.com/smicallef/spiderfoot.git /opt/spiderfoot && \
    python -m venv /opt/venvs/spiderfoot && \
    /opt/venvs/spiderfoot/bin/pip install --upgrade pip && \
    /opt/venvs/spiderfoot/bin/pip install "lxml>=6" && grep -vi ^lxml /opt/spiderfoot/requirements.txt > /tmp/sf-req.txt && /opt/venvs/spiderfoot/bin/pip install -r /tmp/sf-req.txt

# ---------------------------------------------------------------------------
# Runtime enxuto, non-root
# ---------------------------------------------------------------------------
FROM python:3.14-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="Hyoga OSINT Dashboard workers" \
      org.opencontainers.image.description="Workers privados com CLIs OSINT para uso autorizado"

ENV HOME=/home/app \
    XDG_CACHE_HOME=/home/app/.cache \
    XDG_CONFIG_HOME=/home/app/.config \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/backend \
    PATH=/opt/venvs/backend/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    SPIDERFOOT_PATH=/opt/spiderfoot/sf.py \
    PHOTON_PATH=/opt/photon/photon.py

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      libimage-exiftool-perl \
      tini && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 app && \
    useradd --uid 10001 --gid 10001 --home-dir /home/app --create-home --shell /usr/sbin/nologin app && \
    mkdir -p /app/backend /data /home/app/.cache /home/app/.config

COPY --from=go-tools /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=go-tools /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=go-tools /go/bin/trufflehog /usr/local/bin/trufflehog

COPY --from=python-tools /opt/venvs /opt/venvs
COPY --from=python-tools /opt/theHarvester /opt/theHarvester
COPY --from=python-tools /opt/photon /opt/photon
COPY --from=python-tools /opt/spiderfoot /opt/spiderfoot

# Código do worker. O contexto de build é a raiz do repositório.
COPY backend /app/backend

RUN ln -s /opt/venvs/maigret/bin/maigret /usr/local/bin/maigret && \
    ln -s /opt/venvs/sherlock/bin/sherlock /usr/local/bin/sherlock && \
    ln -s /opt/venvs/holehe/bin/holehe /usr/local/bin/holehe && \
    ln -s /opt/venvs/theharvester/bin/theHarvester /usr/local/bin/theHarvester && \
    printf '%s\n' '#!/bin/sh' 'exec /opt/venvs/photon/bin/python /opt/photon/photon.py "$@"' > /usr/local/bin/photon && \
    printf '%s\n' '#!/bin/sh' 'exec /opt/venvs/spiderfoot/bin/python /opt/spiderfoot/sf.py "$@"' > /usr/local/bin/spiderfoot && \
    cp /usr/local/bin/spiderfoot /usr/local/bin/sf.py && \
    chmod 0755 /usr/local/bin/photon /usr/local/bin/spiderfoot /usr/local/bin/sf.py && \
    chmod -R a+rX /app /opt/venvs /opt/theHarvester /opt/photon /opt/spiderfoot && \
    chown -R app:app /data /home/app

WORKDIR /home/app
USER app

HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
  CMD ["/bin/sh", "-c", "test -w /data && command -v maigret >/dev/null && command -v sherlock >/dev/null && command -v holehe >/dev/null && command -v theHarvester >/dev/null && command -v subfinder >/dev/null && command -v photon >/dev/null && command -v nuclei >/dev/null && command -v trufflehog >/dev/null && command -v spiderfoot >/dev/null && command -v exiftool >/dev/null"]

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "-m", "app.worker"]
