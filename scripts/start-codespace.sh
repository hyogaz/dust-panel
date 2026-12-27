#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
./scripts/setup-codespace.sh
docker compose up -d --build
docker compose ps

forwarding_domain="${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"
echo
echo "Dust Panel subindo no GitHub Codespaces:"
echo "https://${CODESPACE_NAME}-3000.${forwarding_domain}"
echo "As portas 3000 e 8000 ficam Public; o acesso ao painel exige usuário e senha."
