#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ -z "${CODESPACE_NAME:-}" ]]; then
  echo "Este script foi feito para GitHub Codespaces (CODESPACE_NAME ausente)." >&2
  exit 1
fi

forwarding_domain="${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"
web_url="https://${CODESPACE_NAME}-3000.${forwarding_domain}"
api_url="https://${CODESPACE_NAME}-8000.${forwarding_domain}"

python3 - "$web_url" "$api_url" <<'PY'
from __future__ import annotations

import base64
import getpass
import hashlib
import os
import secrets
import sys
from pathlib import Path

web_url, api_url = sys.argv[1], sys.argv[2]
root = Path.cwd()
env_path = root / ".env"
example_path = root / ".env.example"

values: dict[str, str] = {}
order: list[str] = []
source = env_path if env_path.exists() else example_path
for raw_line in source.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    key = key.strip()
    values[key] = value.strip()
    order.append(key)

values["APP_USERNAME"] = values.get("APP_USERNAME") or "hyoga"
values["BIND_ADDRESS"] = "127.0.0.1"
values["WEB_PORT"] = "3000"
values["API_PORT"] = "8000"
values["NEXT_PUBLIC_API_URL"] = api_url
values["CORS_ORIGINS"] = web_url
values["ALLOW_ACTIVE_SCAN"] = values.get("ALLOW_ACTIVE_SCAN") or "false"
values["HTTP_TRUST_ENV"] = values.get("HTTP_TRUST_ENV") or "false"

if not values.get("JWT_SECRET") or values["JWT_SECRET"].startswith("replace-with"):
    values["JWT_SECRET"] = secrets.token_hex(32)

password_hash = values.get("APP_PASSWORD_HASH", "")
if not password_hash or password_hash.startswith("replace-with"):
    print("Defina uma senha forte do Dust Panel (mínimo de 16 caracteres).")
    print("Ela não será exibida nem salva em texto puro.")
    password = getpass.getpass("Senha: ")
    confirmation = getpass.getpass("Confirmar senha: ")
    if len(password) < 16:
        raise SystemExit("A senha precisa ter pelo menos 16 caracteres para o painel público.")
    if password != confirmation:
        raise SystemExit("As senhas não conferem.")
    iterations = 600_000
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    values["APP_PASSWORD_HASH"] = (
        f"pbkdf2_sha256${iterations}$"
        f"{base64.urlsafe_b64encode(salt).decode()}$"
        f"{base64.urlsafe_b64encode(digest).decode()}"
    )

for key in values:
    if key not in order:
        order.append(key)

lines = [
    "# Gerado localmente no Codespace. Nunca commite este arquivo.",
    *[f"{key}={values[key].replace(chr(36)*2,chr(36)).replace(chr(36),chr(36)*2) if key==chr(65)+"PP_PASSWORD_HASH" else values[key]}" for key in order],
    "",
]
env_path.write_text("\n".join(lines), encoding="utf-8")
os.chmod(env_path, 0o600)
print(f"Configuração salva em .env (permissão 600).")
print(f"Painel: {web_url}")
print(f"API:    {api_url}")
PY
