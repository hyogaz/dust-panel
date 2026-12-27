#!/usr/bin/env python3
"""Generate an APP_PASSWORD_HASH value without putting the password in argv/history."""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.security import hash_password


def main() -> int:
    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if not password:
        print("Password must not be empty.", file=sys.stderr)
        return 2
    if password != confirmation:
        print("Passwords do not match.", file=sys.stderr)
        return 2
    print("APP_PASSWORD_HASH=" + hash_password(password))
    print("Store this only in your private .env / secret manager.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
