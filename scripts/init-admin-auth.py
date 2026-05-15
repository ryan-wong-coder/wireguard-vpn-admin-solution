#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone


def main():
    parser = argparse.ArgumentParser(description="Initialize WireGuard admin auth.json")
    parser.add_argument("--root", default="/opt/wg-admin", help="admin app root")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default=None, help="avoid this in shell history unless used by automation")
    args = parser.parse_args()

    password = args.password or getpass.getpass("Admin password: ")
    if len(password) < 12:
        raise SystemExit("password must be at least 12 characters")

    salt = os.urandom(16)
    iterations = 200000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    payload = {
        "username": args.username,
        "salt": salt.hex(),
        "password_hash": digest.hex(),
        "iterations": iterations,
        "updated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }

    os.makedirs(args.root, mode=0o700, exist_ok=True)
    path = os.path.join(args.root, "auth.json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"created {path} for user {args.username}")


if __name__ == "__main__":
    main()
