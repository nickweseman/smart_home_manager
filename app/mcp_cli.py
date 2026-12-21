"""CLI utilities for Smart Home Manager MCP auth management.

Commands:
  mint-token     Generate a new static MCP bearer token, store ONLY its scrypt hash
                 in git-ignored `data/mcp_token_hash.txt`, and copy the raw plaintext
                 directly to the Windows clipboard via `clip.exe` (never printed).
  revoke-oauth   Instantly revoke all OAuth 2.1 grants by deleting the OAuth signing
                 key and token store (leaves the static bearer token untouched).
  status         Show current MCP auth configuration status (no secrets printed).
"""

from __future__ import annotations

import argparse
import secrets
import subprocess
import sys
from pathlib import Path

from app.config import PROJECT_ROOT
from app.mcp_auth import hash_bearer_token, load_static_token_hash
from app.mcp_oauth import load_public_url

DATA_DIR = PROJECT_ROOT / "data"


def _copy_to_clipboard(text: str) -> bool:
    """Copy text to Windows clipboard via clip.exe without printing it."""
    try:
        subprocess.run(
            ["clip.exe"],
            input=text.encode("utf-8"),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except Exception:
        return False


def cmd_mint_token(data_dir: Path) -> int:
    token = f"shm_{secrets.token_urlsafe(36)}"
    token_hash = hash_bearer_token(token)
    data_dir.mkdir(parents=True, exist_ok=True)
    hash_path = data_dir / "mcp_token_hash.txt"
    hash_path.write_text(token_hash + "\n", encoding="utf-8")

    copied = _copy_to_clipboard(token)
    if copied:
        print(f"Wrote scrypt hash to {hash_path}.")
        print("Raw bearer token copied to Windows clipboard (not printed).")
        print("Paste it into your password manager, clear your clipboard, and restart SmartHomeManager.")
        return 0

    print(f"Wrote scrypt hash to {hash_path}, but clip.exe failed — token was NOT copied.", file=sys.stderr)
    return 1


def cmd_revoke_oauth(data_dir: Path) -> int:
    removed: list[str] = []
    for name in ("oauth_signing_key.txt", "oauth_store.json"):
        path = data_dir / name
        if path.is_file():
            path.unlink()
            removed.append(name)
    if removed:
        print(f"Removed {', '.join(removed)} from {data_dir}.")
        print("Restart SmartHomeManager in Task Scheduler to invalidate all active OAuth tokens immediately.")
        print("Static bearer token (data/mcp_token_hash.txt) was NOT modified.")
    else:
        print("No OAuth signing key or token store files were present.")
    return 0


def cmd_status(data_dir: Path) -> int:
    static_ok = load_static_token_hash(data_dir) is not None
    try:
        public_url = load_public_url(data_dir)
    except ValueError as exc:
        public_url = f"INVALID ({exc})"
    key_present = (data_dir / "oauth_signing_key.txt").is_file()
    store_present = (data_dir / "oauth_store.json").is_file()

    print(f"data_dir:          {data_dir}")
    print(f"static_bearer:     {'configured' if static_ok else 'not configured'}")
    print(f"oauth_public_url:  {'configured' if public_url else 'not configured'}")
    print(f"oauth_signing_key: {'present' if key_present else 'will auto-generate on boot'}")
    print(f"oauth_store:       {'present' if store_present else 'none yet'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Smart Home Manager MCP auth CLI")
    parser.add_argument(
        "command",
        choices=["mint-token", "revoke-oauth", "status"],
        help="Action to run",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DATA_DIR,
        help="Override git-ignored data directory (default: <repo>/data)",
    )
    args = parser.parse_args(argv)
    if args.command == "mint-token":
        return cmd_mint_token(args.data_dir)
    if args.command == "revoke-oauth":
        return cmd_revoke_oauth(args.data_dir)
    return cmd_status(args.data_dir)


if __name__ == "__main__":
    raise SystemExit(main())
