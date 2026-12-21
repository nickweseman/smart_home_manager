"""Dual authentication helpers for Smart Home Manager MCP.

Supports:
1. Static bearer token stored as a scrypt hash in git-ignored `data/mcp_token_hash.txt`
   (or SHM_MCP_TOKEN_HASH env var). Grants full `wifi:read` + `wifi:write` access.
2. OAuth 2.1 HS256 JWT access tokens issued by `app.mcp_oauth.OAuthServer`,
   enforcing audience (`aud`), expiry, revocation, and least-privilege scopes.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from starlette.requests import Request

if TYPE_CHECKING:
    from app.mcp_oauth import OAuthServer

SCOPE_READ = "wifi:read"
SCOPE_WRITE = "wifi:write"
ALL_WIFI_SCOPES: frozenset[str] = frozenset({SCOPE_READ, SCOPE_WRITE})

MAX_SCRYPT_MEM = 64 * 1024 * 1024  # 64 MiB
DEFAULT_SCRYPT_N = 16384
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
DEFAULT_SCRYPT_DKLEN = 32


@dataclass(frozen=True)
class McpPrincipal:
    kind: str  # "static_bearer" | "oauth"
    scopes: frozenset[str]
    client_id: str | None = None
    client_name: str | None = None

    @property
    def actor(self) -> str:
        if self.kind == "static_bearer":
            return "mcp:bearer"
        label = (self.client_name or self.client_id or "oauth").strip()
        safe = "".join(ch for ch in label if ch.isalnum() or ch in ("-", "_", " "))[:32].strip()
        return f"mcp:{safe or 'oauth'}"


@dataclass(frozen=True)
class ParsedScryptHash:
    n: int
    r: int
    p: int
    salt: bytes
    derived_key: bytes


def hash_bearer_token(plaintext: str) -> str:
    """Create a `scrypt$<n>$<r>$<p>$<salt-hex>$<key-hex>` hash for a static bearer token."""
    if not plaintext or len(plaintext) < 16:
        raise ValueError("Bearer token must be at least 16 characters.")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        plaintext.encode("utf-8"),
        salt=salt,
        n=DEFAULT_SCRYPT_N,
        r=DEFAULT_SCRYPT_R,
        p=DEFAULT_SCRYPT_P,
        maxmem=MAX_SCRYPT_MEM,
        dklen=DEFAULT_SCRYPT_DKLEN,
    )
    return (
        f"scrypt${DEFAULT_SCRYPT_N}${DEFAULT_SCRYPT_R}${DEFAULT_SCRYPT_P}"
        f"${salt.hex()}${derived.hex()}"
    )


def parse_scrypt_hash(token_hash: str) -> ParsedScryptHash:
    """Parse and validate a `scrypt$<n>$<r>$<p>$<salt-hex>$<key-hex>` hash."""
    if not isinstance(token_hash, str):
        raise ValueError("Token hash must be a string.")
    parts = token_hash.strip().split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        raise ValueError("Invalid token hash format; expected scrypt$<n>$<r>$<p>$<salt>$<key>.")
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        derived_key = bytes.fromhex(parts[5])
    except ValueError as exc:
        raise ValueError("Malformed scrypt parameters or hex fields.") from exc

    if n < 1024 or (n & (n - 1)) != 0 or r < 1 or p < 1:
        raise ValueError("Invalid scrypt cost parameters.")
    if len(salt) < 8 or len(derived_key) < 16:
        raise ValueError("Scrypt salt or derived key is too short.")

    try:
        hashlib.scrypt(
            b"startup-probe",
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=MAX_SCRYPT_MEM,
            dklen=len(derived_key),
        )
    except ValueError as exc:
        raise ValueError(f"Scrypt parameters exceed safety limits: {exc}") from exc

    return ParsedScryptHash(n=n, r=r, p=p, salt=salt, derived_key=derived_key)


def verify_bearer_token(candidate: str, parsed: ParsedScryptHash) -> bool:
    """Constant-time verification of a bearer token against a parsed scrypt hash."""
    if not candidate:
        return False
    derived = hashlib.scrypt(
        candidate.encode("utf-8"),
        salt=parsed.salt,
        n=parsed.n,
        r=parsed.r,
        p=parsed.p,
        maxmem=MAX_SCRYPT_MEM,
        dklen=len(parsed.derived_key),
    )
    return hmac.compare_digest(derived, parsed.derived_key)


def load_static_token_hash(data_dir: Path) -> ParsedScryptHash | None:
    """Load the static MCP bearer token scrypt hash from env or git-ignored data file."""
    env_hash = os.getenv("SHM_MCP_TOKEN_HASH", "").strip()
    if env_hash:
        return parse_scrypt_hash(env_hash)

    token_file = data_dir / "mcp_token_hash.txt"
    if not token_file.is_file():
        return None
    for line in token_file.read_text(encoding="utf-8").splitlines():
        cleaned = line.strip()
        if cleaned and not cleaned.startswith("#"):
            return parse_scrypt_hash(cleaned)
    return None


def parse_authorization_header(value: str | None) -> str | None:
    """Extract bearer token from an Authorization header (case-insensitive scheme)."""
    if not value:
        return None
    parts = value.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token if token else None


def looks_like_jwt(token: str) -> bool:
    """True when a bearer token has the 3-segment JWT shape (used to avoid rate-limiting expired OAuth)."""
    return token.count(".") == 2


def get_client_ip(request: Request) -> str:
    """Extract client IP, trusting CF-Connecting-IP only when peer is loopback (Cloudflare Tunnel)."""
    peer = request.client.host if request.client else ""
    if peer in ("127.0.0.1", "::1", "localhost", "testclient"):
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            return cf_ip
    return peer or "unknown"


class AttemptLimiter:
    """In-memory sliding-window rate limiter for failed static bearer guesses."""

    def __init__(self, max_attempts: int = 15, window_seconds: int = 900) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}

    def is_blocked(self, key: str, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        cutoff = ts - self._window_seconds
        with self._lock:
            recent = [t for t in self._failures.get(key, []) if t >= cutoff]
            if recent:
                self._failures[key] = recent
            else:
                self._failures.pop(key, None)
            return len(recent) >= self._max_attempts

    def retry_after(self, key: str, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        cutoff = ts - self._window_seconds
        with self._lock:
            recent = [t for t in self._failures.get(key, []) if t >= cutoff]
            if not recent:
                return 0
            return max(1, int(recent[0] + self._window_seconds - ts))

    def record_failure(self, key: str, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        cutoff = ts - self._window_seconds
        with self._lock:
            recent = [t for t in self._failures.get(key, []) if t >= cutoff]
            recent.append(ts)
            self._failures[key] = recent

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


def authenticate_mcp_token(
    token: str | None,
    static_hash: ParsedScryptHash | None,
    oauth_server: OAuthServer | None,
) -> McpPrincipal | None:
    """Verify a presented bearer token via static scrypt hash OR OAuth 2.1 JWT."""
    if not token:
        return None

    # 1. Static bearer token (constant-time scrypt)
    if static_hash is not None and not looks_like_jwt(token):
        if verify_bearer_token(token, static_hash):
            return McpPrincipal(kind="static_bearer", scopes=ALL_WIFI_SCOPES)

    # 2. OAuth 2.1 HS256 JWT access token
    if oauth_server is not None:
        verified = oauth_server.verify_access_token(token)
        if verified is not None:
            return McpPrincipal(
                kind="oauth",
                scopes=verified.scopes,
                client_id=verified.client_id,
                client_name=verified.client_name,
            )

    # Fallback: if a static bearer token happened to contain dots, still allow it
    if static_hash is not None and looks_like_jwt(token):
        if verify_bearer_token(token, static_hash):
            return McpPrincipal(kind="static_bearer", scopes=ALL_WIFI_SCOPES)

    return None
