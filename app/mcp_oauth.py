"""OAuth 2.1 Authorization Server + Protected Resource Metadata for Smart Home Manager MCP.

Supports:
- RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` and `.../mcp`)
- RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
- RFC 7591 Dynamic Client Registration (`POST /oauth/register`, rate-limited & capped)
- Optional pre-configured static `client_id` / `client_secret` fallback
- OAuth 2.1 Authorization Code + PKCE (`S256`) on `/oauth/authorize` (protected externally by
  whole-host Cloudflare Access Nick-only One-time PIN + CSRF-protected consent form)
- Least-privilege scopes (`wifi:read`, `wifi:write`, plus `offline_access`) enforced server-side
- Audience-bound HS256 JWT access tokens (`aud` = canonical MCP resource URL)
- Rotating refresh tokens persisted SHA-256 hashed only, with family-wide reuse revocation
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote_plus, urlencode, urlparse

from fastapi import APIRouter
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from app.mcp_auth import SCOPE_READ, SCOPE_WRITE, get_client_ip

logger = logging.getLogger("shm.oauth")

SUPPORTED_SCOPES: tuple[str, ...] = (SCOPE_READ, SCOPE_WRITE)
SUPPORTED_SCOPES_SET: frozenset[str] = frozenset(SUPPORTED_SCOPES)
ACCEPTED_SCOPES_SET: frozenset[str] = SUPPORTED_SCOPES_SET | {"offline_access"}
DEFAULT_SCOPES: tuple[str, ...] = (SCOPE_READ, SCOPE_WRITE)

ACCESS_TOKEN_TTL_SECONDS = 3600  # 1 hour
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600  # 30 days
AUTH_CODE_TTL_SECONDS = 300  # 5 minutes
CSRF_TOKEN_TTL_SECONDS = 600  # 10 minutes

DEFAULT_DCR_MAX_CLIENTS = 50
DEFAULT_DCR_RATE_LIMIT_COUNT = 20
DEFAULT_DCR_RATE_LIMIT_WINDOW_SECONDS = 3600
STALE_UNUSED_DCR_SECONDS = 24 * 3600


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _is_valid_redirect_uri(uri: str) -> bool:
    """Allow only https:// URIs or loopback http:// (127.0.0.1 / localhost) without fragments."""
    if not isinstance(uri, str) or not uri or len(uri) > 2048:
        return False
    parsed = urlparse(uri)
    if parsed.fragment:
        return False
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost"):
        return True
    return False


async def _read_urlencoded_form(request: Request) -> dict[str, list[str]]:
    """Parse an application/x-www-form-urlencoded body without requiring python-multipart."""
    raw = (await request.body()).decode("utf-8", errors="replace")
    return parse_qs(raw, keep_blank_values=True)


def _form_first(form: dict[str, list[str]], key: str, default: str = "") -> str:
    values = form.get(key)
    if not values:
        return default
    return str(values[0])


def load_public_url(data_dir: Path, env_override: str = "") -> str | None:
    """Load canonical public origin (e.g. `https://example.com`) from env or git-ignored file.

    Returns None if not configured (OAuth disabled; static bearer continues unchanged).
    """
    raw = (env_override or os.getenv("SHM_PUBLIC_URL", "")).strip()
    if not raw:
        path = data_dir / "public_url.txt"
        if not path.is_file():
            return None
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                raw = stripped
                break
        if not raw:
            return None

    normalized = raw.rstrip("/")
    parsed = urlparse(normalized)
    if (
        parsed.scheme not in ("https", "http")
        or not parsed.netloc
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Invalid public URL: expected bare origin like 'https://example.com' with no path or query."
        )
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("Invalid public URL: non-loopback origins must use https://.")
    return normalized


def load_or_create_signing_key(data_dir: Path, env_override: str = "") -> str:
    """Load OAuth HS256 signing key from env or git-ignored file, creating one if absent."""
    env_key = (env_override or os.getenv("SHM_OAUTH_SIGNING_KEY", "")).strip()
    if env_key:
        if len(env_key) < 32:
            raise ValueError("SHM_OAUTH_SIGNING_KEY must be at least 32 characters.")
        return env_key

    path = data_dir / "oauth_signing_key.txt"
    if path.is_file():
        key = path.read_text(encoding="utf-8").strip()
        if len(key) < 32:
            raise ValueError(f"OAuth signing key in {path} is too short (need >= 32 chars).")
        return key

    key = secrets.token_urlsafe(48)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key + "\n", encoding="utf-8")
    return key


def load_static_client(data_dir: Path) -> dict[str, Any] | None:
    """Load optional pre-configured static OAuth client from env or git-ignored JSON file."""
    client_id = os.getenv("SHM_OAUTH_STATIC_CLIENT_ID", "").strip()
    client_secret = os.getenv("SHM_OAUTH_STATIC_CLIENT_SECRET", "").strip()
    client_name = os.getenv("SHM_OAUTH_STATIC_CLIENT_NAME", "Static OAuth Client").strip()
    redirects_raw = os.getenv("SHM_OAUTH_STATIC_CLIENT_REDIRECT_URIS", "").strip()
    if client_id:
        redirect_uris = [u.strip() for u in redirects_raw.split(",") if u.strip()]
        if redirect_uris and not all(_is_valid_redirect_uri(u) for u in redirect_uris):
            raise ValueError("SHM_OAUTH_STATIC_CLIENT_REDIRECT_URIS contains an invalid URI.")
        return {
            "client_id": client_id,
            "client_name": client_name or "Static OAuth Client",
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "client_secret_post" if client_secret else "none",
            "client_secret_hash": _sha256_hex(client_secret) if client_secret else None,
            "static": True,
        }

    path = data_dir / "oauth_static_client.json"
    if not path.is_file():
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    cid = str(raw.get("client_id", "")).strip()
    if not cid:
        return None
    redirect_uris = [str(u).strip() for u in raw.get("redirect_uris", []) if str(u).strip()]
    if redirect_uris and not all(_is_valid_redirect_uri(u) for u in redirect_uris):
        raise ValueError(f"Invalid redirect_uris in {path}.")
    secret_hash = raw.get("client_secret_hash")
    if not secret_hash and raw.get("client_secret"):
        secret_hash = _sha256_hex(str(raw["client_secret"]))
    return {
        "client_id": cid,
        "client_name": str(raw.get("client_name", "Static OAuth Client")).strip() or "Static OAuth Client",
        "redirect_uris": redirect_uris,
        "token_endpoint_auth_method": "client_secret_post" if secret_hash else "none",
        "client_secret_hash": str(secret_hash) if secret_hash else None,
        "static": True,
    }


@dataclass(frozen=True)
class VerifiedOAuthToken:
    client_id: str
    client_name: str
    scopes: frozenset[str]
    family_id: str
    expires_at: int


class OAuthServer:
    """Self-contained OAuth 2.1 authorization server for Smart Home Manager MCP."""

    def __init__(
        self,
        *,
        public_url: str,
        signing_key: str,
        store_path: Path,
        static_client: dict[str, Any] | None = None,
        access_token_ttl: int = ACCESS_TOKEN_TTL_SECONDS,
        refresh_token_ttl: int = REFRESH_TOKEN_TTL_SECONDS,
        dcr_max_clients: int = DEFAULT_DCR_MAX_CLIENTS,
        dcr_rate_limit_count: int = DEFAULT_DCR_RATE_LIMIT_COUNT,
        dcr_rate_limit_window: int = DEFAULT_DCR_RATE_LIMIT_WINDOW_SECONDS,
    ) -> None:
        self.issuer = public_url.rstrip("/")
        self.resource = f"{self.issuer}/mcp"
        self._signing_key = signing_key.encode("utf-8")
        self._store_path = Path(store_path)
        self._static_client = static_client
        self._access_token_ttl = access_token_ttl
        self._refresh_token_ttl = refresh_token_ttl
        self._dcr_max_clients = dcr_max_clients
        self._dcr_rate_limit_count = dcr_rate_limit_count
        self._dcr_rate_limit_window = dcr_rate_limit_window

        self._lock = threading.Lock()
        self._clients: dict[str, dict[str, Any]] = {}
        self._refresh_tokens: dict[str, dict[str, Any]] = {}
        self._revoked_families: set[str] = set()
        self._auth_codes: dict[str, dict[str, Any]] = {}
        self._csrf_tokens: dict[str, dict[str, Any]] = {}
        self._dcr_timestamps: dict[str, list[float]] = {}

        self._load_store()

    # ------------------------------------------------------------------
    # Persistence (hashed refresh tokens & registered clients only)
    # ------------------------------------------------------------------

    def _load_store(self) -> None:
        if not self._store_path.is_file():
            return
        try:
            data = json.loads(self._store_path.read_text(encoding="utf-8"))
        except Exception:
            logger.warning("Could not parse OAuth store %s; starting fresh.", self._store_path)
            return
        if isinstance(data.get("clients"), dict):
            self._clients = data["clients"]
        if isinstance(data.get("refresh_tokens"), dict):
            self._refresh_tokens = data["refresh_tokens"]
        if isinstance(data.get("revoked_families"), list):
            self._revoked_families = {str(x) for x in data["revoked_families"]}

    def _save_store_locked(self) -> None:
        self._store_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "clients": self._clients,
            "refresh_tokens": self._refresh_tokens,
            "revoked_families": sorted(self._revoked_families),
        }
        tmp_path = self._store_path.with_suffix(self._store_path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp_path.replace(self._store_path)

    def revoke_all_grants(self) -> int:
        """Instantly revoke every active OAuth grant/family (static bearer unaffected)."""
        with self._lock:
            families = {
                str(rec["family_id"])
                for rec in self._refresh_tokens.values()
                if rec.get("family_id")
            }
            self._revoked_families.update(families)
            count = len(self._refresh_tokens)
            self._refresh_tokens.clear()
            self._auth_codes.clear()
            self._csrf_tokens.clear()
            self._save_store_locked()
            return count

    # ------------------------------------------------------------------
    # JWT Signing & Verification (HS256, stdlib only)
    # ------------------------------------------------------------------

    def _sign_access_token(
        self,
        *,
        client_id: str,
        client_name: str,
        scopes: tuple[str, ...],
        family_id: str,
        now: int,
    ) -> tuple[str, int]:
        header = {"alg": "HS256", "typ": "at+jwt"}
        exp = now + self._access_token_ttl
        payload = {
            "iss": self.issuer,
            "sub": "nick",
            "aud": self.resource,
            "client_id": client_id,
            "client_name": client_name,
            "scope": " ".join(scopes),
            "fam": family_id,
            "iat": now,
            "exp": exp,
            "jti": secrets.token_urlsafe(12),
        }
        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = hmac.new(self._signing_key, signing_input, hashlib.sha256).digest()
        return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}", self._access_token_ttl

    def verify_access_token(self, token: str, now: int | None = None) -> VerifiedOAuthToken | None:
        """Verify an HS256 JWT access token: signature, iss, aud, exp, scope, and family revocation."""
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        try:
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            expected_sig = hmac.new(self._signing_key, signing_input, hashlib.sha256).digest()
            actual_sig = _b64url_decode(sig_b64)
            if not hmac.compare_digest(actual_sig, expected_sig):
                return None

            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            if header.get("alg") != "HS256":
                return None
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception:
            return None

        if payload.get("iss") != self.issuer:
            return None
        if payload.get("aud") != self.resource:
            return None

        current = int(time.time()) if now is None else now
        exp = payload.get("exp")
        if not isinstance(exp, int) or exp <= current:
            return None

        family_id = str(payload.get("fam", ""))
        if not family_id:
            return None
        with self._lock:
            if family_id in self._revoked_families:
                return None

        raw_scopes = str(payload.get("scope", "")).split()
        scopes = frozenset(s for s in raw_scopes if s in SUPPORTED_SCOPES_SET)
        if not scopes:
            return None

        client_id = str(payload.get("client_id", "")).strip()
        if not client_id:
            return None
        client_name = str(payload.get("client_name", client_id)).strip() or client_id

        return VerifiedOAuthToken(
            client_id=client_id,
            client_name=client_name,
            scopes=scopes,
            family_id=family_id,
            expires_at=exp,
        )

    # ------------------------------------------------------------------
    # Client / Scope / Resource Helpers
    # ------------------------------------------------------------------

    def _get_client_locked(self, client_id: str) -> dict[str, Any] | None:
        if self._static_client and self._static_client["client_id"] == client_id:
            return self._static_client
        return self._clients.get(client_id)

    def _redirect_uri_allowed(self, client: dict[str, Any], redirect_uri: str) -> bool:
        if not _is_valid_redirect_uri(redirect_uri):
            return False
        allowed = client.get("redirect_uris") or []
        if allowed:
            return redirect_uri in allowed
        # Static client with no explicit redirect list defaults to Google's OAuth redirect host
        if client.get("static"):
            parsed = urlparse(redirect_uri)
            return (
                parsed.scheme == "https"
                and parsed.netloc == "oauth-redirect.googleusercontent.com"
                and (parsed.path.startswith("/r/") or parsed.path.startswith("/a/"))
            )
        return False

    @staticmethod
    def _parse_scopes(raw_scope: str | None) -> tuple[str, ...] | None:
        if raw_scope is None or not raw_scope.strip():
            return DEFAULT_SCOPES
        requested = [s for s in raw_scope.strip().split() if s]
        if any(s not in ACCEPTED_SCOPES_SET for s in requested):
            return None
        granted = tuple(s for s in SUPPORTED_SCOPES if s in requested)
        if not granted:
            # e.g. client asked only for `offline_access`
            return DEFAULT_SCOPES
        return granted

    def _normalize_resource(self, raw_resource: str | None) -> str | None:
        if raw_resource is None or not raw_resource.strip():
            return self.resource
        cleaned = raw_resource.strip().rstrip("/")
        if cleaned in (self.resource, self.issuer):
            return self.resource
        return None

    def _revoke_family_locked(self, family_id: str) -> None:
        self._revoked_families.add(family_id)
        for rec in self._refresh_tokens.values():
            if rec.get("family_id") == family_id:
                rec["revoked"] = True

    def _prune_stale_dcr_clients_locked(self, now: float) -> None:
        """Prune unused dynamic clients older than 24 hours before rejecting on client cap."""
        active_client_ids = {
            str(rec.get("client_id"))
            for rec in self._refresh_tokens.values()
            if not rec.get("revoked")
        }
        cutoff = now - STALE_UNUSED_DCR_SECONDS
        stale = [
            cid
            for cid, rec in self._clients.items()
            if cid not in active_client_ids and float(rec.get("created_at", 0)) < cutoff
        ]
        for cid in stale:
            self._clients.pop(cid, None)

    # ------------------------------------------------------------------
    # HTTP Route Handlers
    # ------------------------------------------------------------------

    async def protected_resource_metadata(self, _request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "resource": self.resource,
                "authorization_servers": [self.issuer],
                "scopes_supported": list(SUPPORTED_SCOPES),
                "bearer_methods_supported": ["header"],
            },
            headers={"Cache-Control": "no-store"},
        )

    async def authorization_server_metadata(self, _request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "issuer": self.issuer,
                "authorization_endpoint": f"{self.issuer}/oauth/authorize",
                "token_endpoint": f"{self.issuer}/oauth/token",
                "registration_endpoint": f"{self.issuer}/oauth/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": [
                    "none",
                    "client_secret_post",
                    "client_secret_basic",
                ],
                "scopes_supported": [*SUPPORTED_SCOPES, "offline_access"],
            },
            headers={"Cache-Control": "no-store"},
        )

    async def register_client(self, request: Request) -> JSONResponse:
        """RFC 7591 Dynamic Client Registration (rate-limited & capped; grants no access)."""
        now = time.time()
        ip = get_client_ip(request)
        with self._lock:
            cutoff = now - self._dcr_rate_limit_window
            recent = [t for t in self._dcr_timestamps.get(ip, []) if t >= cutoff]
            self._dcr_timestamps[ip] = recent
            if len(recent) >= self._dcr_rate_limit_count:
                return JSONResponse(
                    {"error": "too_many_requests", "error_description": "DCR rate limit exceeded."},
                    status_code=429,
                    headers={"Cache-Control": "no-store"},
                )
            if len(self._clients) >= self._dcr_max_clients:
                self._prune_stale_dcr_clients_locked(now)
            if len(self._clients) >= self._dcr_max_clients:
                return JSONResponse(
                    {
                        "error": "invalid_client_metadata",
                        "error_description": "Maximum registered OAuth clients reached.",
                    },
                    status_code=429,
                    headers={"Cache-Control": "no-store"},
                )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "Body must be JSON."},
                status_code=400,
            )
        if not isinstance(body, dict):
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "Body must be a JSON object."},
                status_code=400,
            )

        redirect_uris = body.get("redirect_uris")
        if (
            not isinstance(redirect_uris, list)
            or not redirect_uris
            or len(redirect_uris) > 10
            or not all(_is_valid_redirect_uri(u) for u in redirect_uris)
        ):
            return JSONResponse(
                {
                    "error": "invalid_redirect_uri",
                    "error_description": "redirect_uris must be a non-empty list of valid https:// or loopback URIs.",
                },
                status_code=400,
            )

        auth_method = str(body.get("token_endpoint_auth_method", "none")).strip()
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            return JSONResponse(
                {
                    "error": "invalid_client_metadata",
                    "error_description": "Unsupported token_endpoint_auth_method.",
                },
                status_code=400,
            )

        client_name = str(body.get("client_name", "MCP OAuth Client")).strip()[:120] or "MCP OAuth Client"
        client_id = f"dcr_{secrets.token_urlsafe(18)}"
        client_secret: str | None = None
        client_secret_hash: str | None = None
        if auth_method != "none":
            client_secret = secrets.token_urlsafe(32)
            client_secret_hash = _sha256_hex(client_secret)

        record = {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": list(redirect_uris),
            "token_endpoint_auth_method": auth_method,
            "client_secret_hash": client_secret_hash,
            "created_at": int(now),
        }

        with self._lock:
            if len(self._clients) >= self._dcr_max_clients:
                self._prune_stale_dcr_clients_locked(now)
            if len(self._clients) >= self._dcr_max_clients:
                return JSONResponse(
                    {
                        "error": "invalid_client_metadata",
                        "error_description": "Maximum registered OAuth clients reached.",
                    },
                    status_code=429,
                )
            self._dcr_timestamps.setdefault(ip, []).append(now)
            self._clients[client_id] = record
            self._save_store_locked()

        resp: dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": int(now),
            "client_name": client_name,
            "redirect_uris": list(redirect_uris),
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        }
        if client_secret is not None:
            resp["client_secret"] = client_secret
            resp["client_secret_expires_at"] = 0

        return JSONResponse(resp, status_code=201, headers={"Cache-Control": "no-store"})

    async def authorize_get(self, request: Request) -> Response:
        """Render CSRF-protected consent form (protected externally by Cloudflare Access PIN)."""
        q = request.query_params
        response_type = q.get("response_type", "")
        client_id = q.get("client_id", "").strip()
        redirect_uri = q.get("redirect_uri", "").strip()
        state = q.get("state", "")
        code_challenge = q.get("code_challenge", "").strip()
        code_challenge_method = q.get("code_challenge_method", "").strip()
        raw_scope = q.get("scope")
        raw_resource = q.get("resource")

        with self._lock:
            client = self._get_client_locked(client_id)

        if client is None:
            return HTMLResponse("Invalid client_id.", status_code=400)
        if not self._redirect_uri_allowed(client, redirect_uri):
            return HTMLResponse("Invalid redirect_uri.", status_code=400)

        def _error_redirect(error: str, description: str) -> RedirectResponse:
            params: dict[str, str] = {"error": error, "error_description": description}
            if state:
                params["state"] = state
            sep = "&" if "?" in redirect_uri else "?"
            return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)

        if response_type != "code":
            return _error_redirect("unsupported_response_type", "Only response_type=code is supported.")
        if code_challenge_method != "S256" or len(code_challenge) < 43:
            return _error_redirect("invalid_request", "PKCE S256 code_challenge is required.")

        scopes = self._parse_scopes(raw_scope)
        if scopes is None:
            return _error_redirect(
                "invalid_scope",
                f"Requested scope must be a subset of: {' '.join(SUPPORTED_SCOPES)}.",
            )

        resource = self._normalize_resource(raw_resource)
        if resource is None:
            return _error_redirect("invalid_target", "Requested resource does not match this MCP server.")

        csrf_token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self._lock:
            self._prune_ephemeral_locked(now)
            self._csrf_tokens[csrf_token] = {
                "client_id": client_id,
                "client_name": str(client.get("client_name", client_id)),
                "redirect_uri": redirect_uri,
                "state": state,
                "code_challenge": code_challenge,
                "scopes": list(scopes),
                "resource": resource,
                "expires_at": now + CSRF_TOKEN_TTL_SECONDS,
            }

        escaped_name = html.escape(str(client.get("client_name", client_id)))
        escaped_id = html.escape(client_id)
        escaped_resource = html.escape(resource)
        redirect_host = html.escape(urlparse(redirect_uri).netloc or redirect_uri)
        scope_items = []
        for s in scopes:
            desc = (
                "Read LAN devices, groups, schedules, enforcement status, and audit log"
                if s == SCOPE_READ
                else "Pause/unpause devices & groups, edit groups/schedules, run discovery, panic release (protected devices stay protected)"
            )
            scope_items.append(
                f'<label style="display:block;margin:10px 0;">'
                f'<input type="checkbox" name="scope" value="{html.escape(s)}" checked> '
                f'<strong>{html.escape(s)}</strong> — {html.escape(desc)}</label>'
            )

        page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light only">
<title>Approve Smart Home Manager MCP</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 520px; margin: 48px auto; padding: 0 16px; color: #111; }}
  .card {{ border: 1px solid #d0d7de; border-radius: 10px; padding: 24px; }}
  .muted {{ color: #57606a; font-size: 0.9rem; }}
  .actions {{ margin-top: 20px; display: flex; gap: 12px; }}
  button {{ padding: 10px 18px; border-radius: 6px; border: 1px solid #d0d7de; cursor: pointer; font-size: 1rem; }}
  button.approve {{ background: #1f6feb; color: #fff; border-color: #1f6feb; }}
</style>
</head>
<body>
<div class="card">
  <h2>Approve Smart Home Manager MCP</h2>
  <p><strong>Client:</strong> {escaped_name} <span class="muted">({escaped_id})</span></p>
  <p class="muted"><strong>Redirect host:</strong> {redirect_host}</p>
  <p class="muted"><strong>Resource:</strong> {escaped_resource}</p>
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <p><strong>Permissions to grant:</strong></p>
    {"".join(scope_items)}
    <div class="actions">
      <button class="approve" type="submit" name="decision" value="approve">Approve</button>
      <button type="submit" name="decision" value="deny">Deny</button>
    </div>
  </form>
</div>
</body>
</html>"""
        return HTMLResponse(
            page,
            headers={
                "Cache-Control": "no-store",
                "X-Frame-Options": "DENY",
                # Note: omit form-action 'self' because Chromium/Edge enforces form-action on
                # the 302 redirect target (https://oauth-redirect.googleusercontent.com/...).
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            },
        )

    async def authorize_post(self, request: Request) -> Response:
        """Process consent form approval/denial and issue a single-use PKCE auth code."""
        form = await _read_urlencoded_form(request)
        csrf_token = _form_first(form, "csrf_token").strip()
        decision = _form_first(form, "decision").strip()
        now = int(time.time())

        with self._lock:
            pending = self._csrf_tokens.pop(csrf_token, None)
        if not pending or pending["expires_at"] <= now:
            logger.warning("OAuth authorize_post rejected (missing/expired CSRF token).")
            return HTMLResponse(
                "Authorization session expired or invalid. Please restart sign-in.",
                status_code=400,
            )

        redirect_uri: str = pending["redirect_uri"]
        state: str = pending["state"]
        sep = "&" if "?" in redirect_uri else "?"

        if decision != "approve":
            params: dict[str, str] = {"error": "access_denied", "error_description": "User denied authorization."}
            if state:
                params["state"] = state
            return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)

        selected_raw = [str(v).strip() for v in form.get("scope", []) if str(v).strip()]
        requested_set = set(pending["scopes"])
        granted = tuple(s for s in SUPPORTED_SCOPES if s in selected_raw and s in requested_set)
        if not granted:
            params = {"error": "invalid_scope", "error_description": "No valid scopes selected."}
            if state:
                params["state"] = state
            return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)

        code = secrets.token_urlsafe(32)
        with self._lock:
            self._auth_codes[_sha256_hex(code)] = {
                "client_id": pending["client_id"],
                "client_name": pending["client_name"],
                "redirect_uri": redirect_uri,
                "code_challenge": pending["code_challenge"],
                "scopes": list(granted),
                "resource": pending["resource"],
                "expires_at": now + AUTH_CODE_TTL_SECONDS,
                "used": False,
                "family_id": None,
            }

        params = {"code": code}
        if state:
            params["state"] = state
        logger.info(
            "OAuth authorize approved client=%s scopes=%s",
            pending["client_id"],
            ",".join(granted),
        )
        return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)

    async def token_endpoint(self, request: Request) -> JSONResponse:
        """Exchange authorization_code or refresh_token for audience-bound JWT + rotated refresh token."""
        form = await _read_urlencoded_form(request)
        grant_type = _form_first(form, "grant_type").strip()

        client_id, client_secret = self._extract_client_credentials(request, form)
        if not client_id:
            return self._token_error("invalid_client", "Missing client_id.", status_code=401)

        with self._lock:
            client = self._get_client_locked(client_id)
        if client is None:
            return self._token_error("invalid_client", "Unknown client_id.", status_code=401)

        expected_secret_hash = client.get("client_secret_hash")
        if expected_secret_hash:
            if not client_secret or not hmac.compare_digest(_sha256_hex(client_secret), expected_secret_hash):
                return self._token_error("invalid_client", "Invalid client_secret.", status_code=401)

        if grant_type == "authorization_code":
            return self._handle_auth_code_grant(client_id, form)
        if grant_type == "refresh_token":
            return self._handle_refresh_token_grant(client_id, form)
        return self._token_error("unsupported_grant_type", "Supported grants: authorization_code, refresh_token.")

    def _handle_auth_code_grant(self, client_id: str, form: dict[str, list[str]]) -> JSONResponse:
        code = _form_first(form, "code").strip()
        redirect_uri = _form_first(form, "redirect_uri").strip()
        code_verifier = _form_first(form, "code_verifier").strip()
        raw_resource = _form_first(form, "resource") if "resource" in form else None
        if raw_resource is not None and self._normalize_resource(raw_resource) is None:
            return self._token_error("invalid_target", "Requested resource does not match this MCP server.")

        if not code or not code_verifier:
            return self._token_error("invalid_request", "Missing code or code_verifier.")

        now = int(time.time())
        code_hash = _sha256_hex(code)
        with self._lock:
            record = self._auth_codes.get(code_hash)
            if not record or record["expires_at"] <= now:
                return self._token_error("invalid_grant", "Authorization code is invalid or expired.")
            if record["used"]:
                # Code replay: revoke the token family issued from this code
                if record.get("family_id"):
                    self._revoke_family_locked(str(record["family_id"]))
                    self._save_store_locked()
                return self._token_error("invalid_grant", "Authorization code already used.")
            if record["client_id"] != client_id or record["redirect_uri"] != redirect_uri:
                return self._token_error("invalid_grant", "Authorization code client_id or redirect_uri mismatch.")

            try:
                verifier_bytes = code_verifier.encode("ascii")
            except UnicodeEncodeError:
                return self._token_error("invalid_grant", "PKCE code_verifier contains invalid characters.")
            computed_challenge = _b64url_encode(hashlib.sha256(verifier_bytes).digest())
            if not hmac.compare_digest(computed_challenge, record["code_challenge"]):
                return self._token_error("invalid_grant", "PKCE code_verifier verification failed.")

            record["used"] = True
            scopes = tuple(record["scopes"])
            client_name = str(record.get("client_name", client_id))
            family_id = secrets.token_urlsafe(16)
            record["family_id"] = family_id
            refresh_token = secrets.token_urlsafe(40)
            self._refresh_tokens[_sha256_hex(refresh_token)] = {
                "family_id": family_id,
                "client_id": client_id,
                "client_name": client_name,
                "scopes": list(scopes),
                "resource": record["resource"],
                "issued_at": now,
                "expires_at": now + self._refresh_token_ttl,
                "used": False,
                "revoked": False,
            }
            self._save_store_locked()

        access_token, expires_in = self._sign_access_token(
            client_id=client_id,
            client_name=client_name,
            scopes=scopes,
            family_id=family_id,
            now=now,
        )
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "refresh_token": refresh_token,
                "scope": " ".join(scopes),
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    def _handle_refresh_token_grant(self, client_id: str, form: dict[str, list[str]]) -> JSONResponse:
        raw_refresh = _form_first(form, "refresh_token").strip()
        if not raw_refresh:
            return self._token_error("invalid_request", "Missing refresh_token.")

        raw_resource = _form_first(form, "resource") if "resource" in form else None
        if raw_resource is not None and self._normalize_resource(raw_resource) is None:
            return self._token_error("invalid_target", "Requested resource does not match this MCP server.")

        now = int(time.time())
        token_hash = _sha256_hex(raw_refresh)

        with self._lock:
            rec = self._refresh_tokens.get(token_hash)
            if not rec:
                return self._token_error("invalid_grant", "Unknown refresh_token.")

            family_id = str(rec["family_id"])
            if rec.get("used") or rec.get("revoked") or family_id in self._revoked_families:
                self._revoke_family_locked(family_id)
                self._save_store_locked()
                return self._token_error("invalid_grant", "Refresh token reuse detected; token family revoked.")

            if rec["expires_at"] <= now or rec["client_id"] != client_id:
                if rec["client_id"] != client_id:
                    self._revoke_family_locked(family_id)
                    self._save_store_locked()
                return self._token_error("invalid_grant", "Refresh token is expired or client mismatch.")

            granted_scopes = tuple(rec["scopes"])
            req_scope_raw = _form_first(form, "scope").strip() if "scope" in form else ""
            if req_scope_raw:
                requested = self._parse_scopes(req_scope_raw)
                if requested is None or not set(requested).issubset(set(granted_scopes)):
                    return self._token_error("invalid_scope", "Cannot expand scopes on refresh.")
                scopes = requested
            else:
                scopes = granted_scopes

            rec["used"] = True
            client_name = str(rec.get("client_name", client_id))
            new_refresh = secrets.token_urlsafe(40)
            self._refresh_tokens[_sha256_hex(new_refresh)] = {
                "family_id": family_id,
                "client_id": client_id,
                "client_name": client_name,
                "scopes": list(scopes),
                "resource": rec["resource"],
                "issued_at": now,
                "expires_at": now + self._refresh_token_ttl,
                "used": False,
                "revoked": False,
            }
            self._save_store_locked()

        access_token, expires_in = self._sign_access_token(
            client_id=client_id,
            client_name=client_name,
            scopes=scopes,
            family_id=family_id,
            now=now,
        )
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "refresh_token": new_refresh,
                "scope": " ".join(scopes),
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    @staticmethod
    def _extract_client_credentials(
        request: Request, form: dict[str, list[str]]
    ) -> tuple[str | None, str | None]:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
                if ":" in decoded:
                    cid, csec = decoded.split(":", 1)
                    return unquote_plus(cid).strip() or None, unquote_plus(csec)
            except Exception:
                return None, None
        cid = _form_first(form, "client_id").strip() or None
        csec = _form_first(form, "client_secret") or None
        return cid, csec

    @staticmethod
    def _token_error(error: str, description: str, status_code: int = 400) -> JSONResponse:
        return JSONResponse(
            {"error": error, "error_description": description},
            status_code=status_code,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    def _prune_ephemeral_locked(self, now: int) -> None:
        self._csrf_tokens = {k: v for k, v in self._csrf_tokens.items() if v["expires_at"] > now}
        self._auth_codes = {k: v for k, v in self._auth_codes.items() if v["expires_at"] > now}

    def build_router(self) -> APIRouter:
        router = APIRouter()
        router.add_api_route(
            "/.well-known/oauth-protected-resource",
            self.protected_resource_metadata,
            methods=["GET"],
        )
        router.add_api_route(
            "/.well-known/oauth-protected-resource/mcp",
            self.protected_resource_metadata,
            methods=["GET"],
        )
        router.add_api_route(
            "/.well-known/oauth-authorization-server",
            self.authorization_server_metadata,
            methods=["GET"],
        )
        router.add_api_route("/oauth/register", self.register_client, methods=["POST"])
        router.add_api_route("/oauth/authorize", self.authorize_get, methods=["GET"])
        router.add_api_route("/oauth/authorize", self.authorize_post, methods=["POST"])
        router.add_api_route("/oauth/token", self.token_endpoint, methods=["POST"])
        return router
