"""
Request-level protections shared by every route (Phase 3D).

1. Cross-site request forgery (CSRF) and login CSRF
   ------------------------------------------------
   The session cookie is SameSite=Lax, which already stops another site from
   *using* a signed-in visitor's session in a cross-site POST. It does nothing
   for LOGIN CSRF: a hostile page can make a visitor's browser POST the
   attacker's own email and password to /api/login (no cookie is needed for
   that), silently signing the visitor into the attacker's account. Before
   this module, /api/login also accepted a `text/plain` body -- the one
   content type a cross-site <form> or no-CORS fetch can send with a JSON
   payload.

   Every state-changing request (POST, PUT, PATCH, DELETE) now passes two
   checks before any route code runs:

   a) Origin. Browsers attach an Origin header to every cross-origin POST and
      to same-origin POSTs as well (all current Chrome, Edge, Firefox, Safari).
        - Origin present  -> it must be this site (same host as the request,
          https -- or http when the request itself is plain http, i.e. local
          development) or listed in APP_BASE_URL / ALLOWED_ORIGINS.
          "Origin: null" (sandboxed iframes, data: URLs, some redirects) is
          refused.
        - Origin absent   -> Sec-Fetch-Site, when sent, must be "same-origin"
          or "none" (typed URL / bookmark). "same-site" is refused too: a
          sibling subdomain is not necessarily ours.
        - Both absent     -> a Referer, when sent, must be this site.
        - None of the three -> the request did not come from a browser page
          (curl, server-to-server, the test client). Those can't carry a
          victim's cookies or act on a victim's behalf, so they are allowed;
          they still face authentication and rate limits like anyone else.

   b) Content type. A request that carries a body must declare
      `application/json`. Browsers cannot send that cross-site without a CORS
      preflight, and this app grants no CORS, so a hostile page can no longer
      deliver a JSON body at all. Body-less requests (POST /api/logout) need no
      content type.

   Refusals are 403 {"code": "origin_rejected"} and 415
   {"code": "unsupported_media_type"}, never cached, and logged without
   cookies, bodies or credentials.

2. The client's IP address, for rate limiting
   -------------------------------------------
   X-Forwarded-For is a request header: anyone can send any value. The old
   code trusted its FIRST entry, so an attacker could rotate fake IPs and
   never hit a per-IP limit. client_ip() now trusts a forwarding header only
   when the deployment says which one its proxy controls:

     CLIENT_IP_HEADER=x-vercel-forwarded-for   (recommended on Vercel)

   Vercel documents that it overwrites X-Forwarded-For and sets
   x-real-ip / x-vercel-forwarded-for to the client's public IP and does not
   forward external values, to prevent spoofing. When the VERCEL=1 system
   variable is present and CLIENT_IP_HEADER isn't set, x-vercel-forwarded-for
   is used automatically. Everywhere else (local development, tests, any
   other host) only the TCP peer address is used, and forwarding headers are
   ignored. If a configured header ever holds a list, the RIGHT-most entry
   is used -- the one appended by the trusted proxy, not by the client. The
   value must parse as an IP address or it is ignored. IPv6 clients are
   grouped by /64, since one subscriber normally controls a whole /64.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from typing import Optional
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse

logger = logging.getLogger("zoey.security")

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_NO_STORE = {"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


# ---------------------------------------------------------------------------
# Origins
# ---------------------------------------------------------------------------

def normalize_origin(value: Optional[str]) -> Optional[tuple[str, str]]:
    """'https://Example.com:443/path' -> ('https', 'example.com').
    Returns None for anything that isn't an http(s) origin."""
    if not value or value.strip().lower() == "null":
        return None
    try:
        parts = urlsplit(value.strip())
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"   # IPv6 literal, as it appears in a Host header
    netloc = host if port in (None, _DEFAULT_PORTS[scheme]) else f"{host}:{port}"
    return scheme, netloc


def configured_origins() -> set[tuple[str, str]]:
    """APP_BASE_URL plus the comma-separated ALLOWED_ORIGINS, read at call time."""
    values = [os.environ.get("APP_BASE_URL", "")] + os.environ.get("ALLOWED_ORIGINS", "").split(",")
    return {o for o in (normalize_origin(v) for v in values) if o}


def _request_netloc(request: Request) -> str:
    host = (request.headers.get("host") or "").strip().lower()
    scheme = request.url.scheme
    for s, port in _DEFAULT_PORTS.items():   # "example.com:443" == "example.com"
        if host.endswith(f":{port}") and scheme == s:
            host = host[: -len(f":{port}")]
    return host


def origin_allowed(origin: Optional[str], request: Request) -> bool:
    parsed = normalize_origin(origin)
    if parsed is None:
        return False
    if parsed in configured_origins():
        return True
    scheme, netloc = parsed
    if netloc != _request_netloc(request):
        return False
    # Same host: https always; plain http only when this request is itself
    # plain http (local development). Stops an http:// page on our own host
    # (e.g. injected on hostile Wi-Fi) from posting to the https site.
    return scheme == "https" or scheme == request.url.scheme


def _reject(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"ok": False, "success": False, "message": message, "code": code},
                        headers=_NO_STORE)


def check_request(request: Request) -> Optional[JSONResponse]:
    """Returns a refusal response for a cross-site or wrongly-typed
    state-changing request, or None to let it through."""
    if request.method not in UNSAFE_METHODS:
        return None

    origin = request.headers.get("origin")
    fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    referer = request.headers.get("referer")
    if origin is not None:
        verdict, why = origin_allowed(origin, request), "origin"
    elif fetch_site:
        verdict, why = fetch_site in ("same-origin", "none"), "sec-fetch-site"
    elif referer:
        verdict, why = origin_allowed(referer, request), "referer"
    else:
        verdict, why = True, "non-browser"
    if not verdict:
        logger.warning("refused %s %s: cross-site request (%s; origin=%r sec-fetch-site=%r)",
                       request.method, request.url.path, why, normalize_origin(origin), fetch_site or None)
        return _reject(403, "origin_rejected", "This request couldn't be verified. Please reload the page and try again.")

    has_body = (request.headers.get("content-length") not in (None, "", "0")) or "transfer-encoding" in request.headers
    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if (has_body or content_type) and content_type != "application/json":
        logger.warning("refused %s %s: content-type %r", request.method, request.url.path, content_type or None)
        return _reject(415, "unsupported_media_type", "Unsupported request format. Please reload the page and try again.")
    return None


# ---------------------------------------------------------------------------
# Client IP
# ---------------------------------------------------------------------------

def trusted_ip_header() -> str:
    header = os.environ.get("CLIENT_IP_HEADER", "").strip().lower()
    if not header and os.environ.get("VERCEL", "").strip() == "1":
        header = "x-vercel-forwarded-for"
    return header


def _parse_ip(value: str) -> Optional[str]:
    value = (value or "").strip()
    if value.startswith("[") and "]" in value:     # "[2001:db8::1]:443"
        value = value[1: value.index("]")]
    elif value.count(":") == 1:                    # "203.0.113.5:1234"
        value = value.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.version == 6:
        if ip.ipv4_mapped is not None:             # "::ffff:203.0.113.7" is an IPv4 client
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


def client_ip(request: Request) -> str:
    header = trusted_ip_header()
    if header:
        raw = request.headers.get(header, "")
        if raw:
            parsed = _parse_ip(raw.split(",")[-1])
            if parsed:
                return parsed
    peer = request.client.host if request.client else ""
    return _parse_ip(peer) or "unknown"
