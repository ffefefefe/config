import ipaddress
import re
from urllib.parse import parse_qs, unquote

from parser import (
    decode_vmess,
    parse_ss,
    parse_uri,
    scheme_of,
    vmess_is_uri_style,
)

TRANSPORT_ALIASES = {"splithttp": "xhttp"}
_BAD_SUFFIXES = (".localhost", ".local", ".invalid", ".test", ".example")
_EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")
_PLACEHOLDER_SECRETS = {
    "uuid",
    "your-uuid",
    "your_uuid",
    "youruuid",
    "your-id",
    "yourid",
    "password",
    "your-password",
    "your_password",
    "yourpassword",
}
_UUID_SHAPE_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_MASKED_UUID_RE = re.compile(r"^[x*]{8}-[x*]{4}-[x*]{4}-[x*]{4}-[x*]{12}$")


def normalise_transport(value):
    value = (value or "tcp").strip().lower() or "tcp"
    return TRANSPORT_ALIASES.get(value, value)


def is_bad_host(host):
    host = host.strip().strip("[]").lower().rstrip(".")
    if not host:
        return True
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        address = None
    if address is not None:
        return not address.is_global or address.is_multicast
    if host == "localhost" or host.endswith(_BAD_SUFFIXES):
        return True
    for domain in _EXAMPLE_DOMAINS:
        if host == domain or host.endswith("." + domain):
            return True
    return "." not in host


def is_placeholder_secret(value):
    value = value.strip().lower()
    if not value:
        return True
    if value in _PLACEHOLDER_SECRETS or _MASKED_UUID_RE.match(value):
        return True
    if _UUID_SHAPE_RE.match(value):
        digits = set(value.replace("-", ""))
        return len(digits) == 1
    return False


def _first(query, key):
    values = query.get(key) or [""]
    return values[0].strip().lower()


def reject_reason(link, settings):
    scheme = scheme_of(link)
    try:
        if scheme == "ss":
            info = parse_ss(link)
            if settings.ss_methods and info.method.lower() not in settings.ss_methods:
                return "ss_method"
            host, secret, transport, query = info.host, info.password, None, {}
        elif scheme == "vmess" and not vmess_is_uri_style(link):
            data = decode_vmess(link)
            host = str(data["add"])
            secret = str(data["id"])
            transport = normalise_transport(str(data.get("net") or ""))
            query = {}
        else:
            parts = parse_uri(link)
            host = parts.host
            secret = unquote(parts.userinfo)
            query = parse_qs(parts.query, keep_blank_values=True)
            transport = normalise_transport(_first(query, "type"))
    except (ValueError, KeyError, TypeError):
        return "unreadable"
    excluded = {normalise_transport(name) for name in settings.exclude_transports}
    if transport is not None and transport in excluded:
        return "transport"
    if settings.drop_obvious_bad:
        if is_bad_host(host):
            return "bad_host"
        if is_placeholder_secret(secret):
            return "bad_secret"
        if scheme == "vless" and _first(query, "security") == "reality" and not _first(query, "pbk"):
            return "reality_key"
    return None
