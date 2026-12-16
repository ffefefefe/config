import json
import re
from urllib.parse import parse_qsl, unquote

from parser import (
    decode_vmess,
    parse_ss,
    parse_uri,
    scheme_of,
    vmess_is_uri_style,
)

_UUID_RE = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")


def _lower_if_uuid(value):
    return value.lower() if _UUID_RE.fullmatch(value) else value


def _uri_key(link):
    parts = parse_uri(link)
    query = sorted(parse_qsl(parts.query, keep_blank_values=True))
    userinfo = _lower_if_uuid(unquote(parts.userinfo))
    return json.dumps(
        [
            parts.scheme,
            userinfo,
            parts.host.lower(),
            parts.port,
            unquote(parts.path).strip("/"),
            query,
        ],
        ensure_ascii=False,
    )


def _vmess_key(link):
    data = decode_vmess(link)
    normalised = {}
    for key, value in data.items():
        if key == "ps" or value is None:
            continue
        if isinstance(value, str):
            value = value.strip()
        else:
            value = json.dumps(value, sort_keys=True, separators=(",", ":"))
        if value == "":
            continue
        normalised[key] = value
    if "add" in normalised:
        normalised["add"] = normalised["add"].lower()
    if "port" in normalised:
        try:
            normalised["port"] = str(int(float(normalised["port"])))
        except ValueError:
            pass
    if "id" in normalised:
        normalised["id"] = _lower_if_uuid(normalised["id"])
    return json.dumps(["vmess", sorted(normalised.items())], ensure_ascii=False)


def _ss_key(link):
    info = parse_ss(link)
    return json.dumps(
        ["ss", info.method.lower(), info.password, info.host.lower(), info.port, list(info.query)],
        ensure_ascii=False,
    )


def connection_key(link):
    scheme = scheme_of(link)
    if scheme == "vmess":
        if vmess_is_uri_style(link):
            return _uri_key(link)
        return _vmess_key(link)
    if scheme in ("vless", "trojan"):
        return _uri_key(link)
    if scheme == "ss":
        return _ss_key(link)
    raise ValueError("پروتکل پشتیبانی نمی‌شود")


def deduplicate(links):
    seen = set()
    unique = []
    duplicates = 0
    for link in links:
        key = connection_key(link)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(link)
    return unique, duplicates
