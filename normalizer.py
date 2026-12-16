import base64
import json
from urllib.parse import quote

from deduplicator import connection_key
from parser import decode_vmess, scheme_of, split_fragment, vmess_is_uri_style


def display_name(prefix, index, channel=""):
    if channel:
        return f"{prefix} {channel} {index}"
    return f"{prefix} {index}"


def rename(link, name):
    scheme = scheme_of(link)
    if scheme == "vmess" and not vmess_is_uri_style(link):
        data = decode_vmess(link)
        data["ps"] = name
        payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        return "vmess://" + base64.b64encode(payload.encode("utf-8")).decode("ascii")
    if scheme in ("vmess", "vless", "trojan", "ss"):
        base, _ = split_fragment(link)
        return f"{base}#{quote(name, safe='')}"
    raise ValueError("پروتکل پشتیبانی نمی‌شود")


def rename_all(links, prefix, start=1, channels=None):
    renamed = []
    skipped = 0
    index = start
    for position, link in enumerate(links):
        channel = channels[position] if channels else ""
        try:
            candidate = rename(link, display_name(prefix, index, channel))
            if connection_key(candidate) != connection_key(link):
                raise ValueError("اطلاعات اتصال پس از تغییر نام تغییر کرد")
        except (ValueError, TypeError):
            skipped += 1
            continue
        renamed.append(candidate)
        index += 1
    return renamed, skipped
