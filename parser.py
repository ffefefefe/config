import base64
import html
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote

SCHEMES = ("vless", "vmess", "trojan", "ss")

_BODY_CHAR = r"[\x21\x24-\x26\x28-\x3b\x3d\x3f-\x5b\x5d\x5f\x61-\x7a\x7e]"
_NEXT_SCHEME = r"(?i:vless|vmess|trojan|ss)://"
_CONFIG_RE = re.compile(
    r"(?P<scheme>(?i:vless|vmess|trojan)|(?<![A-Za-z0-9])(?i:ss))://"
    r"(?P<body>(?:(?!" + _NEXT_SCHEME + r")" + _BODY_CHAR + r")+)"
    r"(?:#(?P<frag>(?:(?!" + _NEXT_SCHEME + r")\S)*))?"
)
_ZERO_WIDTH_RE = re.compile("[\u200b\u2060\ufeff]")
_TRAILING_PUNCT = ".,;:!?)]}>*"
_HOSTPORT_RE = re.compile(
    r"^(?P<host>\[[0-9A-Za-z:.%]+\]|[A-Za-z0-9._~-]+):(?P<port>[0-9]{1,5})$"
)
_METHOD_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@dataclass(frozen=True)
class UriParts:
    scheme: str
    userinfo: str
    host: str
    port: int
    path: str
    query: str


@dataclass(frozen=True)
class SSInfo:
    method: str
    password: str
    host: str
    port: int
    query: tuple


def scheme_of(link):
    return link.partition("://")[0].lower()


def split_fragment(link):
    base, _, fragment = link.partition("#")
    return base, fragment


def b64decode_loose(data):
    data = unquote(data).strip()
    data = re.sub(r"\s+", "", data)
    data = data.replace("-", "+").replace("_", "/").rstrip("=")
    if not data or len(data) % 4 == 1:
        raise ValueError("base64 نامعتبر")
    data += "=" * (-len(data) % 4)
    return base64.b64decode(data, validate=True)


def _split_hostport(value):
    match = _HOSTPORT_RE.match(value)
    if not match:
        raise ValueError("host:port نامعتبر")
    port = int(match.group("port"))
    if not 1 <= port <= 65535:
        raise ValueError("پورت نامعتبر")
    return match.group("host"), port


def parse_uri(link):
    scheme, sep, rest = link.partition("://")
    if not sep:
        raise ValueError("scheme وجود ندارد")
    rest = rest.partition("#")[0]
    rest, _, query = rest.partition("?")
    authority, _, path = rest.partition("/")
    userinfo, at, hostport = authority.rpartition("@")
    if not at or not userinfo:
        raise ValueError("userinfo وجود ندارد")
    host, port = _split_hostport(hostport)
    return UriParts(scheme.lower(), userinfo, host, port, path, query)


def parse_ss(link):
    rest = link.partition("://")[2].partition("#")[0]
    main, _, query = rest.partition("?")
    if "@" in main:
        userinfo, _, tail = main.rpartition("@")
        host, port = _split_hostport(tail.split("/", 1)[0])
        decoded = unquote(userinfo)
        if ":" not in decoded:
            decoded = b64decode_loose(userinfo).decode("utf-8")
        method, sep, password = decoded.partition(":")
    else:
        decoded = b64decode_loose(main).decode("utf-8")
        credentials, at, hostport = decoded.rpartition("@")
        if not at:
            raise ValueError("قالب Legacy نامعتبر")
        host, port = _split_hostport(hostport)
        method, sep, password = credentials.partition(":")
    if not sep or not _METHOD_RE.match(method) or not password:
        raise ValueError("اطلاعات Shadowsocks نامعتبر")
    return SSInfo(
        method,
        password,
        host,
        port,
        tuple(sorted(parse_qsl(query, keep_blank_values=True))),
    )


def vmess_is_uri_style(link):
    return "@" in link.partition("://")[2].partition("#")[0]


def decode_vmess(link):
    payload = link.partition("://")[2].partition("#")[0]
    data = json.loads(b64decode_loose(payload).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON ویمس باید شیء باشد")
    return data


def _validate_vmess_json(data):
    address = data.get("add")
    identifier = data.get("id")
    if not isinstance(address, str) or not address.strip():
        raise ValueError("add نامعتبر")
    if not isinstance(identifier, str) or not identifier.strip():
        raise ValueError("id نامعتبر")
    port = data.get("port")
    if isinstance(port, bool):
        raise ValueError("port نامعتبر")
    if isinstance(port, float):
        port = int(port)
    port = int(str(port).strip())
    if not 1 <= port <= 65535:
        raise ValueError("port نامعتبر")


def validate(link):
    scheme = scheme_of(link)
    if scheme in ("vless", "trojan"):
        parse_uri(link)
    elif scheme == "vmess":
        if vmess_is_uri_style(link):
            parse_uri(link)
        else:
            _validate_vmess_json(decode_vmess(link))
    elif scheme == "ss":
        parse_ss(link)
    else:
        raise ValueError("پروتکل پشتیبانی نمی‌شود")


def is_valid(link):
    try:
        validate(link)
    except (ValueError, TypeError):
        return False
    return True


def extract_candidates(text, protocols=None):
    text = _ZERO_WIDTH_RE.sub("", text)
    candidates = []
    for match in _CONFIG_RE.finditer(text):
        scheme = match.group("scheme").lower()
        if protocols is not None and scheme not in protocols:
            continue
        body = match.group("body")
        fragment = match.group("frag")
        if fragment is None:
            body = body.rstrip(_TRAILING_PUNCT)
            if not body:
                continue
        link = f"{scheme}://{body}"
        if "&amp;" in link:
            link = html.unescape(link)
        if fragment is not None:
            link += "#" + fragment
        candidates.append(link)
    return candidates


def extract_configs(text, protocols=None):
    valid = []
    invalid = 0
    for link in extract_candidates(text, protocols):
        if is_valid(link):
            valid.append(link)
        else:
            invalid += 1
    return valid, invalid
