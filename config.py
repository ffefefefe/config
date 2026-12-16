import json
import re
from dataclasses import dataclass, fields
from pathlib import Path


class ConfigError(Exception):
    pass


DEFAULT_SS_METHODS = (
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "chacha20-poly1305",
)


@dataclass(frozen=True)
class Settings:
    max_messages_per_channel: int = 1000
    max_pages_per_channel: int = 40
    timeout_seconds: float = 20.0
    max_retries: int = 4
    retry_backoff_seconds: float = 2.0
    request_delay_seconds: float = 1.0
    output_file: str = "sub.txt"
    state_file: str = "state.json"
    base64_file: str = "sub_b64.txt"
    write_base64: bool = True
    name_prefix: str = "monsmain"
    name_with_channel: bool = True
    protocols: tuple = ("vless", "vmess", "ss")
    ss_methods: tuple = DEFAULT_SS_METHODS
    exclude_transports: tuple = ()
    drop_obvious_bad: bool = True
    max_age_hours: float = 48.0
    max_configs: int = 0
    max_failed_channels: int = 0
    max_parallel_channels: int = 4
    user_agent: str = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
    )


_MIN_ONE = {"max_messages_per_channel", "max_pages_per_channel", "max_parallel_channels"}
_POSITIVE = {"timeout_seconds", "max_age_hours"}
_ALL_PROTOCOLS = ("vless", "vmess", "trojan", "ss")
_FILE_KEYS = ("output_file", "state_file", "base64_file")
_WORD_RE = re.compile(r"^[A-Za-z0-9._-]+$")

_CHANNEL_URL_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me)/(?:s/)?"
    r"(?P<name>[A-Za-z][A-Za-z0-9_]{3,31})(?:/\d+)?/?(?:[?#].*)?$",
    re.IGNORECASE,
)
_CHANNEL_BARE_RE = re.compile(r"^@?(?P<name>[A-Za-z][A-Za-z0-9_]{3,31})$")


def _parse_list(key, value, allowed=None, allow_empty=True):
    if not isinstance(value, list) or (not allow_empty and not value):
        raise ConfigError(f"{key} باید یک فهرست{'' if allow_empty else ' غیرخالی'} باشد")
    result = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"مقدار نامعتبر در {key}: {item}")
        name = item.strip().lower()
        if allowed is not None and name not in allowed:
            raise ConfigError(f"مقدار نامعتبر در {key}: {item}")
        if allowed is None and not _WORD_RE.match(name):
            raise ConfigError(f"مقدار نامعتبر در {key}: {item}")
        if name not in result:
            result.append(name)
    return tuple(result)


def _parse_value(key, value, default):
    if key == "protocols":
        return _parse_list(key, value, allowed=_ALL_PROTOCOLS, allow_empty=False)
    if key in ("ss_methods", "exclude_transports"):
        return _parse_list(key, value)
    if isinstance(default, bool):
        if not isinstance(value, bool):
            raise ConfigError(f"مقدار {key} باید true یا false باشد")
        return value
    if isinstance(default, str):
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(f"مقدار {key} باید یک رشته غیرخالی باشد")
        return value
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"مقدار {key} باید عدد باشد")
    if isinstance(default, int) and not isinstance(value, int):
        raise ConfigError(f"مقدار {key} باید عدد صحیح باشد")
    if value < 0:
        raise ConfigError(f"مقدار {key} نمی‌تواند منفی باشد")
    if key in _MIN_ONE and value < 1:
        raise ConfigError(f"مقدار {key} باید حداقل 1 باشد")
    if key in _POSITIVE and value <= 0:
        raise ConfigError(f"مقدار {key} باید بزرگ‌تر از صفر باشد")
    return value


def load_settings(path):
    defaults = Settings()
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return defaults
    except (OSError, ValueError) as exc:
        raise ConfigError(f"خواندن settings.json ممکن نشد: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("settings.json باید یک شیء JSON باشد")
    known = {f.name for f in fields(Settings)}
    values = {}
    for key, value in raw.items():
        if key not in known:
            raise ConfigError(f"کلید ناشناخته در settings.json: {key}")
        values[key] = _parse_value(key, value, getattr(defaults, key))
    settings = Settings(**values)
    names = []
    for key in _FILE_KEYS:
        name = getattr(settings, key)
        if Path(name).name != name:
            raise ConfigError(f"{key} باید فقط نام فایل باشد، نه مسیر")
        names.append(name)
    if len(set(names)) != len(names):
        raise ConfigError("output_file و state_file و base64_file نباید یکی باشند")
    return settings


def parse_channel(line):
    line = line.strip()
    match = _CHANNEL_URL_RE.match(line) or _CHANNEL_BARE_RE.match(line)
    if not match:
        return None
    return match.group("name")


def load_sources(path):
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ConfigError(f"خواندن sources.txt ممکن نشد: {exc}") from exc
    channels = []
    rejected = []
    seen = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name = parse_channel(line)
        if name is None:
            rejected.append(line)
            continue
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        channels.append(name)
    return channels, rejected
