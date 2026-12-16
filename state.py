import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

VERSION = 1
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_CHANNEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")


@dataclass
class Entry:
    link: str
    seen: datetime
    channel: str = ""


@dataclass
class State:
    entries: list = field(default_factory=list)
    target_size: int | None = None
    problem: str = ""


def format_time(value):
    return value.astimezone(timezone.utc).strftime(_TIME_FORMAT)


def parse_time(text):
    return datetime.strptime(text, _TIME_FORMAT).replace(tzinfo=timezone.utc)


def _clean_channel(value):
    value = value if isinstance(value, str) else ""
    return value if _CHANNEL_RE.match(value) else ""


def load_state(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return State()
    except OSError as exc:
        return State(problem=f"خواندن فایل وضعیت ممکن نشد ({type(exc).__name__}) و از نو ساخته می‌شود")
    if not text.strip():
        return State()
    try:
        raw = json.loads(text)
        entries = [
            Entry(str(item["link"]), parse_time(item["seen"]), _clean_channel(item.get("channel", "")))
            for item in raw["configs"]
        ]
        target = raw.get("target_size")
        if target is not None:
            target = int(target)
            if target < 1:
                target = None
    except (ValueError, KeyError, TypeError, AttributeError):
        return State(problem="فایل وضعیت خراب بود و از نو ساخته می‌شود")
    return State(entries, target)


def dump_state(entries, target_size):
    lines = []
    for entry in entries:
        item = {"link": entry.link, "seen": format_time(entry.seen)}
        if entry.channel:
            item["channel"] = entry.channel
        lines.append(json.dumps(item, ensure_ascii=False, separators=(",", ":")))
    head = f'{{"version":{VERSION},"target_size":{int(target_size)},"configs":['
    return head + "\n" + ",\n".join(lines) + "\n]}\n"
