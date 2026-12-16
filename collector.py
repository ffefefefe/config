import logging
import random
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
from bs4 import BeautifulSoup

log = logging.getLogger("monsmain.collector")

RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})
MAX_RETRY_AFTER = 120.0
_CONFIG_HREF_RE = re.compile(r"^(?:vless|vmess|trojan|ss)://", re.IGNORECASE)
_TEXT_TAGS = ["a", "code", "pre", "blockquote", "p", "div"]


class ChannelError(Exception):
    pass


@dataclass(frozen=True)
class Message:
    post_id: int
    text: str
    posted_at: datetime | None = None


def make_session(settings):
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": settings.user_agent,
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "en-US,en;q=0.8",
        }
    )
    return session


def _retry_after(response):
    value = response.headers.get("Retry-After") if response.headers else None
    if not value:
        return 0.0
    try:
        return min(max(float(value), 0.0), MAX_RETRY_AFTER)
    except ValueError:
        return 0.0


def fetch_page(session, url, params, settings):
    attempts = settings.max_retries + 1
    reason = "نامشخص"
    for attempt in range(attempts):
        retry_after = 0.0
        try:
            response = session.get(
                url,
                params=params,
                timeout=settings.timeout_seconds,
                allow_redirects=True,
            )
        except requests.RequestException as exc:
            reason = type(exc).__name__
        else:
            status = response.status_code
            if status == 200:
                return response
            if status not in RETRYABLE_STATUS:
                raise ChannelError(f"HTTP {status}")
            reason = f"HTTP {status}"
            retry_after = _retry_after(response)
        if attempt + 1 < attempts:
            delay = settings.retry_backoff_seconds * (2 ** attempt)
            delay = max(delay, retry_after) + random.uniform(0, 0.5)
            log.warning(
                "خطای موقت (%s)، تلاش مجدد %d از %d پس از %.1f ثانیه",
                reason,
                attempt + 2,
                attempts,
                delay,
            )
            time.sleep(delay)
    raise ChannelError(f"{reason} پس از {attempts} تلاش")


def _message_text(wrapper):
    chunks = []
    for node in wrapper.select("div.tgme_widget_message_text"):
        if node.find_parent(class_="tgme_widget_message_reply") is not None:
            continue
        if "js-message_reply_text" in (node.get("class") or []):
            continue
        hrefs = [
            a["href"].strip()
            for a in node.find_all("a", href=True)
            if _CONFIG_HREF_RE.match(a["href"].strip())
        ]
        for br in node.find_all("br"):
            br.replace_with("\n")
        for tag in node.find_all(_TEXT_TAGS):
            tag.insert_before("\n")
            tag.insert_after("\n")
        text = node.get_text()
        chunks.append(text)
        for href in hrefs:
            if href not in text:
                chunks.append(href)
    return "\n".join(chunks)


def _post_time(wrapper):
    node = wrapper.select_one("a.tgme_widget_message_date time[datetime]")
    if node is None:
        return None
    try:
        value = datetime.fromisoformat(node["datetime"].strip())
    except ValueError:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0)


def parse_page(page_html):
    soup = BeautifulSoup(page_html, "html.parser")
    messages = []
    for wrapper in soup.select("div.tgme_widget_message[data-post]"):
        try:
            post_id = int(wrapper["data-post"].rsplit("/", 1)[1])
            text = _message_text(wrapper)
        except Exception as exc:
            log.warning("یک پیام خراب نادیده گرفته شد (%s)", type(exc).__name__)
            continue
        messages.append(Message(post_id, text, _post_time(wrapper)))
    return messages


def collect_channel(session, channel, settings, since=None):
    url = f"https://t.me/s/{channel}"
    messages = []
    seen = set()
    before = None
    pages = 0
    while pages < settings.max_pages_per_channel and len(messages) < settings.max_messages_per_channel:
        params = {"before": before} if before is not None else None
        response = fetch_page(session, url, params, settings)
        if "/s/" not in urlsplit(str(response.url)).path:
            raise ChannelError("پیش‌نمایش عمومی کانال در دسترس نیست")
        page = parse_page(response.text)
        pages += 1
        if pages == 1 and not page:
            raise ChannelError("هیچ پیام عمومی‌ای در صفحه یافت نشد")
        fresh = [m for m in page if m.post_id not in seen]
        if not fresh:
            break
        for message in fresh:
            seen.add(message.post_id)
            messages.append(message)
        before = min(m.post_id for m in fresh)
        if before <= 1:
            break
        if since is not None:
            times = [m.posted_at for m in fresh if m.posted_at is not None]
            if times and min(times) < since:
                break
        if settings.request_delay_seconds > 0:
            time.sleep(settings.request_delay_seconds)
    messages.sort(key=lambda m: m.post_id, reverse=True)
    return messages[: settings.max_messages_per_channel]
