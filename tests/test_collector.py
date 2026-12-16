from datetime import datetime, timezone

import pytest
import requests

import collector
from collector import ChannelError, collect_channel, fetch_page, parse_page
from config import Settings
from helpers import UUID, vless_link, trojan_link

SETTINGS = Settings(
    max_messages_per_channel=8,
    max_pages_per_channel=5,
    request_delay_seconds=0,
    max_retries=2,
    retry_backoff_seconds=0,
)


class FakeResponse:
    def __init__(self, status=200, text="", url="https://t.me/s/chan_test", headers=None):
        self.status_code = status
        self.text = text
        self.url = url
        self.headers = headers or {}


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, params=None, timeout=None, allow_redirects=True):
        self.calls.append((url, params))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def message_html(post_id, body, when=None):
    footer = ""
    if when:
        footer = (
            '<div class="tgme_widget_message_footer"><a class="tgme_widget_message_date" href="https://t.me/chan_test/'
            f'{post_id}"><time datetime="{when}" class="time">12:00</time></a></div>'
        )
    return (
        '<div class="tgme_widget_message_wrap"><div class="tgme_widget_message text_not_supported_wrap js-widget_message" '
        f'data-post="chan_test/{post_id}"><div class="tgme_widget_message_text js-message_text" dir="auto">{body}</div>{footer}</div></div>'
    )


def page_html(ids, times=None):
    times = times or {}
    return "<html><body>" + "".join(message_html(i, f"msg {i}", times.get(i)) for i in ids) + "</body></html>"


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    slept = []
    monkeypatch.setattr(collector.time, "sleep", lambda s: slept.append(s))
    return slept


def test_parse_page_extracts_text_links_and_line_breaks():
    vless = vless_link()
    body = (
        f"hello<br/>{vless}<br/><code>{trojan_link()}</code>"
        f'<a href="vmess://abcdef">click</a>'
    )
    messages = parse_page(
        "<html>" + message_html(105, body).replace("&", "&amp;") + "</html>"
    )
    assert len(messages) == 1
    message = messages[0]
    assert message.post_id == 105
    lines = message.text.split("\n")
    assert vless in lines
    assert any(line.startswith("trojan://") for line in lines)
    assert "vmess://abcdef" in lines


def test_parse_page_skips_reply_preview_and_broken_messages():
    reply = (
        '<a class="tgme_widget_message_reply"><div class="tgme_widget_message_text js-message_reply_text">REPLYTEXT</div></a>'
    )
    html = (
        '<div class="tgme_widget_message" data-post="chan_test/10">'
        + reply
        + '<div class="tgme_widget_message_text">MAIN</div></div>'
        + '<div class="tgme_widget_message" data-post="broken">X</div>'
    )
    messages = parse_page(html)
    assert len(messages) == 1
    assert "MAIN" in messages[0].text
    assert "REPLYTEXT" not in messages[0].text


def test_pagination_uses_before_and_limits_messages():
    session = FakeSession([FakeResponse(text=page_html([105, 104, 103, 102, 101])), FakeResponse(text=page_html([100, 99, 98, 97, 96]))])
    messages = collect_channel(session, "chan_test", SETTINGS)
    assert [m.post_id for m in messages] == [105, 104, 103, 102, 101, 100, 99, 98]
    assert session.calls[0] == ("https://t.me/s/chan_test", None)
    assert session.calls[1][1] == {"before": 101}


def test_pagination_stops_when_no_new_messages():
    session = FakeSession([FakeResponse(text=page_html([5, 4, 3])), FakeResponse(text=page_html([5, 4, 3]))])
    messages = collect_channel(session, "chan_test", SETTINGS)
    assert [m.post_id for m in messages] == [5, 4, 3]
    assert len(session.calls) == 2


def test_pagination_stops_at_first_post():
    session = FakeSession([FakeResponse(text=page_html([3, 2, 1]))])
    messages = collect_channel(session, "chan_test", SETTINGS)
    assert [m.post_id for m in messages] == [3, 2, 1]
    assert len(session.calls) == 1


def test_retry_with_backoff_then_success(no_sleep):
    session = FakeSession(
        [
            requests.Timeout(),
            FakeResponse(429, headers={"Retry-After": "3"}),
            FakeResponse(text=page_html([2, 1])),
        ]
    )
    response = fetch_page(session, "https://t.me/s/chan_test", None, SETTINGS)
    assert response.status_code == 200
    assert len(no_sleep) == 2
    assert no_sleep[1] >= 3


def test_gives_up_after_retries():
    session = FakeSession([FakeResponse(503), FakeResponse(503), FakeResponse(503)])
    with pytest.raises(ChannelError):
        fetch_page(session, "https://t.me/s/chan_test", None, SETTINGS)
    assert len(session.calls) == 3


def test_non_retryable_status_fails_immediately():
    session = FakeSession([FakeResponse(404)])
    with pytest.raises(ChannelError):
        fetch_page(session, "https://t.me/s/chan_test", None, SETTINGS)
    assert len(session.calls) == 1


def test_preview_disabled_redirect_is_error():
    session = FakeSession([FakeResponse(text="<html></html>", url="https://t.me/chan_test")])
    with pytest.raises(ChannelError):
        collect_channel(session, "chan_test", SETTINGS)


def test_empty_first_page_is_error():
    session = FakeSession([FakeResponse(text="<html><body>nothing</body></html>")])
    with pytest.raises(ChannelError):
        collect_channel(session, "chan_test", SETTINGS)


def test_uuid_constant_used():
    assert UUID


def test_post_time_is_parsed_as_utc():
    html = "<html>" + message_html(7, "x", "2026-12-10T08:30:00+03:30") + message_html(8, "y") + "</html>"
    messages = {m.post_id: m for m in parse_page(html)}
    assert messages[7].posted_at == datetime(2026, 12, 10, 5, 0, 0, tzinfo=timezone.utc)
    assert messages[8].posted_at is None


def test_pagination_stops_after_reaching_window_start():
    times_1 = {5: "2026-12-11T10:00:00+00:00", 4: "2026-12-11T09:00:00+00:00", 3: "2026-12-11T08:00:00+00:00"}
    times_2 = {2: "2026-12-09T08:00:00+00:00", 1: "2026-12-08T08:00:00+00:00"}
    session = FakeSession(
        [
            FakeResponse(text=page_html([5, 4, 3], times_1)),
            FakeResponse(text=page_html([2, 1], times_2)),
            FakeResponse(text=page_html([0], {})),
        ]
    )
    since = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    messages = collect_channel(session, "chan_test", SETTINGS, since)
    assert [m.post_id for m in messages] == [5, 4, 3, 2, 1]
    assert len(session.calls) == 2


def test_pagination_continues_while_inside_window():
    times_1 = {5: "2026-12-11T10:00:00+00:00", 4: "2026-12-11T09:00:00+00:00"}
    times_2 = {3: "2026-12-11T08:00:00+00:00", 2: "2026-12-11T07:00:00+00:00"}
    session = FakeSession([FakeResponse(text=page_html([5, 4], times_1)), FakeResponse(text=page_html([3, 2], times_2)), FakeResponse(text=page_html([1], {1: "2026-12-01T07:00:00+00:00"}))])
    since = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    messages = collect_channel(session, "chan_test", SETTINGS, since)
    assert [m.post_id for m in messages] == [5, 4, 3, 2, 1]
    assert len(session.calls) == 3
