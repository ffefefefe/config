import pytest

import config
from config import ConfigError, load_settings, load_sources, parse_channel


@pytest.mark.parametrize(
    "line,expected",
    [
        ("https://t.me/channel_one", "channel_one"),
        ("http://t.me/channel_one/", "channel_one"),
        ("https://t.me/s/Channel_One", "Channel_One"),
        ("t.me/channel_one", "channel_one"),
        ("https://t.me/channel_one/1234", "channel_one"),
        ("@channel_one", "channel_one"),
        ("channel_one", "channel_one"),
        ("https://t.me/+AbCdEf", None),
        ("https://t.me/joinchat/AAAA", None),
        ("https://example.com/channel_one", None),
        ("ab", None),
    ],
)
def test_parse_channel(line, expected):
    assert parse_channel(line) == expected


def test_load_sources_ignores_comments_blank_and_duplicates(tmp_path):
    path = tmp_path / "sources.txt"
    path.write_text(
        "# comment\n\nhttps://t.me/channel_one\nhttps://t.me/s/CHANNEL_ONE\nbad line here\nhttps://t.me/channel_two\n",
        encoding="utf-8",
    )
    channels, rejected = load_sources(path)
    assert channels == ["channel_one", "channel_two"]
    assert rejected == ["bad line here"]


def test_load_settings_defaults_and_override(tmp_path):
    path = tmp_path / "settings.json"
    assert load_settings(path) == config.Settings()
    path.write_text('{"max_messages_per_channel": 50, "timeout_seconds": 5}', encoding="utf-8")
    settings = load_settings(path)
    assert settings.max_messages_per_channel == 50
    assert settings.timeout_seconds == 5


@pytest.mark.parametrize(
    "content",
    [
        '{"unknown": 1}',
        '{"max_messages_per_channel": 0}',
        '{"max_retries": -1}',
        '{"max_pages_per_channel": 1.5}',
        '{"output_file": "../x.txt"}',
        '{"name_prefix": ""}',
        "[]",
        "not json",
    ],
)
def test_invalid_settings_raise(tmp_path, content):
    path = tmp_path / "settings.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(path)


def test_protocols_default_and_override(tmp_path):
    path = tmp_path / "settings.json"
    assert load_settings(path).protocols == ("vless", "vmess", "ss")
    path.write_text('{"protocols": ["VLESS", "trojan", "vless"]}', encoding="utf-8")
    assert load_settings(path).protocols == ("vless", "trojan")


@pytest.mark.parametrize(
    "content",
    [
        '{"protocols": []}',
        '{"protocols": "vless"}',
        '{"protocols": ["http"]}',
        '{"max_age_hours": 0}',
        '{"max_configs": -5}',
        '{"state_file": "sub.txt"}',
        '{"state_file": "a/b.json"}',
    ],
)
def test_invalid_window_settings_raise(tmp_path, content):
    path = tmp_path / "settings.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(path)


def test_window_defaults():
    settings = config.Settings()
    assert settings.max_age_hours == 48
    assert settings.max_configs == 0


def test_new_setting_defaults():
    settings = config.Settings()
    assert settings.name_with_channel is True
    assert settings.write_base64 is True
    assert settings.base64_file == "sub_b64.txt"
    assert settings.max_failed_channels == 0
    assert settings.exclude_transports == ()
    assert settings.drop_obvious_bad is True
    assert "aes-256-gcm" in settings.ss_methods
    assert not any(m.startswith("2022") for m in settings.ss_methods)


def test_new_settings_are_parsed(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(
        '{"exclude_transports": ["XHTTP", "raw", "xhttp"], "ss_methods": [], "name_with_channel": false,'
        ' "max_failed_channels": 2, "write_base64": false, "drop_obvious_bad": false}',
        encoding="utf-8",
    )
    settings = load_settings(path)
    assert settings.exclude_transports == ("xhttp", "raw")
    assert settings.ss_methods == ()
    assert settings.name_with_channel is False
    assert settings.max_failed_channels == 2
    assert settings.write_base64 is False
    assert settings.drop_obvious_bad is False


@pytest.mark.parametrize(
    "content",
    [
        '{"name_with_channel": "yes"}',
        '{"write_base64": 1}',
        '{"drop_obvious_bad": "true"}',
        '{"exclude_transports": "xhttp"}',
        '{"exclude_transports": [1]}',
        '{"ss_methods": ["bad method"]}',
        '{"max_failed_channels": -1}',
        '{"max_failed_channels": 1.5}',
        '{"base64_file": "sub.txt"}',
        '{"base64_file": "../x"}',
    ],
)
def test_invalid_new_settings_raise(tmp_path, content):
    path = tmp_path / "settings.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(path)


def test_parallel_setting(tmp_path):
    assert config.Settings().max_parallel_channels == 4
    path = tmp_path / "settings.json"
    path.write_text('{"max_parallel_channels": 8}', encoding="utf-8")
    assert load_settings(path).max_parallel_channels == 8
    for bad in ('{"max_parallel_channels": 0}', '{"max_parallel_channels": 2.5}', '{"max_parallel_channels": "4"}'):
        path.write_text(bad, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_settings(path)
