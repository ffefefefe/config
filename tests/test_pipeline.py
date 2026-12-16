import json

import collector
import main
from collector import ChannelError, Message
from helpers import decode_vmess_link, ss_legacy, ss_sip002, trojan_link, vless_link, vmess_link


ALL_PROTOCOLS = json.dumps({"protocols": ["vless", "vmess", "trojan", "ss"]})


def setup_project(tmp_path, sources="https://t.me/chan_a\nhttps://t.me/chan_b\n", sub="OLD\n", settings=ALL_PROTOCOLS):
    (tmp_path / "sources.txt").write_text(sources, encoding="utf-8")
    (tmp_path / "settings.json").write_text(settings, encoding="utf-8")
    (tmp_path / "sub.txt").write_text(sub, encoding="utf-8")
    return tmp_path


def fake_collect(data):
    def collect(session, channel, settings, since=None):
        value = data[channel]
        if isinstance(value, Exception):
            raise value
        return [Message(i, text) for i, text in enumerate(value, start=1)]

    return collect


def run(tmp_path, data):
    return main.run(tmp_path, collect=fake_collect(data), session_factory=lambda settings: None)


def test_full_run_builds_sub_file(tmp_path):
    setup_project(tmp_path)
    data = {
        "chan_a": [
            "\n".join([vless_link(name="x", host="1.1.1.1"), vmess_link(ps="y", add="2.2.2.2")]),
            "vless://broken",
        ],
        "chan_b": [
            "\n".join([vless_link(name="dup", host="1.1.1.1"), trojan_link(host="3.3.3.3"), ss_sip002(host="4.4.4.4"), ss_legacy(host="4.4.4.4")]),
        ],
    }
    report = run(tmp_path, data)
    assert report.exit_code == 0
    assert report.outcome == "updated"
    lines = (tmp_path / "sub.txt").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    assert report.configs_extracted == 6
    assert report.configs_duplicate == 2
    assert report.configs_invalid == 1
    assert report.configs_published == 4
    assert report.channels_ok == 2 and report.channels_failed == 0
    assert lines[0].endswith("#monsmain%20chan_a%201")
    assert decode_vmess_link(lines[1])["ps"] == "monsmain chan_a 2"
    assert lines[2].endswith("#monsmain%20chan_b%203")
    assert lines[3].endswith("#monsmain%20chan_b%204")
    assert all(line.strip() == line and line for line in lines)


def test_failed_channel_keeps_previous_file(tmp_path):
    setup_project(tmp_path)
    data = {"chan_a": [vless_link()], "chan_b": ChannelError("HTTP 503 پس از 5 تلاش")}
    report = run(tmp_path, data)
    assert report.exit_code == 1
    assert report.outcome == "failed"
    assert report.channels_failed == 1
    assert (tmp_path / "sub.txt").read_text(encoding="utf-8") == "OLD\n"


def test_unexpected_error_keeps_previous_file(tmp_path):
    setup_project(tmp_path)
    data = {"chan_a": [vless_link()], "chan_b": RuntimeError("boom")}
    report = run(tmp_path, data)
    assert report.exit_code == 1
    assert (tmp_path / "sub.txt").read_text(encoding="utf-8") == "OLD\n"


def test_no_configs_keeps_previous_file(tmp_path):
    setup_project(tmp_path)
    report = run(tmp_path, {"chan_a": ["just text"], "chan_b": ["more text"]})
    assert report.exit_code == 0
    assert report.outcome == "kept_no_configs"
    assert (tmp_path / "sub.txt").read_text(encoding="utf-8") == "OLD\n"


def test_unchanged_content_is_not_rewritten(tmp_path):
    setup_project(tmp_path)
    data = {"chan_a": [vless_link(host="1.1.1.1")], "chan_b": [trojan_link(host="2.2.2.2")]}
    first = run(tmp_path, data)
    assert first.outcome == "updated"
    second = run(tmp_path, data)
    assert second.outcome == "unchanged"
    assert second.exit_code == 0


def test_no_sources_is_an_error(tmp_path):
    setup_project(tmp_path, sources="# nothing\n")
    report = run(tmp_path, {})
    assert report.exit_code == 1
    assert (tmp_path / "sub.txt").read_text(encoding="utf-8") == "OLD\n"


def test_bad_settings_is_an_error(tmp_path):
    setup_project(tmp_path)
    (tmp_path / "settings.json").write_text(json.dumps({"nope": 1}), encoding="utf-8")
    report = run(tmp_path, {})
    assert report.exit_code == 1


def test_logs_never_contain_configs(tmp_path, caplog):
    setup_project(tmp_path)
    link = vless_link(host="9.9.9.9")
    data = {"chan_a": [link], "chan_b": [trojan_link(host="8.8.8.8")]}
    with caplog.at_level("DEBUG"):
        run(tmp_path, data)
    assert "9.9.9.9" not in caplog.text
    assert "8.8.8.8" not in caplog.text
    assert "vless://" not in caplog.text


def test_collector_module_exposes_make_session():
    assert callable(collector.make_session)
