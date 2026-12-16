import base64
import json
from datetime import datetime, timedelta, timezone

import main
import state as state_store
from collector import ChannelError, Message
from helpers import decode_vmess_link, ss_legacy, ss_plain, ss_sip002, trojan_link, vless_link, vmess_link
from normalizer import display_name, rename_all

NOW = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)


def ago(hours, base=NOW):
    return base - timedelta(hours=hours)


def cfg(i, name="x"):
    return vless_link(name=name, host=f"45.80.1.{i}")


def setup(tmp_path, sources=("chan_a", "chan_b"), settings=None, sub="OLD\n"):
    (tmp_path / "sources.txt").write_text("\n".join(f"https://t.me/{s}" for s in sources) + "\n", encoding="utf-8")
    (tmp_path / "settings.json").write_text(json.dumps(settings or {}), encoding="utf-8")
    (tmp_path / "sub.txt").write_text(sub, encoding="utf-8")
    return tmp_path


def run(tmp_path, data, now=NOW):
    def collect(session, channel, settings, since=None):
        value = data[channel]
        if isinstance(value, Exception):
            raise value
        return [Message(i, text, when) for i, (text, when) in enumerate(value, start=1)]

    return main.run(tmp_path, collect=collect, session_factory=lambda s: None, now=now)


def lines_of(tmp_path):
    return (tmp_path / "sub.txt").read_text(encoding="utf-8").splitlines()


def test_display_name_with_and_without_channel():
    assert display_name("monsmain", 5, "gold_vpn_ir") == "monsmain gold_vpn_ir 5"
    assert display_name("monsmain", 5) == "monsmain 5"
    assert display_name("monsmain", 5, "") == "monsmain 5"


def test_rename_all_uses_channel_per_link_with_shared_numbering():
    links = [vless_link(host="1.1.1.1"), vmess_link(add="2.2.2.2"), trojan_link(host="3.3.3.3"), ss_sip002(host="4.4.4.4")]
    renamed, skipped = rename_all(links, "monsmain", channels=["alpha_ch", "beta_ch", "", "gamma_ch"])
    assert skipped == 0
    assert renamed[0].endswith("#monsmain%20alpha_ch%201")
    assert decode_vmess_link(renamed[1])["ps"] == "monsmain beta_ch 2"
    assert renamed[2].endswith("#monsmain%203")
    assert renamed[3].endswith("#monsmain%20gamma_ch%204")


def test_channel_name_never_changes_connection_info():
    link = vless_link(host="1.1.1.1")
    renamed, _ = rename_all([link], "monsmain", channels=["alpha_ch"])
    assert renamed[0].split("#")[0] == link.split("#")[0]


def test_names_in_final_file_include_channel_without_at_sign(tmp_path):
    setup(tmp_path)
    run(tmp_path, {"chan_a": [(cfg(1), ago(2))], "chan_b": [(cfg(2), ago(1))]})
    lines = lines_of(tmp_path)
    assert lines[0].endswith("#monsmain%20chan_b%201")
    assert lines[1].endswith("#monsmain%20chan_a%202")
    assert not any("%40" in line or "@chan" in line.split("#")[1] for line in lines)


def test_name_with_channel_can_be_disabled(tmp_path):
    setup(tmp_path, settings={"name_with_channel": False})
    run(tmp_path, {"chan_a": [(cfg(1), ago(2))], "chan_b": [(cfg(2), ago(1))]})
    assert lines_of(tmp_path)[0].endswith("#monsmain%201")


def test_duplicate_config_keeps_first_channel(tmp_path):
    setup(tmp_path)
    run(tmp_path, {"chan_a": [(cfg(1, "a"), ago(2))], "chan_b": [(cfg(1, "b"), ago(1))]})
    lines = lines_of(tmp_path)
    assert len(lines) == 1
    assert lines[0].endswith("#monsmain%20chan_a%201")


def test_channel_is_kept_when_reposted_elsewhere_later(tmp_path):
    setup(tmp_path)
    run(tmp_path, {"chan_a": [(cfg(1), ago(5))], "chan_b": []})
    later = NOW + timedelta(hours=1)
    run(tmp_path, {"chan_a": [], "chan_b": [(cfg(1), ago(0.5, later))]}, now=later)
    assert lines_of(tmp_path)[0].endswith("#monsmain%20chan_a%201")


def test_legacy_state_entries_without_channel_get_plain_names(tmp_path):
    setup(tmp_path)
    old = state_store.Entry(cfg(9), ago(3))
    (tmp_path / "state.json").write_text(state_store.dump_state([old], 5), encoding="utf-8")
    run(tmp_path, {"chan_a": [(cfg(1), ago(1))], "chan_b": []})
    lines = lines_of(tmp_path)
    assert lines[0].endswith("#monsmain%20chan_a%201")
    assert lines[1].endswith("#monsmain%202")


def test_legacy_state_entry_gets_channel_when_seen_again(tmp_path):
    setup(tmp_path)
    old = state_store.Entry(cfg(1), ago(3))
    (tmp_path / "state.json").write_text(state_store.dump_state([old], 5), encoding="utf-8")
    run(tmp_path, {"chan_a": [], "chan_b": [(cfg(1), ago(1))]})
    assert lines_of(tmp_path)[0].endswith("#monsmain%20chan_b%201")


def test_state_roundtrip_keeps_channel_and_old_format_loads(tmp_path):
    entries = [state_store.Entry(cfg(1), ago(1), "chan_a"), state_store.Entry(cfg(2), ago(2))]
    path = tmp_path / "state.json"
    path.write_text(state_store.dump_state(entries, 2), encoding="utf-8")
    loaded = state_store.load_state(path)
    assert [e.channel for e in loaded.entries] == ["chan_a", ""]
    raw = {"version": 1, "target_size": 1, "configs": [{"link": cfg(1), "seen": "2026-12-11T10:00:00Z"}]}
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert state_store.load_state(path).entries[0].channel == ""


def test_unsafe_channel_in_state_is_ignored(tmp_path):
    raw = {"version": 1, "target_size": 1, "configs": [{"link": cfg(1), "seen": "2026-12-11T10:00:00Z", "channel": "bad name#x"}]}
    path = tmp_path / "state.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert state_store.load_state(path).entries[0].channel == ""


def test_shadowsocks_is_included_by_default(tmp_path):
    setup(tmp_path)
    data = {
        "chan_a": [(ss_sip002(host="45.80.2.1"), ago(1)), (ss_legacy(host="45.80.2.2"), ago(2)), (ss_plain(host="45.80.2.3"), ago(3))],
        "chan_b": [(ss_plain(method="rc4-md5", host="45.80.2.4"), ago(1))],
    }
    report = run(tmp_path, data)
    lines = lines_of(tmp_path)
    assert len(lines) == 3 and all(line.startswith("ss://") for line in lines)
    assert report.filtered_reasons == {"ss_method": 1}
    assert report.configs_filtered == 1


def test_trojan_is_not_included_by_default(tmp_path):
    setup(tmp_path)
    run(tmp_path, {"chan_a": [(trojan_link(host="45.80.3.1"), ago(1)), (cfg(1), ago(1))], "chan_b": []})
    assert [line.split("://")[0] for line in lines_of(tmp_path)] == ["vless"]


def test_obvious_bad_configs_are_filtered_and_counted(tmp_path):
    setup(tmp_path)
    data = {
        "chan_a": [
            (vless_link(host="192.168.0.9"), ago(1)),
            (vless_link(host="example.com"), ago(1)),
            (f"vless://00000000-0000-0000-0000-000000000000@45.80.4.1:443?type=tcp", ago(1)),
            (f"vless://{'a1b2c3d4-0000-4000-8000-000000000001'}@45.80.4.2:443?type=tcp&security=reality&sni=a.com", ago(1)),
            (cfg(1), ago(1)),
        ],
        "chan_b": [],
    }
    report = run(tmp_path, data)
    assert len(lines_of(tmp_path)) == 1
    assert report.configs_filtered == 4
    assert report.filtered_reasons == {"bad_host": 2, "bad_secret": 1, "reality_key": 1}
    assert report.configs_extracted == 5


def test_exclude_transports_applies_to_new_and_stored_configs(tmp_path):
    setup(tmp_path)
    ws = vless_link(host="45.80.5.1", query="type=ws&security=tls")
    xh = vless_link(host="45.80.5.2", query="type=xhttp&security=tls")
    run(tmp_path, {"chan_a": [(ws, ago(2)), (xh, ago(1))], "chan_b": []})
    assert len(lines_of(tmp_path)) == 2
    (tmp_path / "settings.json").write_text(json.dumps({"exclude_transports": ["xhttp"]}), encoding="utf-8")
    later = NOW + timedelta(minutes=30)
    report = run(tmp_path, {"chan_a": [], "chan_b": []}, now=later)
    lines = lines_of(tmp_path)
    assert len(lines) == 1 and "45.80.5.1" in lines[0]
    assert report.configs_filtered >= 1


def test_base64_file_matches_plain_file(tmp_path):
    setup(tmp_path)
    run(tmp_path, {"chan_a": [(cfg(1), ago(2)), (vmess_link(add="45.80.6.1"), ago(1))], "chan_b": []})
    plain = (tmp_path / "sub.txt").read_text(encoding="utf-8")
    encoded = (tmp_path / "sub_b64.txt").read_text(encoding="utf-8")
    assert "\n" not in encoded
    assert base64.b64decode(encoded).decode("utf-8") == plain


def test_base64_file_can_be_disabled(tmp_path):
    setup(tmp_path, settings={"write_base64": False})
    run(tmp_path, {"chan_a": [(cfg(1), ago(2))], "chan_b": []})
    assert not (tmp_path / "sub_b64.txt").exists()


def test_second_identical_run_changes_nothing(tmp_path):
    setup(tmp_path)
    data = {"chan_a": [(cfg(1), ago(2))], "chan_b": [(cfg(2), ago(1))]}
    run(tmp_path, data)
    snapshot = {name: (tmp_path / name).read_text(encoding="utf-8") for name in ("sub.txt", "sub_b64.txt", "state.json")}
    report = run(tmp_path, data, now=NOW + timedelta(minutes=30))
    assert report.outcome == "unchanged"
    assert {name: (tmp_path / name).read_text(encoding="utf-8") for name in snapshot} == snapshot


def test_one_failed_channel_aborts_by_default(tmp_path):
    setup(tmp_path)
    report = run(tmp_path, {"chan_a": [(cfg(1), ago(1))], "chan_b": ChannelError("HTTP 503")})
    assert report.exit_code == 1
    assert lines_of(tmp_path) == ["OLD"]
    assert not (tmp_path / "state.json").exists()


def test_tolerated_failure_publishes_and_keeps_failed_channels_configs(tmp_path):
    setup(tmp_path, settings={"max_failed_channels": 1})
    run(tmp_path, {"chan_a": [(cfg(1), ago(3))], "chan_b": [(cfg(2), ago(2))]})
    later = NOW + timedelta(minutes=30)
    report = run(tmp_path, {"chan_a": [(cfg(3), ago(0.2, later))], "chan_b": ChannelError("HTTP 503")}, now=later)
    assert report.exit_code == 0
    assert report.channels_failed == 1
    assert any("chan_b" in w for w in report.warnings)
    lines = lines_of(tmp_path)
    assert len(lines) == 3
    joined = "\n".join(lines)
    assert "45.80.1.3" in joined and "45.80.1.2" in joined and "45.80.1.1" in joined
    assert report.channel_stats["chan_b"]["failed"] is True


def test_failures_above_limit_abort(tmp_path):
    setup(tmp_path, sources=("chan_a", "chan_b", "chan_c"), settings={"max_failed_channels": 1})
    report = run(
        tmp_path,
        {"chan_a": [(cfg(1), ago(1))], "chan_b": ChannelError("x"), "chan_c": ChannelError("y")},
    )
    assert report.exit_code == 1
    assert lines_of(tmp_path) == ["OLD"]


def test_all_channels_failed_aborts_even_if_tolerance_is_high(tmp_path):
    setup(tmp_path, settings={"max_failed_channels": 5})
    report = run(tmp_path, {"chan_a": ChannelError("x"), "chan_b": ChannelError("y")})
    assert report.exit_code == 1
    assert lines_of(tmp_path) == ["OLD"]


def test_channel_stats_and_dead_channel_warning(tmp_path):
    setup(tmp_path)
    report = run(tmp_path, {"chan_a": [(cfg(1), ago(1)), ("hello", ago(1))], "chan_b": [("nothing here", ago(1))]})
    assert report.channel_stats["chan_a"] == {"messages": 2, "configs": 1, "published": 1}
    assert report.channel_stats["chan_b"]["configs"] == 0
    assert any("chan_b" in w for w in report.warnings)
    rows = {row[0]: row for row in report.channel_rows()}
    assert rows["chan_a"][3] == 1 and rows["chan_b"][4] == "موفق"


def test_summary_contains_channel_table(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    setup(tmp_path)
    run(tmp_path, {"chan_a": [(cfg(1), ago(1))], "chan_b": []})
    text = summary.read_text(encoding="utf-8")
    assert "وضعیت هر کانال" in text and "chan_a" in text and "هشدارها" in text


def test_vmess_ps_has_channel(tmp_path):
    setup(tmp_path)
    run(tmp_path, {"chan_a": [(vmess_link(add="45.80.7.1"), ago(1))], "chan_b": []})
    assert decode_vmess_link(lines_of(tmp_path)[0].split("://")[1].join(["vmess://", ""]))["ps"] == "monsmain chan_a 1"
