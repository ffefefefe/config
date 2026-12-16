import json
from datetime import datetime, timedelta, timezone

import main
import state as state_store
from collector import ChannelError, Message
from helpers import trojan_link, vless_link, vmess_link

NOW = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)


def hours_ago(hours, base=NOW):
    return base - timedelta(hours=hours)


def host(i):
    return f"45.80.0.{i}"


def cfg(i):
    return vless_link(name=f"n{i}", host=host(i))


def setup(tmp_path, settings=None):
    (tmp_path / "sources.txt").write_text("https://t.me/chan_a\n", encoding="utf-8")
    (tmp_path / "settings.json").write_text(json.dumps(settings or {}), encoding="utf-8")
    (tmp_path / "sub.txt").write_text("OLD\n", encoding="utf-8")
    return tmp_path


def run(tmp_path, items, now=NOW):
    def collect(session, channel, settings, since=None):
        if isinstance(items, Exception):
            raise items
        return [Message(i, text, when) for i, (text, when) in enumerate(items, start=1)]

    return main.run(tmp_path, collect=collect, session_factory=lambda s: None, now=now)


def sub_hosts(tmp_path):
    lines = (tmp_path / "sub.txt").read_text(encoding="utf-8").splitlines()
    return [line.split("@")[1].split(":")[0] for line in lines]


def test_messages_older_than_window_are_ignored(tmp_path):
    setup(tmp_path)
    report = run(tmp_path, [(cfg(1), hours_ago(1)), (cfg(2), hours_ago(49))])
    assert report.exit_code == 0
    assert sub_hosts(tmp_path) == [host(1)]


def test_default_protocols_are_vless_and_vmess_only(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(trojan_link(host="9.9.9.9"), hours_ago(1)), (vmess_link(add="8.8.8.8"), hours_ago(2)), (cfg(1), hours_ago(3))])
    lines = (tmp_path / "sub.txt").read_text(encoding="utf-8").splitlines()
    assert sorted(line.split("://")[0] for line in lines) == ["vless", "vmess"]


def test_output_is_newest_first(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(1), hours_ago(10)), (cfg(2), hours_ago(1)), (cfg(3), hours_ago(5))])
    assert sub_hosts(tmp_path) == [host(2), host(3), host(1)]


def test_list_has_no_limit_by_default(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(i), hours_ago(20 - i)) for i in range(1, 6)])
    assert len(sub_hosts(tmp_path)) == 5
    later = NOW + timedelta(hours=1)
    report = run(tmp_path, [(cfg(10), hours_ago(0.5, later)), (cfg(11), hours_ago(0.2, later))], now=later)
    assert report.configs_new == 2
    assert report.configs_evicted == 0
    hosts = sub_hosts(tmp_path)
    assert len(hosts) == 7
    assert hosts[:2] == [host(11), host(10)]
    assert {host(i) for i in range(1, 6)} <= set(hosts)


def test_old_state_target_size_is_ignored(tmp_path):
    setup(tmp_path)
    entries = [state_store.Entry(cfg(i), hours_ago(i)) for i in range(1, 4)]
    (tmp_path / "state.json").write_text(state_store.dump_state(entries, 3), encoding="utf-8")
    run(tmp_path, [(cfg(10), hours_ago(0.5)), (cfg(11), hours_ago(0.2))])
    assert len(sub_hosts(tmp_path)) == 5


def test_configured_max_configs_replaces_the_same_number_of_oldest(tmp_path):
    setup(tmp_path, {"max_configs": 5})
    run(tmp_path, [(cfg(i), hours_ago(20 - i)) for i in range(1, 6)])
    later = NOW + timedelta(hours=1)
    report = run(tmp_path, [(cfg(10), hours_ago(0.5, later)), (cfg(11), hours_ago(0.2, later))], now=later)
    assert report.configs_evicted == 2
    hosts = sub_hosts(tmp_path)
    assert len(hosts) == 5
    assert hosts[:2] == [host(11), host(10)]
    assert host(1) not in hosts and host(2) not in hosts


def test_nothing_new_changes_nothing(tmp_path):
    setup(tmp_path)
    items = [(cfg(i), hours_ago(i)) for i in range(1, 4)]
    run(tmp_path, items)
    before = (tmp_path / "sub.txt").read_text(encoding="utf-8")
    state_before = (tmp_path / "state.json").read_text(encoding="utf-8")
    report = run(tmp_path, items, now=NOW + timedelta(minutes=30))
    assert report.outcome == "unchanged"
    assert (tmp_path / "sub.txt").read_text(encoding="utf-8") == before
    assert (tmp_path / "state.json").read_text(encoding="utf-8") == state_before


def test_state_keeps_configs_that_left_the_channel_page(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(1), hours_ago(30)), (cfg(2), hours_ago(29))])
    later = NOW + timedelta(hours=2)
    run(tmp_path, [(cfg(3), hours_ago(0.5, later))], now=later)
    assert sub_hosts(tmp_path) == [host(3), host(2), host(1)]


def test_expired_entries_are_dropped_and_list_may_shrink(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(1), hours_ago(40)), (cfg(2), hours_ago(2))])
    later = NOW + timedelta(hours=20)
    report = run(tmp_path, [(cfg(3), hours_ago(1, later))], now=later)
    assert report.configs_expired == 1
    assert sub_hosts(tmp_path) == [host(3), host(2)]


def test_everything_expired_and_nothing_new_keeps_previous_file(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(1), hours_ago(2))])
    snapshot = (tmp_path / "sub.txt").read_text(encoding="utf-8")
    later = NOW + timedelta(hours=60)
    report = run(tmp_path, [], now=later)
    assert report.outcome == "kept_no_configs"
    assert (tmp_path / "sub.txt").read_text(encoding="utf-8") == snapshot


def test_repost_refreshes_age_without_duplicating(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(1), hours_ago(30)), (cfg(2), hours_ago(20))])
    later = NOW + timedelta(hours=15)
    report = run(tmp_path, [(vless_link(name="other", host=host(1)), hours_ago(1, later))], now=later)
    assert report.configs_new == 0
    assert report.configs_duplicate == 1
    assert sub_hosts(tmp_path) == [host(1), host(2)]


def test_manual_max_configs_overrides_auto_size(tmp_path):
    setup(tmp_path, {"max_configs": 3})
    run(tmp_path, [(cfg(i), hours_ago(i)) for i in range(1, 8)])
    assert sub_hosts(tmp_path) == [host(1), host(2), host(3)]


def test_failed_channel_leaves_state_untouched(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(1), hours_ago(1))])
    state_before = (tmp_path / "state.json").read_text(encoding="utf-8")
    sub_before = (tmp_path / "sub.txt").read_text(encoding="utf-8")
    report = run(tmp_path, ChannelError("HTTP 503"))
    assert report.exit_code == 1
    assert (tmp_path / "state.json").read_text(encoding="utf-8") == state_before
    assert (tmp_path / "sub.txt").read_text(encoding="utf-8") == sub_before


def test_corrupt_state_is_rebuilt(tmp_path):
    setup(tmp_path)
    (tmp_path / "state.json").write_text("{not json", encoding="utf-8")
    report = run(tmp_path, [(cfg(1), hours_ago(1))])
    assert report.exit_code == 0
    assert sub_hosts(tmp_path) == [host(1)]
    assert state_store.load_state(tmp_path / "state.json").problem == ""


def test_empty_state_file_is_a_fresh_start(tmp_path):
    setup(tmp_path)
    (tmp_path / "state.json").write_text("", encoding="utf-8")
    assert run(tmp_path, [(cfg(1), hours_ago(1))]).exit_code == 0


def test_messages_without_time_count_as_now(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(1), None)])
    assert sub_hosts(tmp_path) == [host(1)]


def test_state_roundtrip_and_format(tmp_path):
    entries = [state_store.Entry(cfg(1), hours_ago(1)), state_store.Entry(cfg(2), hours_ago(2))]
    text = state_store.dump_state(entries, 2)
    path = tmp_path / "state.json"
    path.write_text(text, encoding="utf-8")
    loaded = state_store.load_state(path)
    assert loaded.target_size == 2
    assert [(e.link, e.seen) for e in loaded.entries] == [(e.link, e.seen) for e in entries]
    assert json.loads(text)["version"] == 1


def test_names_are_renumbered_from_one_each_run(tmp_path):
    setup(tmp_path)
    run(tmp_path, [(cfg(1), hours_ago(3)), (cfg(2), hours_ago(2))])
    lines = (tmp_path / "sub.txt").read_text(encoding="utf-8").splitlines()
    assert lines[0].endswith("#monsmain%20chan_a%201") and lines[1].endswith("#monsmain%20chan_a%202")
