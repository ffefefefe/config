import json
import threading
from datetime import datetime, timedelta, timezone

import main
from collector import ChannelError, Message
from helpers import vless_link

NOW = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
CHANNELS = ["chan_a", "chan_b", "chan_c", "chan_d", "chan_e"]


def cfg(i):
    return vless_link(name=f"n{i}", host=f"45.70.1.{i}")


def setup(tmp_path, settings=None, channels=CHANNELS):
    (tmp_path / "sources.txt").write_text("\n".join(f"https://t.me/{c}" for c in channels) + "\n", encoding="utf-8")
    (tmp_path / "settings.json").write_text(json.dumps(settings or {}), encoding="utf-8")
    (tmp_path / "sub.txt").write_text("OLD\n", encoding="utf-8")
    return tmp_path


def make_collect(data):
    def collect(session, channel, settings, since=None):
        value = data[channel]
        if isinstance(value, Exception):
            raise value
        return [Message(i, text, NOW - timedelta(hours=1)) for i, text in enumerate(value, start=1)]

    return collect


def run(tmp_path, collect, factory=lambda settings: None):
    return main.run(tmp_path, collect=collect, session_factory=factory, now=NOW)


def test_results_identical_sequential_and_parallel(tmp_path):
    data = {channel: [cfg(index * 10 + n) for n in range(3)] for index, channel in enumerate(CHANNELS, start=1)}
    outputs = []
    for workers in (1, 4):
        project = tmp_path / f"w{workers}"
        project.mkdir()
        setup(project, {"max_parallel_channels": workers})
        report = run(project, make_collect(data))
        assert report.exit_code == 0
        outputs.append((project / "sub.txt").read_text(encoding="utf-8"))
        assert list(report.channel_stats) == CHANNELS
    assert outputs[0] == outputs[1]


def test_channels_really_run_in_parallel(tmp_path):
    setup(tmp_path, {"max_parallel_channels": 5}, CHANNELS)
    barrier = threading.Barrier(5)

    def collect(session, channel, settings, since=None):
        barrier.wait(timeout=5)
        return [Message(1, cfg(CHANNELS.index(channel) + 1), NOW - timedelta(hours=1))]

    report = run(tmp_path, collect)
    assert report.exit_code == 0
    assert report.channels_ok == 5


def test_sequential_mode_does_not_overlap(tmp_path):
    setup(tmp_path, {"max_parallel_channels": 1}, CHANNELS)
    active = []
    peak = []
    lock = threading.Lock()

    def collect(session, channel, settings, since=None):
        with lock:
            active.append(channel)
            peak.append(len(active))
        with lock:
            active.remove(channel)
        return [Message(1, cfg(CHANNELS.index(channel) + 1), NOW - timedelta(hours=1))]

    run(tmp_path, collect)
    assert max(peak) == 1


def test_each_channel_gets_its_own_session(tmp_path):
    setup(tmp_path, {"max_parallel_channels": 4})
    created = []
    closed = []

    class Session:
        def __init__(self):
            created.append(self)

        def close(self):
            closed.append(self)

    seen = {}

    def collect(session, channel, settings, since=None):
        seen[channel] = session
        return [Message(1, cfg(CHANNELS.index(channel) + 1), NOW - timedelta(hours=1))]

    run(tmp_path, collect, factory=lambda settings: Session())
    assert len(created) == 5
    assert len(closed) == 5
    assert len({id(s) for s in seen.values()}) == 5


def test_one_failure_in_parallel_does_not_hide_others(tmp_path):
    setup(tmp_path, {"max_parallel_channels": 4, "max_failed_channels": 1})
    data = {c: [cfg(i)] for i, c in enumerate(CHANNELS, start=1)}
    data["chan_c"] = ChannelError("HTTP 503")
    report = run(tmp_path, make_collect(data))
    assert report.exit_code == 0
    assert report.channels_failed == 1 and report.channels_ok == 4
    assert report.channel_stats["chan_c"]["failed"] is True
    assert len((tmp_path / "sub.txt").read_text(encoding="utf-8").splitlines()) == 4


def test_failure_in_parallel_aborts_by_default(tmp_path):
    setup(tmp_path, {"max_parallel_channels": 4})
    data = {c: [cfg(i)] for i, c in enumerate(CHANNELS, start=1)}
    data["chan_b"] = RuntimeError("boom")
    report = run(tmp_path, make_collect(data))
    assert report.exit_code == 1
    assert (tmp_path / "sub.txt").read_text(encoding="utf-8") == "OLD\n"


def test_session_factory_error_counts_as_channel_failure(tmp_path):
    setup(tmp_path, {"max_parallel_channels": 2}, ["chan_a", "chan_b"])

    def factory(settings):
        raise RuntimeError("no session")

    report = run(tmp_path, make_collect({"chan_a": [], "chan_b": []}), factory)
    assert report.exit_code == 1
    assert report.channels_failed == 2


def test_workers_never_exceed_channel_count(tmp_path):
    setup(tmp_path, {"max_parallel_channels": 50}, ["chan_a", "chan_b"])
    report = run(tmp_path, make_collect({"chan_a": [cfg(1)], "chan_b": [cfg(2)]}))
    assert report.exit_code == 0
