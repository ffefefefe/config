import base64
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import collector
import compat
import config
import deduplicator
import normalizer
import parser as link_parser
import state as state_store
import window

log = logging.getLogger("monsmain")

OUTCOME_TEXT = {
    "updated": "فایل به‌روزرسانی شد",
    "unchanged": "محتوا تغییری نکرده؛ فایل بدون تغییر ماند",
    "kept_no_configs": "کانفیگی پیدا نشد؛ فایل قبلی حفظ شد",
    "failed": "اجرا ناموفق بود؛ فایل قبلی حفظ شد",
}


REASON_TEXT = {
    "transport": "نوع انتقال حذف‌شده طبق تنظیمات",
    "ss_method": "متد رمزنگاری شادوساکس غیرمجاز",
    "bad_host": "آدرس سرور بدیهی خراب (IP خصوصی، localhost، دامنه نمونه)",
    "bad_secret": "شناسه یا رمز نمونه",
    "reality_key": "Reality بدون کلید عمومی",
    "unreadable": "ساختار ناخوانا",
}


@dataclass
class Report:
    channels_configured: int = 0
    channels_ok: int = 0
    channels_failed: int = 0
    messages_checked: int = 0
    configs_extracted: int = 0
    configs_duplicate: int = 0
    configs_invalid: int = 0
    configs_new: int = 0
    configs_expired: int = 0
    configs_evicted: int = 0
    configs_filtered: int = 0
    configs_published: int = 0
    outcome: str = "failed"
    exit_code: int = 1
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    filtered_reasons: dict = field(default_factory=dict)
    channel_stats: dict = field(default_factory=dict)

    def rows(self):
        reasons = [
            (f"  ↳ {REASON_TEXT.get(reason, reason)}", count)
            for reason, count in sorted(self.filtered_reasons.items())
        ]
        return self._base_rows(reasons)

    def channel_rows(self):
        rows = []
        for channel, stats in self.channel_stats.items():
            label = channel or "(بدون کانال)"
            status = "خطا" if stats.get("failed") else "موفق"
            rows.append(
                (label, stats.get("messages", 0), stats.get("configs", 0), stats.get("published", 0), status)
            )
        return rows

    def _base_rows(self, reasons):
        return [
            ("تعداد کانال‌های تنظیم‌شده", self.channels_configured),
            ("کانال‌های دریافت‌شده با موفقیت", self.channels_ok),
            ("کانال‌های دارای خطا", self.channels_failed),
            ("پیام‌های بررسی‌شده", self.messages_checked),
            ("کانفیگ‌های استخراج‌شده", self.configs_extracted),
            ("کانفیگ‌های تکراری", self.configs_duplicate),
            ("کانفیگ‌های نامعتبر", self.configs_invalid),
            ("کانفیگ‌های فیلترشده (سازگاری و موارد بدیهی خراب)", self.configs_filtered),
            *reasons,
            ("کانفیگ‌های جدید افزوده‌شده", self.configs_new),
            ("حذف‌شده به‌دلیل گذشتن از مدت‌زمان مجاز", self.configs_expired),
            ("حذف‌شده برای جا باز کردن (قدیمی‌ترین‌ها)", self.configs_evicted),
            ("کانفیگ‌های انتشاریافته", self.configs_published),
            ("وضعیت به‌روزرسانی فایل", OUTCOME_TEXT[self.outcome]),
        ]


def _annotate(level, message):
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{level}::{message}", flush=True)
    elif level == "error":
        log.error(message)
    else:
        log.warning(message)


def _write_summary(report):
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return
    lines = ["## گزارش اجرای monsmain", "", "| مورد | مقدار |", "| --- | --- |"]
    lines += [f"| {label} | {value} |" for label, value in report.rows()]
    channel_rows = report.channel_rows()
    if channel_rows:
        lines += ["", "### وضعیت هر کانال", "", "| کانال | پیام‌ها | کانفیگ مجاز در بازه | در لیست نهایی | وضعیت |", "| --- | --- | --- | --- | --- |"]
        lines += [f"| {c} | {a} | {b} | {d} | {e} |" for c, a, b, d, e in channel_rows]
    if report.warnings:
        lines += ["", "### هشدارها"]
        lines += [f"- {warning}" for warning in report.warnings]
    if report.errors:
        lines += ["", "### خطاها"]
        lines += [f"- {error}" for error in report.errors]
    try:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        pass


def _finish(report, outcome, exit_code):
    report.outcome = outcome
    report.exit_code = exit_code
    log.info("========== گزارش اجرا ==========")
    for label, value in report.rows():
        log.info("%s: %s", label, value)
    for channel, messages, configs, published, status in report.channel_rows():
        log.info("کانال %s: پیام=%s، کانفیگ مجاز=%s، در لیست نهایی=%s، %s", channel, messages, configs, published, status)
    for warning in report.warnings:
        _annotate("warning", warning)
    for error in report.errors:
        _annotate("error", error)
    _write_summary(report)
    return report


def write_if_changed(path, content):
    try:
        existing = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        existing = None
    if existing == content:
        return False
    temp = path.with_name(path.name + ".tmp")
    try:
        temp.write_text(content, encoding="utf-8", newline="\n")
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()
    return True


def _fetch_channel(channel, collect, session_factory, settings, since):
    session = None
    try:
        session = session_factory(settings)
        return channel, collect(session, channel, settings, since), None
    except collector.ChannelError as exc:
        return channel, None, f"کانال {channel}: {exc}"
    except Exception as exc:
        return channel, None, f"کانال {channel}: خطای غیرمنتظره ({type(exc).__name__})"
    finally:
        close = getattr(session, "close", None)
        if callable(close):
            close()


def run(base_dir, collect=None, session_factory=None, now=None):
    collect = collect or collector.collect_channel
    session_factory = session_factory or collector.make_session
    base = Path(base_dir)
    report = Report()
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)

    try:
        settings = config.load_settings(base / "settings.json")
        channels, rejected = config.load_sources(base / "sources.txt")
    except config.ConfigError as exc:
        report.errors.append(f"خطای تنظیمات: {exc}")
        return _finish(report, "failed", 1)

    for line in rejected:
        _annotate("warning", f"خط نامعتبر در sources.txt نادیده گرفته شد: {line}")

    report.channels_configured = len(channels)
    if not channels:
        report.errors.append("هیچ کانال معتبری در sources.txt وجود ندارد")
        return _finish(report, "failed", 1)

    since = now - timedelta(hours=settings.max_age_hours)
    fetched = []
    failures = []
    workers = max(1, min(settings.max_parallel_channels, len(channels)))
    log.info("دریافت %d کانال با %d اجرای هم‌زمان", len(channels), workers)

    def fetch(channel):
        return _fetch_channel(channel, collect, session_factory, settings, since)

    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = list(pool.map(fetch, channels))
    else:
        outcomes = [fetch(channel) for channel in channels]

    for channel, messages, failure in outcomes:
        if failure is not None:
            failures.append(failure)
            report.channel_stats[channel] = {"failed": True}
            continue
        report.channels_ok += 1
        report.messages_checked += len(messages)
        report.channel_stats[channel] = {"messages": len(messages), "configs": 0, "published": 0}
        fetched.extend((channel, message) for message in messages)
        log.info("کانال %s: %d پیام دریافت شد", channel, len(messages))

    report.channels_failed = len(failures)
    if failures:
        tolerated = report.channels_ok > 0 and len(failures) <= settings.max_failed_channels
        if not tolerated:
            report.errors.extend(failures)
            report.errors.append("دریافت برخی کانال‌ها ناموفق بود؛ انتشار متوقف شد")
            return _finish(report, "failed", 1)
        report.warnings.extend(
            f"{failure}؛ کانفیگ‌های قبلی این کانال تا انقضا حفظ می‌شود" for failure in failures
        )

    observations = []
    undated = 0
    for channel, message in fetched:
        posted = message.posted_at
        if posted is None:
            undated += 1
            posted = now
        if posted < since:
            continue
        valid, invalid = link_parser.extract_configs(message.text, settings.protocols)
        report.configs_extracted += len(valid)
        report.configs_invalid += invalid
        for link in valid:
            reason = compat.reject_reason(link, settings)
            if reason is not None:
                report.configs_filtered += 1
                report.filtered_reasons[reason] = report.filtered_reasons.get(reason, 0) + 1
                continue
            report.channel_stats[channel]["configs"] += 1
            observations.append((link, posted, channel))
    if undated:
        report.warnings.append(f"{undated} پیام بدون زمان بود و زمان اجرا برای آن‌ها در نظر گرفته شد")
    for channel, stats in report.channel_stats.items():
        if not stats.get("failed") and stats["configs"] == 0:
            report.warnings.append(f"کانال {channel} در بازه بررسی هیچ کانفیگ مجازی نداشت")

    state_path = base / settings.state_file
    saved = state_store.load_state(state_path)
    if saved.problem:
        report.warnings.append(saved.problem)

    result = window.merge(
        saved.entries,
        observations,
        since,
        settings.max_configs,
        settings.protocols,
        accept=lambda link: compat.reject_reason(link, settings) is None,
    )
    report.configs_new = result.new
    report.configs_duplicate = result.duplicates
    report.configs_expired = result.expired
    report.configs_evicted = result.evicted
    report.configs_filtered += result.rejected

    channel_names = [entry.channel for entry in result.entries] if settings.name_with_channel else None
    renamed, skipped = normalizer.rename_all(
        [entry.link for entry in result.entries], settings.name_prefix, channels=channel_names
    )
    report.configs_invalid += skipped

    if not renamed:
        report.warnings.append("هیچ کانفیگی برای انتشار پیدا نشد؛ فایل قبلی حفظ شد")
        return _finish(report, "kept_no_configs", 0)

    for entry in result.entries:
        stats = report.channel_stats.setdefault(entry.channel, {"messages": 0, "configs": 0, "published": 0})
        stats["published"] = stats.get("published", 0) + 1

    content = "\n".join(renamed) + "\n"
    state_content = state_store.dump_state(result.entries, result.target)
    try:
        changed = write_if_changed(base / settings.output_file, content)
        if settings.write_base64:
            encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
            changed = write_if_changed(base / settings.base64_file, encoded) or changed
        changed = write_if_changed(state_path, state_content) or changed
    except OSError as exc:
        report.errors.append(f"نوشتن فایل خروجی ناموفق بود: {type(exc).__name__}")
        return _finish(report, "failed", 1)

    report.configs_published = len(renamed)
    return _finish(report, "updated" if changed else "unchanged", 0)


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    report = run(Path(__file__).resolve().parent)
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
