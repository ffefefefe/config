from dataclasses import dataclass, field

from deduplicator import connection_key
from parser import scheme_of
from state import Entry


@dataclass
class MergeResult:
    entries: list = field(default_factory=list)
    new: int = 0
    duplicates: int = 0
    expired: int = 0
    evicted: int = 0
    rejected: int = 0
    target: int = 0


def merge(state_entries, observations, since, target_size, protocols, accept=None):
    table = {}
    expired = 0
    rejected = 0
    for entry in state_entries:
        if scheme_of(entry.link) not in protocols:
            continue
        try:
            key = connection_key(entry.link)
        except ValueError:
            continue
        if accept is not None and not accept(entry.link):
            rejected += 1
            continue
        if entry.seen < since:
            expired += 1
            continue
        current = table.get(key)
        if current is None or entry.seen > current.seen:
            table[key] = Entry(entry.link, entry.seen, entry.channel)
    new = 0
    duplicates = 0
    for link, posted, channel in observations:
        key = connection_key(link)
        current = table.get(key)
        if current is None:
            table[key] = Entry(link, posted, channel)
            new += 1
        else:
            duplicates += 1
            if posted > current.seen:
                current.seen = posted
            if not current.channel and channel:
                current.channel = channel
    ordered = sorted(table.values(), key=lambda entry: entry.seen, reverse=True)
    target = target_size if target_size else len(ordered)
    evicted = max(0, len(ordered) - target)
    return MergeResult(ordered[:target], new, duplicates, expired, evicted, rejected, target)
