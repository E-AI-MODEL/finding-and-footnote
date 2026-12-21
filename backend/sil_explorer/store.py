"""Private storage and the job queue. One directory per run; nothing is shared between runs."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from . import use_ngbse

use_ngbse()
from ngbse.hosted import private_open, private_root  # noqa: E402  (reused from the upstream hosting layer)

MAX_ACTIVE = 2
MAX_QUEUED = 4
MAX_RUNS = 30
MAX_AGE_SECONDS = 72 * 3600
MAX_STORAGE = 1024 * 1024 * 1024
ACTIVE = ("queued", "running")


def default_root():
    return Path(os.environ.get("SIL_EXPLORER_DATA") or (Path.home() / ".sil-explorer" / "data")).resolve()


def init(root):
    root = Path(root)
    root.parent.mkdir(parents=True, exist_ok=True)
    root = private_root(root, create=True)
    (root / "runs").mkdir(mode=0o700, exist_ok=True)
    with db(root) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, created REAL NOT NULL, updated REAL NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('queued','running','finished','failed','cancelled','interrupted')),
            scope TEXT NOT NULL, pid INTEGER)""")
        c.commit()
    return root


@contextmanager
def db(root):
    path = Path(root) / "queue.sqlite"
    os.close(private_open(path, os.O_CREAT | os.O_RDWR))
    with closing(sqlite3.connect(path, timeout=5)) as c:
        c.row_factory = sqlite3.Row
        yield c


def run_dir(root, rid):
    return Path(root) / "runs" / rid


def write_json(path, value):
    tmp = Path(str(path) + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=False)
    os.replace(tmp, path)


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def storage_used(root):
    total = 0
    for base, _dirs, files in os.walk(root):
        for name in files:
            try:
                total += os.lstat(os.path.join(base, name)).st_size
            except OSError:
                pass
    return total


def purge(root, c):
    """Bounded retention: old and surplus finished runs are removed with their evidence."""
    rows = list(c.execute("SELECT id,updated FROM jobs WHERE state NOT IN ('queued','running') ORDER BY updated DESC"))
    now = time.time()
    for i, row in enumerate(rows):
        if i >= MAX_RUNS or now - row["updated"] > MAX_AGE_SECONDS:
            shutil.rmtree(run_dir(root, row["id"]), ignore_errors=True)
            c.execute("DELETE FROM jobs WHERE id=?", (row["id"],))


class Busy(Exception):
    pass


def enqueue(root, rid, scope):
    with db(root) as c:
        c.execute("BEGIN IMMEDIATE")
        purge(root, c)
        waiting = c.execute("SELECT COUNT(*) FROM jobs WHERE state='queued'").fetchone()[0]
        if waiting >= MAX_QUEUED or storage_used(root) > MAX_STORAGE:
            c.rollback()
            raise Busy()
        now = time.time()
        c.execute("INSERT INTO jobs VALUES (?,?,?,?,?,NULL)", (rid, now, now, "queued", json.dumps(scope)))
        c.commit()


def job(root, rid):
    with db(root) as c:
        row = c.execute("SELECT id,created,updated,state,scope FROM jobs WHERE id=?", (rid,)).fetchone()
    return dict(row) if row else None


def recent_ids(root, limit=MAX_RUNS + MAX_ACTIVE + MAX_QUEUED):
    """Newest first. Runs older than the retention window are not listed even before they are purged."""
    with db(root) as c:
        rows = c.execute("SELECT id FROM jobs WHERE state IN ('queued','running') OR updated>? ORDER BY created DESC LIMIT ?",
                         (time.time() - MAX_AGE_SECONDS, limit)).fetchall()
    return [row["id"] for row in rows]


def set_state(root, rid, state, *, only_from=None, pid=None):
    with db(root) as c:
        c.execute("BEGIN IMMEDIATE")
        if only_from:
            marks = ",".join("?" * len(only_from))
            cur = c.execute(f"UPDATE jobs SET state=?,updated=?,pid=COALESCE(?,pid) WHERE id=? AND state IN ({marks})",
                            (state, time.time(), pid, rid, *only_from))
        else:
            cur = c.execute("UPDATE jobs SET state=?,updated=?,pid=COALESCE(?,pid) WHERE id=?", (state, time.time(), pid, rid))
        c.commit()
        return cur.rowcount == 1


def claim(root):
    with db(root) as c:
        c.execute("BEGIN IMMEDIATE")
        running = c.execute("SELECT COUNT(*) FROM jobs WHERE state='running'").fetchone()[0]
        row = c.execute("SELECT id,scope FROM jobs WHERE state='queued' ORDER BY created LIMIT 1").fetchone() if running < MAX_ACTIVE else None
        if row:
            c.execute("UPDATE jobs SET state='running',updated=? WHERE id=?", (time.time(), row["id"]))
        c.commit()
    return (row["id"], json.loads(row["scope"])) if row else None


def interrupt_stale(root):
    """At service start nothing can be running: a previous process died. Never re-run silently."""
    with db(root) as c:
        c.execute("UPDATE jobs SET state='interrupted',updated=? WHERE state='running'", (time.time(),))
        c.commit()
