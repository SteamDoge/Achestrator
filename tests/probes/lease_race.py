"""Exercise SQLite claim, expiration and result fencing using independent connections."""
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier


def claim(db_path, worker, now):
    with closing(sqlite3.connect(db_path, timeout=10)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.execute(
            """UPDATE shard SET state='leased', worker=?, gen=gen+1, expires=?
               WHERE id=1 AND (state='queued' OR (state='leased' AND expires<=?))""",
            (worker, now + 45, now),
        )
        return cursor.rowcount


def publish(conn, worker, gen, now):
    with conn:
        return conn.execute(
            """UPDATE shard SET state='succeeded' WHERE id=1 AND state='leased'
               AND worker=? AND gen=? AND expires>?""",
            (worker, gen, now),
        ).rowcount


def require(actual, expected, case):
    if actual != expected:
        raise AssertionError(f"{case}: expected {expected}, got {actual}")


def main():
    with tempfile.TemporaryDirectory() as folder:
        db_path = Path(folder) / "queue.sqlite"
        with closing(sqlite3.connect(db_path)) as conn:
            require(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal", "journal")
            conn.execute(
                """CREATE TABLE shard (id INTEGER PRIMARY KEY, state TEXT NOT NULL,
                   gen INTEGER NOT NULL, worker TEXT, expires INTEGER)"""
            )
            conn.execute("INSERT INTO shard VALUES (1, 'queued', 0, NULL, NULL)")
            conn.commit()
            ready = Barrier(8)

            def contend(index):
                ready.wait(timeout=10)
                return claim(db_path, f"w{index}", 100)

            with ThreadPoolExecutor(max_workers=8) as pool:
                require(sum(pool.map(contend, range(8))), 1, "unique claim")

            previous = conn.execute("SELECT worker FROM shard").fetchone()[0]
            require(publish(conn, previous, 1, 145), 0, "expired before reclaim")
            require(claim(db_path, "replacement", 146), 1, "reassignment")
            require(publish(conn, previous, 1, 147), 0, "stale generation")
            require(publish(conn, "replacement", 2, 147), 1, "current lease")
            require(claim(db_path, "late", 300), 0, "terminal state")
        print(f"PASS SQLite {sqlite3.sqlite_version}: 8 contenders, expiry, fencing, publication")


if __name__ == "__main__":
    main()
