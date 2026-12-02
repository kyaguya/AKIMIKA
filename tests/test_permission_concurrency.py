import sqlite3
from concurrent.futures import ThreadPoolExecutor
from app.core.permissions import consume_approval, create_approval
from app.db.connection import init_db


def test_single_use_and_fingerprint_tampering(tmp_path):
    db_path = tmp_path / "perm_basic.db"
    init_db(db_path)

    with sqlite3.connect(db_path) as conn:
        action = "delete_file"
        params = {"path": "docs/rahasia.txt"}
        aid = create_approval(conn, action, params)

        # Manipulasi parameter (path diganti) -> wajib gagal
        assert consume_approval(conn, aid, action, {"path": "docs/lain.txt"}) is False

        # Parameter asli -> berhasil (pertama kali)
        assert consume_approval(conn, aid, action, params) is True

        # Replay dengan parameter asli -> wajib gagal (sudah consumed)
        assert consume_approval(conn, aid, action, params) is False


def test_only_one_consume_succeeds_under_concurrency(tmp_path):
    db_path = tmp_path / "perm_race.db"
    init_db(db_path)

    action = "run_shell"
    params = {"cmd": "echo hello"}

    with sqlite3.connect(db_path) as conn:
        aid = create_approval(conn, action, params)

    def worker():
        # Tiap thread membuka koneksi terpisah (simulasi request paralel)
        with sqlite3.connect(db_path, timeout=10.0) as thread_conn:
            return consume_approval(thread_conn, aid, action, params)

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda _: worker(), range(10)))

    # Dari 10 thread serentak, TEPAT 1 yang boleh sukses
    assert results.count(True) == 1
    assert results.count(False) == 9