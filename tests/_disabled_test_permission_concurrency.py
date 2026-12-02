import threading

def test_only_one_consume_succeeds(conn, approval_id, action, params):
    results = []
    def attempt():
        results.append(consume_approval(conn, approval_id, action, params))

    threads = [threading.Thread(target=attempt) for _ in range(10)]
    for t in threads: t.start()
    for t in threads: t.join()

    assert results.count(True) == 1
    assert results.count(False) == 9