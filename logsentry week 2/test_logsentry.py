from logsentry import find_bruteforce_ips, find_spraying_ips


def make(ts, user, ip, status="FAILED"):
    return {"timestamp": ts, "user": user, "ip": ip, "status": status}


def test_fast_burst_is_flagged():
    # 5 failures inside 60 seconds
    records = [make(f"2026-12-04 10:00:{s:02d}", "admin", "10.0.0.1") for s in (0, 10, 20, 30, 40)]
    assert "10.0.0.1" in find_bruteforce_ips(records)


def test_slow_failures_are_not_flagged():
    # 5 failures spread over an hour
    times = ["10:00:00", "10:15:00", "10:30:00", "10:45:00", "11:00:00"]
    records = [make(f"2026-12-04 {t}", "bob", "10.0.0.2") for t in times]
    assert "10.0.0.2" not in find_bruteforce_ips(records)


def test_four_failures_are_not_enough():
    records = [make(f"2026-12-04 10:00:{s:02d}", "admin", "10.0.0.3") for s in (0, 5, 10, 15)]
    assert find_bruteforce_ips(records) == {}


def test_out_of_order_lines_still_work():
    seconds = (40, 0, 30, 10, 20)  # shuffled
    records = [make(f"2026-12-04 10:00:{s:02d}", "admin", "10.0.0.4") for s in seconds]
    assert "10.0.0.4" in find_bruteforce_ips(records)


def test_successful_logins_are_ignored():
    records = [make(f"2026-12-04 10:00:{s:02d}", "alice", "10.0.0.5", "SUCCESS") for s in (0, 5, 10, 15, 20)]
    assert find_bruteforce_ips(records) == {}


def test_threshold_can_be_changed():
    records = [make(f"2026-12-04 10:00:{s:02d}", "admin", "10.0.0.6") for s in (0, 5, 10)]
    assert find_bruteforce_ips(records, threshold=3) != {}


def test_password_spraying_is_flagged():
    users = ["a", "b", "c", "d", "e"]
    records = [make(f"2026-12-04 10:00:{i*10:02d}", u, "10.0.0.7") for i, u in enumerate(users)]
    assert "10.0.0.7" in find_spraying_ips(records)
