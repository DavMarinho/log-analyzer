from datetime import datetime, timedelta

from detector import detect_bruteforce, successful_after_attack


def failed(ip, t):
    return {"ip": ip, "status": "Failed", "user": "root", "timestamp": t}


def accepted(ip, t, user="root"):
    return {"ip": ip, "status": "Accepted", "user": user, "timestamp": t}


def test_burst_is_detected():
    base = datetime(2026, 1, 1, 10, 0, 0)
    events = [failed("1.1.1.1", base + timedelta(seconds=i * 5)) for i in range(6)]
    alerts = detect_bruteforce(events, window_seconds=60, threshold=5)
    assert len(alerts) == 1
    assert alerts[0]["ip"] == "1.1.1.1"
    assert alerts[0]["peak_in_window"] >= 5


def test_spread_out_failures_not_flagged():
    base = datetime(2026, 1, 1, 10, 0, 0)
    # 6 falhas, mas 1 por hora: nao e brute force
    events = [failed("2.2.2.2", base + timedelta(hours=i)) for i in range(6)]
    alerts = detect_bruteforce(events, window_seconds=60, threshold=5)
    assert alerts == []


def test_below_threshold_not_flagged():
    base = datetime(2026, 1, 1, 10, 0, 0)
    events = [failed("3.3.3.3", base + timedelta(seconds=i)) for i in range(4)]
    alerts = detect_bruteforce(events, window_seconds=60, threshold=5)
    assert alerts == []


def test_success_after_attack_detected():
    base = datetime(2026, 1, 1, 10, 0, 0)
    events = [failed("4.4.4.4", base + timedelta(seconds=i)) for i in range(6)]
    events.append(accepted("4.4.4.4", base + timedelta(seconds=30), "admin"))
    hits = successful_after_attack(events, ["4.4.4.4"])
    assert len(hits) == 1
    assert hits[0]["user"] == "admin"
