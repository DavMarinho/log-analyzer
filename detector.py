from datetime import timedelta


def detect_bruteforce(events, window_seconds=60, threshold=5):
    """Aponta IPs com muitas falhas de login numa janela curta de tempo.

    A diferenca pra uma contagem simples: aqui a gente procura o pico dentro de
    uma janela deslizante de `window_seconds`. "5 falhas em 60s" e sinal de
    ataque; "5 falhas espalhadas no dia" e so gente esquecendo a senha.
    """
    window = timedelta(seconds=window_seconds)
    failed_by_ip = {}
    for e in events:
        if e["status"] == "Failed":
            failed_by_ip.setdefault(e["ip"], []).append(e["timestamp"])

    alerts = []
    for ip, times in failed_by_ip.items():
        times.sort()
        # dois ponteiros: maior numero de falhas dentro de qualquer janela
        start = 0
        peak = 0
        peak_time = times[0]
        for end in range(len(times)):
            while times[end] - times[start] > window:
                start += 1
            count = end - start + 1
            if count > peak:
                peak = count
                peak_time = times[start]

        if peak >= threshold:
            alerts.append({
                "ip": ip,
                "total_failures": len(times),
                "peak_in_window": peak,
                "window_seconds": window_seconds,
                "first_seen": times[0],
                "last_seen": times[-1],
                "burst_started": peak_time,
            })

    alerts.sort(key=lambda a: a["peak_in_window"], reverse=True)
    return alerts


def successful_after_attack(events, alert_ips):
    """IPs que erraram muito e DEPOIS acertaram = possivel comprometimento."""
    hits = []
    for ip in alert_ips:
        ip_events = sorted(
            (e for e in events if e["ip"] == ip), key=lambda e: e["timestamp"]
        )
        saw_failure = False
        for e in ip_events:
            if e["status"] == "Failed":
                saw_failure = True
            elif e["status"] == "Accepted" and saw_failure:
                hits.append({"ip": ip, "user": e["user"], "when": e["timestamp"]})
                break
    return hits
