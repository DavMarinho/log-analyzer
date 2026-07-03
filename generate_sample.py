import random
from datetime import datetime, timedelta

USERS = ["ana", "carlos", "root", "admin", "deploy"]
NORMAL_IPS = ["10.0.0.9", "10.0.0.12", "192.168.0.20"]
ATTACKER = "45.133.1.77"
HOST = "srv-prod"


def line(ts, status, user, ip):
    tag = "Failed" if status == "Failed" else "Accepted"
    pid = random.randint(1000, 9999)
    stamp = ts.strftime("%b %d %H:%M:%S")
    return f"{stamp} {HOST} sshd[{pid}]: {tag} password for {user} from {ip} port {random.randint(1024,65000)} ssh2"


def build():
    rows = []
    base = datetime(2026, 6, 20, 9, 0, 0)

    # trafego normal do dia
    t = base
    for _ in range(15):
        t += timedelta(minutes=random.randint(3, 20))
        ip = random.choice(NORMAL_IPS)
        if random.random() < 0.2:
            rows.append((t, line(t, "Failed", random.choice(USERS), ip)))
        else:
            rows.append((t, line(t, "Accepted", random.choice(USERS), ip)))

    # rajada de brute force: ~40 falhas em ~90s
    attack = datetime(2026, 6, 20, 14, 30, 0)
    t = attack
    for _ in range(40):
        t += timedelta(seconds=random.randint(1, 3))
        rows.append((t, line(t, "Failed", random.choice(USERS), ATTACKER)))
    # e no fim o atacante acerta (comprometimento)
    t += timedelta(seconds=2)
    rows.append((t, line(t, "Accepted", "admin", ATTACKER)))

    rows.sort(key=lambda r: r[0])
    return "\n".join(r[1] for r in rows) + "\n"


if __name__ == "__main__":
    with open("sample_auth.log", "w", encoding="utf-8") as f:
        f.write(build())
    print("sample_auth.log gerado.")
