import re
from datetime import datetime

# Linhas tipicas de auth.log (SSH):
# Jan 10 13:55:36 server sshd[1234]: Failed password for root from 10.0.0.5 port 22 ssh2
# Jan 10 13:55:40 server sshd[1235]: Accepted password for ana from 10.0.0.9 port 22 ssh2
LINE_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+"
    r"(?P<status>Failed|Accepted)\s+password\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_timestamp(raw, year):
    # syslog nao guarda o ano, entao passamos ele por fora
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")


def parse_line(line, year):
    m = LINE_RE.search(line)
    if not m:
        return None
    return {
        "timestamp": parse_timestamp(m.group("ts"), year),
        "status": m.group("status"),
        "user": m.group("user"),
        "ip": m.group("ip"),
    }


def parse_file(path, year=None):
    year = year or datetime.now().year
    events = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            event = parse_line(line, year)
            if event:
                events.append(event)
    return events
