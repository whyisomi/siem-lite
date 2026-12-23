#!/usr/bin/env python3
"""SIEMLite — анализатор логов безопасности с детектом атак и HTML-дашбордом.

Только стандартная библиотека Python 3.10+.

Поддерживает два формата:
  * syslog/auth.log (SSH: Failed/Accepted password ...)
  * nginx access log (combined)
Автоопределение формата по каждой строке.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path


SSH_FAILED = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port \d+")
SSH_ACCEPTED = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port \d+")
NGINX = re.compile(
    r'^(?P<ip>\d+\.\d+\.\d+\.\d+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) \S+ "[^"]*" "[^"]*"')


@dataclass
class Event:
    time: str          # ISO-8601
    source: str        # ssh | nginx
    ip: str
    user: str = "-"
    action: str = ""   # failed_login | accepted_login | http_request
    status: int | None = None
    path: str = ""


@dataclass
class Alert:
    severity: str      # info | warning | critical
    rule: str
    ip: str
    detail: str
    first_seen: str = ""
    last_seen: str = ""


def _syslog_time(mon: str, day: str, tm: str, year: int) -> str:
    dt = datetime.strptime(f"{mon} {int(day)} {tm} {year}", "%b %d %H:%M:%S %Y")
    return dt.isoformat()


def parse_line(line: str, year: int) -> Event | None:
    m = SSH_FAILED.match(line)
    if m:
        return Event(_syslog_time(m["mon"], m["day"], m["time"], year), "ssh",
                     m["ip"], m["user"], "failed_login")
    m = SSH_ACCEPTED.match(line)
    if m:
        return Event(_syslog_time(m["mon"], m["day"], m["time"], year), "ssh",
                     m["ip"], m["user"], "accepted_login")
    m = NGINX.match(line)
    if m:
        dt = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
        return Event(dt.isoformat(), "nginx", m["ip"], m["user"],
                     "http_request", int(m["status"]), m["path"])
    return None


def parse_file(path: Path, year: int) -> tuple[list[Event], int]:
    events: list[Event] = []
    skipped = 0
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        ev = parse_line(line, year)
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    events.sort(key=lambda e: e.time)
    return events, skipped


def _max_window(events: list[Event], window: timedelta) -> tuple[int, Event, Event]:
    """Максимум событий одного IP в любом окне; возвращает (count, first, last)."""
    best = (0, events[0], events[0])
    times = [datetime.fromisoformat(e.time) for e in events]
    j = 0
    for i, t in enumerate(times):
        while j < len(events) and (times[j] - t) <= window:
            j += 1
        if j - i > best[0]:
            best = (j - i, events[i], events[j - 1])
        if j == i:
            j += 1
    return best


def detect(events: list[Event], brute_threshold: int = 10, window_minutes: int = 10,
           spray_users: int = 8, scan_404: int = 30) -> list[Alert]:
    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)
    failed_by_ip: dict[str, list[Event]] = defaultdict(list)
    accepted: list[Event] = []
    http_by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.action == "failed_login":
            failed_by_ip[e.ip].append(e)
        elif e.action == "accepted_login":
            accepted.append(e)
        elif e.action == "http_request":
            http_by_ip[e.ip].append(e)

    for ip, evs in failed_by_ip.items():
        count, first, last = _max_window(evs, window)
        users = sorted({e.user for e in evs})
        if count >= brute_threshold:
            alerts.append(Alert("critical", "brute_force", ip,
                                f"{count} неудачных входов за {window_minutes} мин "
                                f"(порог {brute_threshold}), пользователи: {', '.join(users[:5])}",
                                first.time, last.time))
        if len(users) >= spray_users:
            alerts.append(Alert("warning", "password_spraying", ip,
                                f"Неудачные входы по {len(users)} разным пользователям: {', '.join(users[:8])}",
                                evs[0].time, evs[-1].time))

    fails_by_ip_user: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if e.action == "failed_login":
            fails_by_ip_user[(e.ip, e.user)].append(e)
    for e in accepted:
        prior = [f for f in fails_by_ip_user.get((e.ip, e.user), []) if f.time < e.time]
        if len(prior) >= 5:
            alerts.append(Alert("critical", "success_after_bruteforce", e.ip,
                                f"Успешный вход '{e.user}' после {len(prior)} неудачных попыток с того же IP",
                                prior[0].time, e.time))

    for ip, evs in http_by_ip.items():
        not_found = [e for e in evs if e.status == 404]
        paths = {e.path.split("?")[0] for e in not_found}
        if len(not_found) >= scan_404 and len(paths) >= 20:
            alerts.append(Alert("warning", "http_scanning", ip,
                                f"{len(not_found)} запросов с 404 по {len(paths)} разным путям (перебор URL)",
                                not_found[0].time, not_found[-1].time))

    order = {"critical": 0, "warning": 1, "info": 2}
    return sorted(alerts, key=lambda a: (order[a.severity], a.first_seen))


def build_stats(events: list[Event], skipped: int) -> dict:
    hours: Counter = Counter(e.time[:13] for e in events)
    return {
        "total_events": len(events),
        "skipped_lines": skipped,
        "failed_logins": sum(1 for e in events if e.action == "failed_login"),
        "accepted_logins": sum(1 for e in events if e.action == "accepted_login"),
        "http_requests": sum(1 for e in events if e.action == "http_request"),
        "http_errors_4xx_5xx": sum(1 for e in events if e.status and e.status >= 400),
        "top_ips": Counter(e.ip for e in events).most_common(10),
        "top_users": Counter(e.user for e in events if e.user != "-").most_common(10),
        "top_paths": Counter(e.path for e in events if e.path).most_common(10),
        "top_status": Counter(str(e.status) for e in events if e.status).most_common(10),
        "hours": sorted(hours.items()),
    }


def render_html(events: list[Event], alerts: list[Alert], stats: dict, sources: list[str]) -> str:
    esc = html.escape
    max_hour = max((c for _, c in stats["hours"]), default=1) or 1
    bars = "".join(
        f"<div class='bar-row'><span>{esc(h)}</span>"
        f"<div class='bar' style='width:{c * 100 // max_hour}%'></div><b>{c}</b></div>"
        for h, c in stats["hours"]) or "<p>Нет событий</p>"
    crit = sum(1 for a in alerts if a.severity == "critical")
    warn = sum(1 for a in alerts if a.severity == "warning")

    def table(rows, cols):
        body = "".join("<tr>" + "".join(f"<td>{esc(str(r[c]))}</td>" for c in cols) + "</tr>"
                       for r in rows) or f"<tr><td colspan='{len(cols)}'>—</td></tr>"
        return "<table><tr>" + "".join(f"<th>{esc(c)}</th>" for c in cols) + "</tr>" + body + "</table>"

    alert_rows = [{"Уровень": a.severity.upper(), "Правило": a.rule, "IP": a.ip,
                   "Детали": a.detail, "Период": f"{a.first_seen} … {a.last_seen}"} for a in alerts]
    return f"""<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<title>SIEMLite — отчёт по логам</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f1419;color:#e6edf3;margin:2rem}}
h1,h2{{color:#58a6ff}} .cards{{display:flex;gap:1rem;flex-wrap:wrap}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1rem 1.5rem}}
.card b{{font-size:1.6rem;display:block}} table{{border-collapse:collapse;margin:.5rem 0 1.5rem}}
th,td{{border:1px solid #30363d;padding:.4rem .7rem;text-align:left}}
.bar-row{{display:flex;align-items:center;gap:.5rem;margin:.2rem 0}}
.bar-row span{{width:150px;font-size:.85rem}} .bar{{background:#58a6ff;height:14px;min-width:2px}}
footer{{opacity:.7;margin-top:2rem}}</style></head><body>
<h1>SIEMLite — отчёт по логам</h1>
<p>Источники: {esc(', '.join(sources))}</p>
<div class="cards">
<div class="card"><b>{stats['total_events']}</b>событий</div>
<div class="card"><b>{stats['failed_logins']}</b>неудачных входов</div>
<div class="card"><b>{stats['accepted_logins']}</b>успешных входов</div>
<div class="card"><b>{stats['http_errors_4xx_5xx']}</b>HTTP-ошибок</div>
<div class="card"><b>{crit}</b>critical-алертов</div>
<div class="card"><b>{warn}</b>warning-алертов</div>
</div>
<h2>Алерты</h2>
{table(alert_rows, ["Уровень", "Правило", "IP", "Детали", "Период"])}
<h2>События по часам</h2>{bars}
<h2>Топ IP</h2>{table([{"IP": ip, "Событий": n} for ip, n in stats['top_ips']], ["IP", "Событий"])}
<h2>Топ пользователей</h2>{table([{"Пользователь": u, "Событий": n} for u, n in stats['top_users']], ["Пользователь", "Событий"])}
<h2>Топ путей</h2>{table([{"Путь": p, "Запросов": n} for p, n in stats['top_paths']], ["Путь", "Запросов"])}
<h2>HTTP-статусы</h2>{table([{"Статус": s, "Кол-во": n} for s, n in stats['top_status']], ["Статус", "Кол-во"])}
<footer>Пропущено строк (неизвестный формат): {stats['skipped_lines']}</footer>
</body></html>"""


def analyse(paths: list[Path], year: int, **detect_kwargs):
    events: list[Event] = []
    skipped = 0
    for p in paths:
        ev, sk = parse_file(p, year)
        events.extend(ev)
        skipped += sk
    events.sort(key=lambda e: e.time)
    return events, detect(events, **detect_kwargs), build_stats(events, skipped)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="SIEMLite — анализатор логов. ")
    p.add_argument("logs", nargs="+", help="Файлы логов (auth.log / nginx access.log)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="Год для syslog-дат")
    p.add_argument("--brute-threshold", type=int, default=10)
    p.add_argument("--window-minutes", type=int, default=10)
    p.add_argument("--html", dest="html_path", help="HTML-дашборд")
    p.add_argument("--json", dest="json_path", help="JSON-отчёт")
    p.add_argument("--fail-on-critical", action="store_true", help="Exit 1 при critical-алертах")
    args = p.parse_args(argv)
    paths = [Path(x) for x in args.logs]
    for path in paths:
        if not path.exists():
            print(f"Ошибка: файл не найден: {path}", file=sys.stderr)
            return 2
    events, alerts, stats = analyse(paths, args.year,
                                    brute_threshold=args.brute_threshold,
                                    window_minutes=args.window_minutes)
    print(f"Событий: {stats['total_events']} (пропущено строк: {stats['skipped_lines']}), "
          f"алертов: {len(alerts)}")
    for a in alerts:
        print(f"[{a.severity.upper():8}] {a.rule} {a.ip}: {a.detail}")
    if args.html_path:
        Path(args.html_path).write_text(
            render_html(events, alerts, stats, [str(x) for x in paths]), encoding="utf-8")
    if args.json_path:
        payload = {"sources": [str(x) for x in paths], "stats": stats,
                   "alerts": [asdict(a) for a in alerts]}
        Path(args.json_path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return 1 if (args.fail_on_critical and any(a.severity == "critical" for a in alerts)) else 0


if __name__ == "__main__":
    raise SystemExit(main())
