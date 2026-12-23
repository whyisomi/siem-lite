# SIEMLite — анализатор логов безопасности

[![Tests](https://github.com/whyisomi/siem-lite/actions/workflows/test.yml/badge.svg)](https://github.com/whyisomi/siem-lite/actions/workflows/test.yml)

![Дашборд SIEMLite](docs/dashboard.png)


Мини-SIEM на чистом Python: парсит логи SSH (auth.log) и nginx (access.log),
ищет признаки атак и собирает HTML-дашборд со статистикой. Без зависимостей.

## Детекты

| Правило | Уровень | Логика |
|---|---|---|
| `brute_force` | critical | ≥10 неудачных входов с одного IP за 10 минут (настраивается) |
| `success_after_bruteforce` | critical | успешный вход после ≥5 неудачных с того же IP и пользователя |
| `password_spraying` | warning | неудачные входы по ≥8 разным пользователям с одного IP |
| `http_scanning` | warning | ≥30 запросов с 404 по ≥20 разным путям с одного IP |

## Запуск

```bash
python3 siem_lite.py sample_logs/auth.log sample_logs/access.log --year 2026 --html report.html
python3 siem_lite.py /var/log/auth.log /var/log/nginx/access.log --json report.json
python3 siem_lite.py auth.log --brute-threshold 5 --window-minutes 5 --fail-on-critical
```

Отчёт: консоль (алерты), HTML-дашборд (карточки, алерты, события по часам, топ IP/пользователей/путей), JSON.

## Форматы логов

- **syslog/sshd**: `Dec 23 13:22:01 host sshd[123]: Failed password for invalid user admin from 1.2.3.4 port ...` и `Accepted password ...`
- **nginx combined**: `1.2.3.4 - user [23/Dec/2026:13:22:01 +0400] "GET / HTTP/1.1" 200 ...`
- Строки неизвестного формата пропускаются и считаются в статистике (`skipped_lines`).

## Пример вывода

```
Событий: 86 (пропущено строк: 0), алертов: 5
[CRITICAL] success_after_bruteforce 203.0.113.66: Успешный вход 'root' после 15 неудачных попыток с того же IP
[CRITICAL] brute_force 203.0.113.66: 11 неудачных входов за 10 мин (порог 10), пользователи: admin, root
[WARNING ] http_scanning 203.0.113.99: 40 запросов с 404 по 40 разным путям (перебор URL)
```

## Тесты

```bash
python3 -m unittest -v
```

## Sample-логи и демо

В `sample_logs/` — синтетические логи (IP из документальных диапазонов TEST-NET):
брутфорс с последующим успешным входом, спрей паролей по пользователям и HTTP-сканер.
`demo_report.html` — дашборд, собранный по ним.

## Ограничения

- Год для syslog-дат задаётся `--year` (syslog не хранит год).
- Нет нормализации пользователей/IP из прокси (X-Forwarded-For не учитывается).
- Пороги — эвристики учебного инструмента, для продакшна нужны Wazuh/ELK и т.п.

## Структура

```
siem_lite.py       — парсеры, детекты, статистика, HTML/JSON отчёты, CLI
test_siem_lite.py  — тесты парсинга, детектов и интеграционный тест
sample_logs/       — синтетические auth.log и access.log
demo_report.html   — пример дашборда
```

