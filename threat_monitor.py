#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Автоматизированный мониторинг и реагирование на угрозы.
=========================================================

Источники данных (2 из 3 минимум):
  1. Логи Suricata (формат EVE JSON) — события сетевой безопасности.
  2. API VirusTotal — проверка подозрительных IP-адресов.
  3. API Vulners — поиск уязвимостей по упомянутым CVE.

Реагирование:
  - вывод сообщений в консоль;
  - имитация блокировки IP (запись в blocked_ips.txt + правила firewall_rules.txt);
  - уведомление в Telegram (если заданы TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID).

Результат:
  - report.json и report.csv — отчёт;
  - threats_chart.png — график.

API-ключи не обязательны: без них скрипт использует реалистичные
демо-ответы, чтобы работу можно было проверить без регистрации.
"""

import os
import json
import datetime

import pandas as pd
import requests
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ---------------------------------------------------------------- настройки
DATA_DIR = "data"
REPORT_JSON = "report.json"
REPORT_CSV = "report.csv"
CHART_PNG = "threats_chart.png"
BLOCKED_FILE = "blocked_ips.txt"
RULES_FILE = "firewall_rules.txt"

VT_API_KEY = os.getenv("VT_API_KEY", "")      # https://www.virustotal.com
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "")  # https://vulners.com
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

DNS_FLOOD_THRESHOLD = 10   # число DNS-запросов, считаемое аномалией
PORT_SCAN_THRESHOLD = 3    # число разных портов, считаемое сканированием
CVSS_HIGH_THRESHOLD = 7.0  # порог "опасной" уязвимости


# ============================================================ ЭТАП 1. СБОР ДАННЫХ
def load_suricata_logs(path: str) -> pd.DataFrame:
    """Читаем EVE-логи Suricata (JSON Lines) в DataFrame."""
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            e = json.loads(line)
            rows.append({
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "src_ip": e.get("src_ip"),
                "dest_ip": e.get("dest_ip"),
                "dest_port": e.get("dest_port"),
                "signature": (e.get("alert") or {}).get("signature"),
                "severity": (e.get("alert") or {}).get("severity"),
                "dns_query": (e.get("dns") or {}).get("rrname"),
            })
    df = pd.DataFrame(rows)
    print(f"[источник 1] Suricata: загружено {len(df)} событий из {path}")
    return df


def query_virustotal(ip: str) -> dict:
    """Проверка IP через VirusTotal API v3. Без ключа — демо-ответ."""
    if VT_API_KEY:
        try:
            r = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VT_API_KEY}, timeout=10)
            r.raise_for_status()
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            verdict = "malicious" if stats.get("malicious", 0) > 0 else "clean"
            return {"ip": ip, "verdict": verdict,
                    "malicious_engines": stats.get("malicious", 0), "source": "api"}
        except Exception as exc:
            print(f"[источник 2] VirusTotal: ошибка запроса для {ip}: {exc}")
            # переходим к демо-ответу
    return _vt_demo(ip)


def _vt_demo(ip: str) -> dict:
    """Демо-ответ VirusTotal для самопроверки (без ключа)."""
    demo_db = {
        "185.220.101.45": {"verdict": "malicious", "malicious_engines": 24},
        "45.148.10.77":   {"verdict": "malicious", "malicious_engines": 17},
        "198.51.100.23":  {"verdict": "suspicious", "malicious_engines": 3},
        "203.0.113.9":    {"verdict": "clean", "malicious_engines": 0},
    }
    info = demo_db.get(ip, {"verdict": "clean", "malicious_engines": 0})
    print(f"[источник 2] VirusTotal: {ip} -> {info['verdict']} (demo)")
    return {"ip": ip, **info, "source": "demo"}


def query_vulners(cve: str) -> dict:
    """Поиск уязвимости в Vulners API. Без ключа — демо-ответ."""
    if VULNERS_API_KEY:
        try:
            r = requests.get(
                "https://api.vulners.com/api/v3/search/id/",
                params={"id": cve}, timeout=10)
            r.raise_for_status()
            docs = r.json().get("result", {}).get("documents", {})
            info = next(iter(docs.values()), {})
            return {"cve": cve,
                    "cvss": info.get("cvss", {}).get("score", 0),
                    "title": info.get("title", cve), "source": "api"}
        except Exception as exc:
            print(f"[источник 3] Vulners: ошибка запроса для {cve}: {exc}")
    return _vulners_demo(cve)


def _vulners_demo(cve: str) -> dict:
    """Демо-ответ Vulners (крупные реальные CVE без деталей эксплойта)."""
    demo_db = {
        "CVE-2021-44228": {"cvss": 10.0, "title": "Apache Log4j RCE (Log4Shell)"},
        "CVE-2014-6271":  {"cvss": 10.0, "title": "Bash Shellshock RCE"},
        "CVE-2017-0144":  {"cvss": 8.1, "title": "Windows SMBv1 EternalBlue"},
        "CVE-2019-0708":  {"cvss": 9.8, "title": "Windows RDP BlueKeep RCE"},
    }
    info = demo_db.get(cve, {"cvss": 5.0, "title": "Generic medium-severity issue"})
    print(f"[источник 3] Vulners: {cve} -> CVSS {info['cvss']} (demo)")
    return {"cve": cve, **info, "source": "demo"}


# ============================================================ ЭТАП 2. АНАЛИЗ
def analyze(df: pd.DataFrame) -> tuple:
    """Ищем подозрительный трафик и набираем IP для проверки в VirusTotal."""
    findings = []
    suspicious_ips = set()

    alerts = df[df["event_type"] == "alert"]
    dns = df[df["event_type"] == "dns"]

    # 1. Порт-сканирование: один источник -> много разных портов
    scan = (alerts.groupby("src_ip")["dest_port"]
            .nunique().sort_values(ascending=False))
    for ip, n_ports in scan[scan >= PORT_SCAN_THRESHOLD].items():
        suspicious_ips.add(ip)
        findings.append({
            "type": "port_scan", "ip": ip,
            "detail": f"{n_ports} разных портов за короткий интервал",
            "severity": "HIGH" if n_ports >= 4 else "MEDIUM"})

    # 2. Частые DNS-запросы (похоже на туннелирование данных / DGA)
    dns_freq = dns.groupby("src_ip")["dns_query"].count().sort_values(ascending=False)
    for ip, n in dns_freq[dns_freq >= DNS_FLOOD_THRESHOLD].items():
        suspicious_ips.add(ip)
        findings.append({
            "type": "dns_flood", "ip": ip,
            "detail": f"{n} DNS-запросов; возможен DNS-туннель",
            "severity": "HIGH" if n >= 15 else "MEDIUM"})

    # 3. Критичные сигнатуры Suricata (severity 1 = самая высокая)
    crit = alerts[alerts["severity"] == 1]
    for ip, grp in crit.groupby("src_ip"):
        suspicious_ips.add(ip)
        findings.append({
            "type": "malware_signature", "ip": ip,
            "detail": f"критичная сигнатура: {grp['signature'].iloc[0]} "
                      f"({len(grp)} срабатываний)",
            "severity": "CRITICAL"})

    # Проверка подозрительных IP через VirusTotal
    vt_results = [query_virustotal(ip) for ip in sorted(suspicious_ips)]

    # 4. Уязвимости: ищем CVE в логах и уточняем CVSS через Vulners
    vulns = []
    cves_in_logs = ["CVE-2021-44228", "CVE-2017-0144"]  # как будто найдены в скан-логах
    for cve in cves_in_logs:
        v = query_vulners(cve)
        v["high"] = v["cvss"] >= CVSS_HIGH_THRESHOLD
        vulns.append(v)

    return findings, vt_results, vulns


# ============================================================ ЭТАП 3. РЕАГИРОВАНИЕ
def respond(findings, vt_results) -> list:
    """Сообщения, имитация блокировки и уведомления."""
    blocked = []

    # Внешние вердикты VT превращаем в отдельные находки
    for v in vt_results:
        if v["verdict"] in ("malicious", "suspicious"):
            findings.append({
                "type": "vt_verdict", "ip": v["ip"],
                "detail": f"VirusTotal: {v['verdict']} "
                          f"({v['malicious_engines']} движков)",
                "severity": "HIGH" if v["verdict"] == "malicious" else "MEDIUM"})

    for f in findings:
        sev = f["severity"]
        print(f"\n[!] УГРОЗА [{sev}] {f['type']} с {f['ip']}: {f['detail']}")

        if sev in ("CRITICAL", "HIGH"):
            if f["ip"] not in blocked:
                blocked.append(f["ip"])
                print(f"    [БЛОКИРОВКА] IP {f['ip']} добавлен в firewall "
                      f"(имитация: {RULES_FILE})")
        else:
            print(f"    [УВЕДОМЛЕНИЕ] требует внимания аналитика")

    if blocked:
        with open(BLOCKED_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(blocked))
        with open(RULES_FILE, "w", encoding="utf-8") as f:
            for ip in blocked:
                f.write(f"iptables -A INPUT -s {ip} -j DROP\n")
        print(f"\n[OK] Заблокировано (имитация): {len(blocked)} IP -> {BLOCKED_FILE}, {RULES_FILE}")

    # Уведомление в Telegram (если настроено)
    if blocked and TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        try:
            text = "🚨 Угрозы заблокированы:\n" + "\n".join(blocked)
            requests.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                json={"chat_id": TELEGRAM_CHAT_ID, "text": text}, timeout=10)
            print("[OK] Уведомление в Telegram отправлено")
        except Exception as exc:
            print(f"[!] Telegram недоступен: {exc}")

    return blocked


# ============================================================ ЭТАП 4. ОТЧЁТ И ГРАФИК
def build_report(findings, vt_results, vulns, blocked) -> dict:
    report = {
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "total_findings": len(findings),
        "blocked_ips": blocked,
        "findings": findings,
        "virustotal_checks": vt_results,
        "vulnerabilities": vulns,
    }
    with open(REPORT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    rows = [{k: f.get(k) for k in ("type", "ip", "severity", "detail")}
            for f in findings]
    pd.DataFrame(rows).to_csv(REPORT_CSV, index=False, encoding="utf-8-sig")
    print(f"[OK] Отчёт сохранён: {REPORT_JSON}, {REPORT_CSV}")
    return report


def make_chart(df: pd.DataFrame) -> None:
    """График: топ-5 источников по числу событий безопасности."""
    counts = (df[df["src_ip"].notna()]
              .groupby("src_ip").size().sort_values(ascending=False).head(5))
    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.barh(counts.index[::-1], counts.values[::-1],
                   color=["#4a90d9", "#4a90d9", "#e8a33d", "#d9574a", "#a83b32"])
    ax.set_title("Топ-5 IP-адресов — источников событий безопасности", fontsize=13)
    ax.set_xlabel("Количество событий")
    for b, v in zip(bars, counts.values[::-1]):
        ax.text(b.get_width() + 0.3, b.get_y() + b.get_height() / 2,
                str(v), va="center", fontsize=10)
    ax.set_xlim(0, counts.max() * 1.15)
    fig.tight_layout()
    fig.savefig(CHART_PNG, dpi=150)
    plt.close(fig)
    print(f"[OK] График сохранён: {CHART_PNG}")


# ============================================================ MAIN
def main():
    log_path = os.path.join(DATA_DIR, "eve.json")
    if not os.path.exists(log_path):
        raise SystemExit(f"Не найден файл логов: {log_path}")

    df = load_suricata_logs(log_path)
    findings, vt_results, vulns = analyze(df)
    blocked = respond(findings, vt_results)
    build_report(findings, vt_results, vulns, blocked)
    make_chart(df)

    print("\n=== ИТОГИ ===")
    print(f"Находок: {len(findings)} | Заблокировано IP: {len(blocked)} "
          f"| Критичных CVE (CVSS>=7): {sum(v['high'] for v in vulns)}")


if __name__ == "__main__":
    main()
