#!/usr/bin/env python3
"""Reconcile both PERFORMANCE guides with the local mac-linux-v1 report.

Run generate.py --verify separately to rebuild the underlying series and CSVs.
This module checks the presentation: row identity, units, columns and rounding.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
MODES = ("sing-box", "flow", "flow-monitor")
UNITS = {"cpu": "%", "deviation": "%", "rss": "MiB", "pss": "MiB", "footprint": "MiB",
         "interrupt_wakeups": "1/s", "voluntary_ctxt_switches": "1/s", "estimated_power": "mW"}
PAIR = " / ".join
CHANGE = " → ".join


def load(path, digest=None):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing regular file: {path.name}")
    raw = path.read_bytes()
    if digest is not None and hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Unexpected digest: {path.name}")
    return json.loads(raw)


def indexed(rows, fields):
    index = {tuple(r[k] for k in fields): r for r in rows}
    if len(index) != len(rows):
        raise ValueError("Ambiguous measurement series")
    return index


class Study:
    def __init__(self, directory):
        if directory.is_symlink() or (directory / "supporting").is_symlink():
            raise ValueError("Linked report directory")
        self.report = load(directory / "report.json")
        if self.report.get("kind") != "local" or self.report["collection"]["profile"] != "mac-linux-v1":
            raise ValueError("These tables require the local mac-linux-v1 study")
        versions = self.report["versions"]
        if directory.name != f"{versions['version']}-{versions['build']}":
            raise ValueError("Report directory does not match the recorded version and build")
        self.current = {"macOS": versions["version"], "Linux": versions["linux"]}
        self.old = self.report["baselines"]
        self.main = indexed(load(directory / "performance.json")["series"],
                            ("platform", "arch", "version", "group", "case", "metric"))
        self.extra = indexed(self.report["supplementary"], ("arch", "group", "case", "metric"))
        self.trials = {}
        for job, cpu in (("udp-delivery", "arm64"), ("udp-delivery", "amd64"), ("udp-tail", "amd64")):
            path = f"supporting/{job}-{cpu}.json"
            self.trials[job, cpu] = load(directory / path, self.report["input_sha256"][path])["rows"]

    def size(self, cpu, prefix, extension):
        item, = (r for r in self.report["artifacts"] if r["arch"] == cpu
                 and r["name"].startswith(prefix) and r["name"].endswith(extension))
        return item["bytes"], self.report["payload_bytes"][item["name"]]


def formatted(x, ru, digits=2, sign=False):
    if type(x) not in (int, float) or not math.isfinite(x):
        raise ValueError("A required table value is missing or invalid")
    text = format(x, ("+" if sign else "") + f",.{digits}f").replace("-", "−")
    return text.translate(str.maketrans(",.", "\u202f,")) if ru else text


def expected(study, ru):
    """Map table and leading labels to the remaining, computed cells."""
    rows = {}

    def label(russian, english):
        return russian if ru else english

    def put(table, keys, *values):
        key = (table, *keys)
        if key in rows:
            raise ValueError(f"Repeated table row {key}")
        rows[key] = values

    def count(n):
        return formatted(n, ru, 0)

    def value(system, arch, group, case, metric, stat="p50", digits=2, old=False):
        if system:
            version = (study.old if old else study.current)[system]
            row = study.main[system, arch, version, group, str(case), metric]
        else:
            row = study.extra[arch, group, str(case), metric]
        unit = UNITS.get(metric, "ms")
        if metric == "throughput":
            unit = "Mbit/s" if group == "tcp" else "MiB/s"
        if row["unit"] != unit:
            raise ValueError(f"Unexpected unit for {group}/{metric}")
        number = row[stat]
        if group == "tcp":
            number /= 1000  # one-way throughput is displayed in Gbit/s
        return formatted(number, ru, digits, metric == "deviation")

    targets = ("arm64", "x86_64")
    for case, title in (("15m", label("15 минут", "15 min")), ("24h", label("24 часа", "24 h")),
                        ("7d", label("7 дней", "7 days")), ("30d", label("30 дней", "30 days")),
                        ("30d_app", label("30 дней, одно приложение", "30 days, one app"))):
        put("history", [title], *(CHANGE(value("macOS", a, "history", case, "fresh", old=old)
                                        for old in (True, False)) for a in targets),
            PAIR(value("macOS", a, "history", case, "fresh", "p95") for a in targets))

    sizes = {k: [] for k in ("mac", "full", "files", "headless", "minimal")}
    for arch in targets:
        def mac(*args, **kwargs):
            return value("macOS", arch, *args, **kwargs)

        def linux(*args, **kwargs):
            return value("Linux", arch, *args, **kwargs)

        def extra(*args):
            return value(None, arch, *args)

        m, l, cpu = ("ARM64", "ARM64", arch) if arch == "arm64" else ("Rosetta", "x86_64, QEMU", "amd64")
        for n in (100, 1000, 4096):
            put("selection", [m, count(n)], CHANGE(mac("servers", n, "selection", old=o) for o in (True, False)),
                mac("servers", n, "selection", "p95"), CHANGE(mac("servers", n, "main_gap", "p95", old=o) for o in (True, False)))
            put("gtk", [l, count(n)], *(linux("servers", n, k, "p95", 3) for k in ("pick", "refresh", "apply")),
                linux("servers", n, "rss"))
        for case, title in (("closed", label("Без окна", "No window")), ("panel", label("Панель", "Panel")),
                            ("history_live", label("Сейчас", "Now"))):
            precision = 2 if case == "history_live" else 3
            put("traffic", [m, title], mac("traffic", case, "cpu", digits=precision),
                PAIR(mac("traffic", case, k) for k in ("rss", "footprint")), mac("traffic", case, "interrupt_wakeups"),
                mac("traffic", case, "update", "p95", precision))
        put("debit", [m], *(PAIR(extra("debit", case, "debit_duration", q, 4) for q in ("p50", "p95"))
                            for case in ("previous", "previous-strict", "current")))
        for case, title in (("service", label("Служба ограничений", "Limit service")), ("sing-box", "sing-box")):
            put("standby", [m, title], mac("standby", case, "ready"), mac("standby", case, "cpu", digits=3),
                PAIR(mac("standby", case, k) for k in ("rss", "footprint")), mac("standby", case, "interrupt_wakeups"),
                mac("standby", case, "estimated_power", digits=3))
        for case, title in (("flowd", "`flowd`"), ("panel", label("Панель", "Panel")), ("window", label("Окно", "Window"))):
            put("startup", [l, title], CHANGE(linux("startup", case, "elapsed", old=o) for o in (True, False)),
                linux("startup", case, "elapsed", "p95"), linux("startup", case, "pss"))
        for case, title in (
            ("offline/none/off", label("Без VPN и окна, сбор выключен", "Offline, no UI, monitoring off")),
            ("offline/none/on", label("Без VPN и окна", "Offline, no UI")),
            ("offline/panel/on", label("Без VPN, панель", "Offline, panel")),
            ("offline/window/on", label("Без VPN, окно", "Offline, window")),
            ("proxy/none/on", label("Прокси без окна", "Proxy without UI")),
            ("proxy/window/on", label("Прокси и окно", "Proxy and window")),
        ):
            put("idle", [l, title], linux("idle", case, "cpu", digits=3),
                *(linux("idle", case, k) for k in ("rss", "pss", "voluntary_ctxt_switches")))
        for n in (12, 100):
            put("database", [l, str(n)], *(linux("history", n*43200, k, "p95", 3) for k in
                ("day/union/repeat", "month/union/repeat", "day/union/concurrent", "month/union/concurrent",
                 "month/writer/concurrent")))
        for direction, title in (("download", label("Приём", "Download")), ("upload", label("Отдача", "Upload"))):
            put("limit", [l, title], *(PAIR(linux("limit", direction, "deviation", q, 6, old)
                                           for q in ("min", "p50", "max")) for old in (True, False)))
        for n in (1, 8, 64):
            for proto in ("tcp", "udp"):
                put("relay", [m, f"{proto.upper()} / {n}"],
                    *(mac("relay", f"{name}/{proto}/{n}/free", "throughput") for name in ("direct", "sing-box")),
                    *(CHANGE(mac("relay", f"relay/{proto}/{n}/{quota}", "throughput", old=o) for o in (True, False))
                      for quota in ("free", "quota")))
            for direction, title in (("rx", label("Приём", "RX")), ("tx", label("Отдача", "TX"))):
                put("tcp", [l, title, str(n)], linux("tcp", f"sing-box/{direction}/{n}/0", "throughput"),
                    *(CHANGE(linux("tcp", f"{mode}/{direction}/{n}/0", "throughput", old=o)
                             for o in (True, False)) for mode in MODES[1:]))
            put("xhttp", [l, str(n)], *(PAIR(extra("xhttp", f"{mode}/{n}", k, q, 3) for mode in ("xray", "flow"))
                                       for k, q in (("throughput", "p50"), ("rtt", "p95"), ("pss", "p50"))))
            put("udp", [l, str(n)], *(linux("udp", f"{mode}/{n}", "rtt", "p95") for mode in MODES),
                PAIR(linux("udp", f"{mode}/{n}", "rtt", "missing", 0) for mode in MODES[1:]))
        for n in (1, 8, 64, "udp"):
            put("echo", [l, "UDP" if n == "udp" else f"TCP / {n}"],
                *(linux("echo", f"{mode}/{n}", "rtt", "p95", 3) for mode in ("direct", "sing-box", "flow")))
        for mode, title in zip(MODES, ("sing-box", label("Flow без сбора", "Flow, monitoring off"),
                                      label("Flow со сбором", "Flow, monitoring on"))):
            delivery = [r for r in study.trials["udp-delivery", cpu] if r["mode"] == mode]
            if len(delivery) != 6:
                raise ValueError("Incomplete UDP delivery table")
            put("delivery", [l, title], *(count(sum(r[k] for r in delivery)) for k in ("sent", "by_1s", "later", "unanswered")),
                count(sum(len(r["closed"]) for r in delivery)))
            if cpu == "amd64":
                tail = [r for r in study.trials["udp-tail", cpu] if r["mode"] == mode and r["pps"] == 512]
                if len(tail) != 3:
                    raise ValueError("Incomplete UDP tail table")
                put("tail", [title], *(count(sum(r[k] for r in tail)) for k in ("by_1s", "later", "unanswered")),
                    extra("udp-tail", f"{mode}/512", "rtt", "p95"))
        if cpu == "arm64":
            for backend, scale in (("Wayland", 1), ("Wayland", 2), ("X11", 1), ("X11", 2)):
                put("toolkit", [f"{backend} {scale*100}%"],
                    *(PAIR(extra("toolkit", f"{kind}/{backend.lower()}/{scale}", k, q) for kind in ("gtk", "qt"))
                      for k, q in (("graph_draw", "p95"), ("first_draw", "p50"), ("pss", "p50"))))

        def mib(size):
            return formatted(size / 2**20, ru)

        sizes["mac"].append(PAIR(map(mib, study.size(arch, "Flow-", ".dmg"))))
        for name, pkg, content in (("flow", "full", "files"), ("flow-headless", "headless", "minimal")):
            deb, payload = study.size(arch, name+"_", ".deb")
            rpm, other = study.size(arch, name+"-"+study.current["Linux"]+".", ".rpm")
            if payload != other:
                raise ValueError("DEB and RPM extracted sizes disagree")
            sizes[pkg].append(PAIR(map(mib, (deb, rpm))))
            sizes[content].append(mib(payload))
    for item, name in (("mac", label("Mac: DMG / содержимое приложения", "Mac: DMG / app files")),
                       ("full", label("Linux: полный DEB / RPM", "Linux: full DEB / RPM")),
                       ("files", label("Linux: файлы полного пакета", "Linux: full package files")),
                       ("headless", "Linux: headless DEB / RPM"),
                       ("minimal", label("Linux: файлы headless", "Linux: headless files"))):
        put("sizes", [name], *sizes[item])
    return rows


def headers(study, ru):
    """Keep the displayed units and version order tied to the selected study."""
    m, old = study.current["macOS"], study.old["macOS"]
    a, b = study.old["Linux"], study.current["Linux"]
    revision = b.rsplit("-", 1)[-1]
    rev = f"{a.rsplit('-', 1)[-1]} → {revision}"
    layout = {
        "guide": ("Данные|Что в них искать", "Data|Interpretation"),
        "selection": (f"Исполнение|Серверов|Выбор p50, {old} → {m}|Выбор p95, {m}|Пауза MainActor p95, {old} → {m}",
                      f"Execution|Servers|Selection p50, {old} → {m}|Selection p95, {m}|MainActor gap p95, {old} → {m}"),
        "history": (f"Период|ARM64, первое чтение p50, мс|Rosetta, первое чтение p50, мс|{m} p95 первого чтения, ARM64 / Rosetta, мс",
                    f"Range|ARM64 first read p50, ms|Rosetta first read p50, ms|{m} first read p95, ARM64 / Rosetta, ms"),
        "traffic": (f"{m}|Состояние|CPU, % одного ядра|RSS / footprint, МиБ|Пробуждения от прерываний, 1/с|Обновление p95, мс",
                    f"{m}|State|CPU, % of one core|RSS / footprint, MiB|Interrupt wakeups/s|Update p95, ms"),
        "relay": (f"Исполнение|Протокол / потоки|Напрямую|sing-box|Без квоты, {old} → {m}|С квотой, {old} → {m}",
                  f"Execution|Protocol / streams|Direct|sing-box|No quota, {old} → {m}|With quota, {old} → {m}"),
        "debit": tuple(f"{name}|{old}, WAL + FULL|{old}, DELETE + EXTRA|{m}, DELETE + EXTRA"
                       for name in ("Исполнение", "Execution")),
        "standby": ("Исполнение|Процесс|До готовности, мс|CPU, %|RSS / footprint, МиБ|Пробуждения от прерываний, 1/с|Оценка ОС, мВт",
                    "Execution|Process|Ready, ms|CPU, %|RSS / footprint, MiB|Interrupt wakeups/s|OS estimate, mW"),
        "startup": (f"Исполнение|Процесс|Запуск p50, мс, ревизия {rev}|Запуск p95, мс, ревизия {revision}|PSS процесса p50, МиБ, ревизия {revision}",
                    f"Execution|Process|Startup p50, ms, revision {rev}|Startup p95, ms, revision {revision}|Process PSS p50, MiB, revision {revision}"),
        "idle": ("Исполнение|Режим|CPU, % одного ядра|RSS, МиБ|PSS, МиБ|Добровольные переключения контекста, 1/с",
                 "Execution|Mode|CPU, % of one core|RSS, MiB|PSS, MiB|Voluntary context switches/s"),
        "gtk": ("Исполнение|Серверов|Выбор p95, мс|Обновление списка p95, мс|Применение p95, мс|RSS после теста, МиБ",
                "Execution|Servers|Selection p95, ms|Refresh p95, ms|Apply p95, ms|RSS after test, MiB"),
        "database": ("Исполнение|Интерфейсов|Сутки|30 дней|Сутки с записью|30 дней с записью|Запись",
                     "Execution|Interfaces|Day|30 days|Day with writer|30 days with writer|Write"),
        "tcp": ("Исполнение|Направление|TCP|sing-box|Flow без сбора|Flow со сбором",
                "Execution|Direction|TCP|sing-box|Flow, monitoring off|Flow, monitoring on"),
        "echo": ("Исполнение|Эхо|Прямой путь p95, мс|sing-box p95, мс|Flow p95, мс",
                 "Execution|Echo|Direct p95, ms|sing-box p95, ms|Flow p95, ms"),
        "limit": (f"Исполнение|Лимит|{a}, %|{b}, %", f"Execution|Limit|{a}, %|{b}, %"),
        "xhttp": ("Исполнение|TCP|Скорость p50, МиБ/с|RTT p95, мс|PSS p50, МиБ",
                  "Execution|TCP|Throughput p50, MiB/s|RTT p95, ms|PSS p50, MiB"),
        "udp": (f"Linux {b}|Ассоциации|sing-box|Flow без сбора|Flow со сбором|Пропуски Flow, выкл. / вкл.",
                f"Linux {b}|Associations|sing-box|Flow, monitoring off|Flow, monitoring on|Missing in Flow, off / on"),
        "tail": ("x86_64 через QEMU, 512 пакетов/с|К первому сроку|После него, до 15 с|Без ответа через 15 с|p95 полученных ответов, мс",
                 "x86_64 under QEMU, 512 packets/s|By first cutoff|Later, within 15 s|Unanswered at 15 s|Received replies p95, ms"),
        "delivery": ("Исполнение|Путь|Отправлено|К первому сроку|Позже|Без ответа через 15 с|Закрытые соединения",
                     "Execution|Path|Sent|By first cutoff|Later|Missing after 15 s|Closed connections"),
        "toolkit": ("Окружение|p95 GTK / Qt, мс|Первое рисование p50 GTK / Qt, мс|PSS p50 GTK / Qt, МиБ",
                    "Environment|p95 GTK / Qt, ms|First draw p50 GTK / Qt, ms|PSS p50 GTK / Qt, MiB"),
        "sizes": ("Комплект|ARM64, МиБ|x86_64, МиБ", "Kit|ARM64, MiB|x86_64, MiB"),
    }
    return {tuple(titles[0 if ru else 1].split("|")): name for name, titles in layout.items()}


def reconcile(text, layout, rows, refresh=False):
    """Only numeric cells can change. Preserve labels, links, headers and prose."""
    lines = text.splitlines(keepends=True)
    remaining = dict(rows)
    seen = set()
    table = None
    for i, line in enumerate(lines):
        if not line.startswith("|"):
            table = None
            continue
        if not line.rstrip().endswith("|"):
            raise ValueError(f"Incomplete table line {i+1}")
        cells = tuple(c.strip() for c in line.rstrip()[1:-1].split("|"))
        if i+1 < len(lines) and lines[i+1].startswith("|---"):
            table = layout.get(cells)
            if not table or table in seen:
                raise ValueError(f"Unknown or duplicate column layout at line {i+1}")
            seen.add(table)
            width = len(cells)
            continue
        if not table or len(cells) != width:
            raise ValueError(f"Unexpected table width or row at line {i+1}")
        if line.startswith("|---") or table == "guide":
            continue
        labels = tuple(re.sub(r"^\[([^]]+)\]\([^)]+\)$", r"\1", c) for c in cells)
        keys = [key for key in remaining if key[0] == table and key[1:] == labels[:len(key)-1]]
        if len(keys) != 1:
            raise ValueError(f"Unmatched or repeated {table} row at line {i+1}")
        key, = keys
        start = len(key)-1
        values = remaining.pop(key)
        if width != start + len(values):
            raise ValueError(f"Wrong number of measurements at line {i+1}")
        pieces = line.split("|")
        for column, wanted in enumerate(values, start):
            current = cells[column]
            if current == wanted:
                continue
            if not refresh or not re.fullmatch(r"[+−]?\d[\d.,\u202f]*(?: (?:→|/) [+−]?\d[\d.,\u202f]*)*", current):
                raise ValueError(f"{table} line {i+1}, column {column+1}: expected {wanted}, got {current}")
            pieces[column+1] = pieces[column+1].replace(current, wanted, 1)
        lines[i] = "|".join(pieces)
    if remaining or seen != set(layout.values()):
        raise ValueError(f"Incomplete performance tables, missing {len(remaining)} rows")
    return "".join(lines)


def verify(directory, guides, output=None):
    study = Study(directory)
    rendered = {}
    for name in ("PERFORMANCE.md", "PERFORMANCE.en.md"):
        ru = name == "PERFORMANCE.md"
        rows = expected(study, ru)
        original = (guides / name).read_text(encoding="utf-8")
        rendered[name] = reconcile(original, headers(study, ru), rows, output is not None)
        print(f"{name}: {len(rows)} rows, {sum(map(len, rows.values()))} measurement cells")
    if output is not None:
        output.mkdir(mode=0o700, exist_ok=False)
        for name, contents in rendered.items():
            with (output / name).open("x", encoding="utf-8", newline="\n") as file:
                file.write(contents)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path, help="directory containing report.json and performance.json")
    cli.add_argument("--out", type=Path, help="render updated copies in a new directory without changing the guides")
    options = cli.parse_args()
    verify(options.report, ROOT / "Docs/quality", options.out)
