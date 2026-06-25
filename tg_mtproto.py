# -*- coding: utf-8 -*-
"""
tg_mtproto.py — автопоиск рабочих публичных MTProto-прокси для Telegram Desktop.

Зачем: при IP-блокировке (провайдер дропает SYN к IP Telegram) локальные трюки с DPI
не помогают — нужен внешний ретранслятор. MTProto-прокси это нативная фича Telegram:
прокси-сервер с НЕзаблокированным IP пересылает трафик в Telegram.

Что делает программа:
  1) Качает списки публичных MTProto-прокси с нескольких GitHub-источников.
  2) Проверяет, какие из них РЕАЛЬНО доступны с твоей сети (TCP-коннект + замер пинга).
     Твой провайдер блокирует только IP Telegram, а не IP прокси-серверов.
  3) Отдаёт самый быстрый рабочий прокси в Telegram через официальную ссылку
     tg://proxy?server=...&port=...&secret=... (нужен один клик "Включить" в Telegram).

Никаких хаков tdata — только официальная схема ссылок Telegram.
"""

import os
import sys
import json
import time
import socket
import logging
import threading
import ipaddress
from urllib.parse import urlparse, parse_qs, quote
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

# ---------------------------------------------------------------------------
# Конфигурация
# ---------------------------------------------------------------------------

# Источники списков прокси (обновляются автоматически каждые несколько часов).
PROXY_SOURCES = [
    # JSON: [{host, port, secret, latency_ms}, ...]
    "https://raw.githubusercontent.com/shablin/mtproto-proxy/main/data/valid_proxy.json",
    # TXT: строки вида https://t.me/proxy?server=...&port=...&secret=...
    "https://raw.githubusercontent.com/Grim1313/mtproto-for-telegram/master/all_proxies.txt",
    "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
]

TEST_TIMEOUT = 3.0       # таймаут TCP-проверки прокси, сек
TEST_WORKERS = 60        # параллельных проверок
HTTP_TIMEOUT = 15        # таймаут скачивания списков, сек
MAX_TEST = 250           # сколько кандидатов максимум проверять

# DoH для резолва доменных прокси (faketls), в обход подменённого DNS
DOH_ENDPOINTS = [
    "https://1.1.1.1/dns-query",
    "https://dns.google/resolve",
]

# ---------------------------------------------------------------------------
# Логирование
# ---------------------------------------------------------------------------

logger = logging.getLogger("tg_mtproto")
logger.setLevel(logging.INFO)
if sys.stdout is not None:  # в режиме --windowed stdout=None
    _h = logging.StreamHandler(sys.stdout)
    _h.setFormatter(logging.Formatter("%(asctime)s  %(message)s", datefmt="%H:%M:%S"))
    logger.addHandler(_h)


def add_gui_handler(handler: logging.Handler):
    handler.setFormatter(logging.Formatter("%(asctime)s  %(message)s", datefmt="%H:%M:%S"))
    logger.addHandler(handler)


# ---------------------------------------------------------------------------
# DoH-резолв доменов (для faketls-прокси с доменными именами)
# ---------------------------------------------------------------------------

_dns_cache = {}

def resolve_host(host: str) -> str:
    # уже IP?
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if host in _dns_cache:
        return _dns_cache[host]
    for url in DOH_ENDPOINTS:
        try:
            r = requests.get(url, params={"name": host, "type": "A"},
                             headers={"accept": "application/dns-json"}, timeout=6)
            if r.status_code == 200:
                for ans in r.json().get("Answer", []):
                    if ans.get("type") == 1:
                        _dns_cache[host] = ans["data"]
                        return ans["data"]
        except Exception:
            continue
    # фолбэк на системный DNS
    ip = socket.gethostbyname(host)
    _dns_cache[host] = ip
    return ip


# ---------------------------------------------------------------------------
# Загрузка и парсинг списков прокси
# ---------------------------------------------------------------------------

class Proxy:
    __slots__ = ("host", "port", "secret", "latency")

    def __init__(self, host, port, secret, latency=None):
        self.host = host
        self.port = int(port)
        self.secret = secret
        self.latency = latency  # мс, заполняется при проверке

    def key(self):
        return (self.host, self.port, self.secret)

    def tg_link(self):
        # официальная ссылка Telegram на MTProto-прокси
        return (f"tg://proxy?server={quote(self.host)}"
                f"&port={self.port}&secret={quote(self.secret)}")

    def label(self):
        ping = f"{self.latency:.0f} ms" if self.latency is not None else "?"
        return f"{ping:>8}  {self.host}:{self.port}"


def _parse_link(link: str):
    """Разбор ссылки t.me/proxy или tg://proxy в (host, port, secret)."""
    try:
        q = parse_qs(urlparse(link.strip()).query)
        host = q.get("server", [None])[0]
        port = q.get("port", [None])[0]
        secret = q.get("secret", [None])[0]
        if host and port and secret:
            return Proxy(host, port, secret)
    except Exception:
        pass
    return None


def fetch_proxies() -> list:
    """Скачать и распарсить все источники. Вернуть список уникальных Proxy."""
    seen = set()
    result = []
    headers = {"User-Agent": "Mozilla/5.0"}
    for url in PROXY_SOURCES:
        try:
            r = requests.get(url, timeout=HTTP_TIMEOUT, headers=headers)
            if r.status_code != 200 or not r.text.strip():
                logger.info("Источник пуст/недоступен: %s", url.split("/")[-1])
                continue
            text = r.text.strip()
            added = 0
            # JSON-формат?
            if text[0] in "[{":
                try:
                    data = json.loads(text)
                    items = data if isinstance(data, list) else data.get("proxies", [])
                    for it in items:
                        p = None
                        if isinstance(it, dict):
                            if it.get("host") and it.get("port") and it.get("secret"):
                                p = Proxy(it["host"], it["port"], it["secret"])
                            elif it.get("url"):
                                p = _parse_link(it["url"])
                        elif isinstance(it, str):
                            p = _parse_link(it)
                        if p and p.key() not in seen:
                            seen.add(p.key()); result.append(p); added += 1
                except json.JSONDecodeError:
                    pass
            else:
                # TXT-формат: ссылки построчно
                for line in text.splitlines():
                    line = line.strip()
                    if "proxy?" not in line:
                        continue
                    p = _parse_link(line)
                    if p and p.key() not in seen:
                        seen.add(p.key()); result.append(p); added += 1
            logger.info("Источник %s: +%d прокси", url.split("/")[-1], added)
        except Exception as e:
            logger.info("Ошибка источника %s: %s", url.split("/")[-1], e)
    logger.info("Всего уникальных прокси-кандидатов: %d", len(result))
    return result


# ---------------------------------------------------------------------------
# Проверка доступности прокси с текущей сети
# ---------------------------------------------------------------------------

def _test_one(p: Proxy):
    try:
        ip = resolve_host(p.host)
        t0 = time.time()
        with socket.create_connection((ip, p.port), timeout=TEST_TIMEOUT):
            p.latency = (time.time() - t0) * 1000.0
            return p
    except Exception:
        return None


def test_proxies(proxies: list, progress=None) -> list:
    """Параллельно проверить доступность. Вернуть рабочие, отсортированные по пингу."""
    candidates = proxies[:MAX_TEST]
    working = []
    done = 0
    total = len(candidates)
    logger.info("Проверяю доступность %d прокси...", total)
    with ThreadPoolExecutor(max_workers=TEST_WORKERS) as ex:
        futs = [ex.submit(_test_one, p) for p in candidates]
        for f in as_completed(futs):
            done += 1
            r = f.result()
            if r:
                working.append(r)
            if progress:
                progress(done, total, len(working))
    working.sort(key=lambda p: p.latency)
    logger.info("Доступно прокси: %d из %d", len(working), total)
    return working


# ---------------------------------------------------------------------------
# Передача прокси в Telegram Desktop
# ---------------------------------------------------------------------------

def find_telegram_exe():
    if os.name != "nt":
        return None
    try:
        import winreg
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            try:
                with winreg.OpenKey(root, r"Software\Classes\tg\shell\open\command") as k:
                    val = winreg.QueryValue(k, None)
                    exe = val.split('"')[1] if '"' in val else val.split()[0]
                    if os.path.isfile(exe):
                        return exe
            except OSError:
                continue
    except Exception:
        pass
    for c in [
        os.path.expandvars(r"%APPDATA%\Telegram Desktop\Telegram.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Telegram Desktop\Telegram.exe"),
        os.path.expandvars(r"%ProgramFiles%\Telegram Desktop\Telegram.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Telegram Desktop\Telegram.exe"),
    ]:
        if c and os.path.isfile(c):
            return c
    return None


def apply_to_telegram(p: Proxy) -> bool:
    """Отдать прокси в Telegram через официальную ссылку tg://proxy."""
    link = p.tg_link()
    exe = find_telegram_exe()
    try:
        if exe:
            import subprocess
            subprocess.Popen([exe, "-workdir", os.path.dirname(exe), link], close_fds=True)
            logger.info("Отправил прокси %s:%d в Telegram — нажмите 'Включить'/'Connect proxy'.",
                        p.host, p.port)
        elif os.name == "nt":
            os.startfile(link)
            logger.info("Открыл ссылку прокси — подтвердите в Telegram.")
        else:
            import webbrowser
            webbrowser.open(link)
            logger.info("Открыл ссылку прокси — подтвердите в Telegram.")
        return True
    except Exception as e:
        logger.info("Не удалось передать в Telegram (%s). Ссылка: %s", e, link)
        return False


# ---------------------------------------------------------------------------
# GUI (Tkinter)
# ---------------------------------------------------------------------------

def run_gui():
    import tkinter as tk
    from tkinter import scrolledtext, messagebox

    state = {"working": []}

    root = tk.Tk()
    root.title("Telegram MTProto — автопоиск рабочих прокси")
    root.geometry("760x540")

    top = tk.Frame(root); top.pack(fill="x", padx=8, pady=6)
    tk.Label(top, text="Рабочие прокси (отсортированы по пингу):",
             font=("Segoe UI", 10, "bold")).pack(side="left")
    status_var = tk.StringVar(value="Готов")
    tk.Label(top, textvariable=status_var, fg="gray").pack(side="right")

    mid = tk.Frame(root); mid.pack(fill="both", expand=True, padx=8)
    listbox = tk.Listbox(mid, height=10, font=("Consolas", 10))
    listbox.pack(side="left", fill="both", expand=True)
    sb = tk.Scrollbar(mid, command=listbox.yview); sb.pack(side="right", fill="y")
    listbox.config(yscrollcommand=sb.set)

    log_box = scrolledtext.ScrolledText(root, height=10, font=("Consolas", 9))
    log_box.pack(fill="both", expand=True, padx=8, pady=6)

    class TkHandler(logging.Handler):
        def emit(self, record):
            msg = self.format(record)
            log_box.after(0, lambda: (log_box.insert("end", msg + "\n"), log_box.see("end")))
    add_gui_handler(TkHandler())

    def set_status(t):
        root.after(0, lambda: status_var.set(t))

    def refresh_list():
        def fill():
            listbox.delete(0, "end")
            for p in state["working"]:
                listbox.insert("end", p.label())
            if state["working"]:
                listbox.selection_set(0)
        root.after(0, fill)

    def do_search(auto_apply=True):
        def worker():
            set_status("Скачиваю списки...")
            proxies = fetch_proxies()
            if not proxies:
                set_status("Списки недоступны")
                return
            set_status("Проверяю доступность...")
            def prog(done, total, ok):
                set_status(f"Проверка {done}/{total}, рабочих: {ok}")
            working = test_proxies(proxies, progress=prog)
            state["working"] = working
            refresh_list()
            if working:
                set_status(f"Найдено рабочих: {len(working)}")
                if auto_apply:
                    logger.info("Авто: применяю самый быстрый — %s", working[0].label().strip())
                    apply_to_telegram(working[0])
            else:
                set_status("Рабочих прокси не найдено — попробуйте ещё раз")
                logger.info("Ни один прокси не ответил. Нажмите 'Обновить' для повтора.")
        threading.Thread(target=worker, daemon=True).start()

    def apply_selected():
        sel = listbox.curselection()
        if not sel or not state["working"]:
            messagebox.showinfo("Нет выбора", "Сначала найдите и выберите прокси из списка.")
            return
        p = state["working"][sel[0]]
        threading.Thread(target=lambda: apply_to_telegram(p), daemon=True).start()

    btns = tk.Frame(root); btns.pack(fill="x", padx=8, pady=(0, 8))
    tk.Button(btns, text="Обновить список", width=16,
              command=lambda: do_search(auto_apply=False)).pack(side="left", padx=4)
    tk.Button(btns, text="Применить выбранный", width=20,
              command=apply_selected).pack(side="left", padx=4)
    tk.Button(btns, text="Применить лучший", width=16,
              command=lambda: state["working"] and apply_to_telegram(state["working"][0])
              ).pack(side="left", padx=4)

    # двойной клик по прокси = применить
    listbox.bind("<Double-Button-1>", lambda e: apply_selected())

    def on_close():
        root.destroy()
    root.protocol("WM_DELETE_WINDOW", on_close)

    logger.info("Запуск: ищу рабочие прокси и применяю лучший автоматически...")
    root.after(300, lambda: do_search(auto_apply=True))
    root.mainloop()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def run_cli():
    print("=== Telegram MTProto автопоиск (CLI) ===")
    proxies = fetch_proxies()
    if not proxies:
        print("Не удалось скачать списки прокси."); return
    working = test_proxies(proxies, progress=lambda d, t, o: None)
    if not working:
        print("Рабочих прокси не найдено. Попробуйте позже."); return
    print(f"\nТоп рабочих прокси:")
    for i, p in enumerate(working[:15]):
        print(f"  [{i}] {p.label()}")
    best = working[0]
    print(f"\nПрименяю лучший: {best.host}:{best.port}")
    apply_to_telegram(best)
    print("Подтвердите 'Включить'/'Connect proxy' в окне Telegram.")


if __name__ == "__main__":
    if "--cli" in sys.argv:
        run_cli()
    else:
        try:
            run_gui()
        except Exception as e:
            logger.info("GUI недоступен (%s) — запускаю CLI.", e)
            run_cli()
