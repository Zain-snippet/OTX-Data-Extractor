"""
OTX Pulse Dataset Extractor
===========================
Continuous, crash-safe extraction of AlienVault OTX "activity" pulses for
building a training dataset (e.g. missing-IOC prediction).

* Raw pulses are appended to a JSONL file in real time (crash-safe: at most
  one partial line can be lost on a hard crash).
* Pages are fetched in parallel (ThreadPoolExecutor) and throttled by a
  token-bucket rate limiter shared across all workers.
* Continuous scan: when the feed end is reached it waits a few seconds and
  re-scans from page 1, catching newly published pulses. Pulses are de-duped
  by id (persisted) so nothing is written twice.
* Stop (button or window close): gracefully drains in-flight pages, then
  finalizes a trimmed JSON dataset (raw JSONL is always kept).

Requires only the `requests` package. GUI is built with tkinter (stdlib).
"""

import json
import os
import sys
import time
import queue
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor, CancelledError
from datetime import datetime, timezone

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import tkinter as tk
    from tkinter import ttk, messagebox
    TK_OK = True
except Exception:  # pragma: no cover
    TK_OK = False

APP_DIR = os.path.dirname(os.path.abspath(__file__))
INITIAL_OUTPUT_DIR = os.path.join(APP_DIR, "initial_output")  # jsonl/checkpoint/dedup
FINAL_OUTPUT_DIR = os.path.join(APP_DIR, "otx_output")        # trimmed JSON dataset

BASE_URL = "https://otx.alienvault.com/api/v1"
PULSES_FEED = "/pulses/activity"
PAGE_LIMIT = 50
DUP_PAGE_STOP_THRESHOLD = 3   # consecutive fully-duplicate pages => caught up
DRAIN_TIMEOUT = 30            # max seconds to drain in-flight pages on stop

DEFAULT_CONFIG = {
    "api_key": "",
    "workers": 8,
    "rate_per_minute": 30,
    "jsonl_file": "otx_pulses.jsonl",
    "json_file": "otx_pulses.json",
    "progress_file": "otx_progress.json",
    "seen_ids_file": "otx_seen_ids.json",
    "scan_delay_seconds": 10,
    "max_pages": 0,            # 0 = continuous
}
CONFIG_FILE = os.path.join(APP_DIR, "otx_config.json")


def resolve_output_path(name, default_dir):
    """Absolute path for a config filename; honours absolute overrides."""
    if os.path.isabs(name):
        return name
    return os.path.join(default_dir, name)


def ensure_output_dirs():
    os.makedirs(INITIAL_OUTPUT_DIR, exist_ok=True)
    os.makedirs(FINAL_OUTPUT_DIR, exist_ok=True)


ensure_output_dirs()

# Fields kept when building the trimmed training JSON.
KEEP_PULSE_FIELDS = [
    "id", "name", "created", "modified", "tags", "adversary",
    "malware_families", "attack_ids", "targeted_countries",
    "targeted_industries", "sectors", "TLP", "pulse_source",
]
KEEP_INDICATOR_FIELDS = ["type", "indicator", "title", "role", "created"]


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                cfg.update(data)
        except Exception:
            pass
    return cfg


def save_config(cfg):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
    except Exception:
        pass


def trim_pulse(pulse):
    """Reduce a raw pulse to the training-relevant fields."""
    if not isinstance(pulse, dict):
        return {}
    out = {k: pulse.get(k) for k in KEEP_PULSE_FIELDS if k in pulse}
    inds = []
    for ind in pulse.get("indicators") or []:
        if isinstance(ind, dict):
            trimmed = {k: ind.get(k) for k in KEEP_INDICATOR_FIELDS if k in ind}
            inds.append(trimmed)
    out["indicators"] = inds
    return out


def finalize(config):
    """Convert the raw JSONL into a trimmed JSON dataset (atomic write).

    Returns (json_path, count, unique_raw_count). Malformed/partial lines
    (e.g. from a crash) are skipped.
    """
    jsonl_path = resolve_output_path(config["jsonl_file"], INITIAL_OUTPUT_DIR)
    json_path = resolve_output_path(config["json_file"], FINAL_OUTPUT_DIR)
    if not os.path.exists(jsonl_path):
        return None, 0, 0

    seen = set()
    pulses = []
    with open(jsonl_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                pulse = json.loads(line)
            except Exception:
                continue
            if not isinstance(pulse, dict):
                continue
            pid = pulse.get("id")
            if not pid or pid in seen:
                continue
            seen.add(pid)
            pulses.append(trim_pulse(pulse))

    doc = {
        "generated": utc_now_iso(),
        "source": "otx_pulses_activity",
        "count": len(pulses),
        "trimmed": True,
        "pulses": pulses,
    }
    tmp = json_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, json_path)
    return json_path, len(pulses), len(seen)


class InvalidAPIKey(Exception):
    pass


class RateLimiter:
    """Simple even-spacing throttle shared by all fetch workers."""

    def __init__(self, rate_per_minute):
        self.min_interval = 60.0 / max(1, rate_per_minute)
        self._lock = threading.Lock()
        self._next_time = 0.0

    def wait(self):
        with self._lock:
            now = time.monotonic()
            if now < self._next_time:
                delay = self._next_time - now
                self._next_time += self.min_interval
            else:
                delay = 0.0
                self._next_time = now + self.min_interval
        if delay > 0:
            time.sleep(delay)


class OTXClient:
    def __init__(self, api_key, rate_limiter, workers=8):
        self.rate = rate_limiter
        self.session = requests.Session()
        retry = Retry(
            total=5,
            connect=5,
            read=5,
            backoff_factor=1.0,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=frozenset(["GET"]),
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(
            max_retries=retry,
            pool_connections=max(10, workers * 2),
            pool_maxsize=max(10, workers * 2),
        )
        self.session.mount("https://", adapter)
        self.session.headers.update({
            "X-OTX-API-KEY": api_key,
            "User-Agent": "otx-pulse-extractor/1.0",
        })

    def fetch_page(self, page):
        self.rate.wait()
        url = BASE_URL + PULSES_FEED
        resp = self.session.get(
            url, params={"page": page, "limit": PAGE_LIMIT}, timeout=(10, 30)
        )
        if resp.status_code == 403:
            raise InvalidAPIKey("403 Forbidden - check your OTX API key")
        resp.raise_for_status()
        try:
            return resp.json()
        except ValueError:
            raise RuntimeError("invalid JSON in response")


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.total_records = 0
        self.pages_completed = 0
        self.in_flight = 0
        self.current_page = 1
        self.cycle = 1
        self.feed_end = False
        self.errors = 0
        self.consecutive_errors = 0
        self.last_error = ""

    def snapshot(self):
        with self.lock:
            return {
                "total_records": self.total_records,
                "pages_completed": self.pages_completed,
                "in_flight": self.in_flight,
                "current_page": self.current_page,
                "cycle": self.cycle,
                "feed_end": self.feed_end,
                "errors": self.errors,
                "last_error": self.last_error,
            }


class ScanEngine(threading.Thread):
    """Runs the parallel scan. post_event(dict) is called from worker threads."""

    def __init__(self, config, post_event):
        super().__init__(daemon=True, name="scan-engine")
        self.config = config
        self.post_event = post_event
        self.stop_event = threading.Event()
        self.stats = Stats()
        self.queue = queue.Queue()
        self.seen = set()
        self._load_seen()
        self.rate = RateLimiter(int(config.get("rate_per_minute", 30)))
        self.client = OTXClient(
            config.get("api_key", ""),
            self.rate,
            workers=int(config.get("workers", 8)),
        )

    # ------------------------------------------------------------- threading

    def stop(self):
        self.stop_event.set()

    def run(self):
        workers = max(1, int(self.config["workers"]))
        self.consumer = threading.Thread(
            target=self._consumer_loop, daemon=True, name="consumer"
        )
        self.consumer.start()
        executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="fetch")
        try:
            self._dispatch_loop(executor)
        except Exception as exc:  # never let the engine die silently
            self.post_event({"type": "error", "message": f"scan engine error: {exc}"})
        self.queue.put(None)
        self.consumer.join(timeout=15)
        self._save_seen()
        self._save_checkpoint()
        self.post_event({"type": "scan_finished"})
        # Let any in-flight requests finish in the background so the GUI
        # finalizes immediately and process exit stays clean.
        threading.Thread(
            target=lambda: executor.shutdown(wait=True, cancel_futures=True),
            daemon=True,
            name="executor-shutdown",
        ).start()

    # --------------------------------------------------------------- scan

    def _dispatch_loop(self, executor):
        """Sliding-window parallel page fetcher.

        Pages are processed strictly in order at the window start, which makes
        feed-end detection and duplicate-page detection reliable even though
        fetches happen concurrently.
        """
        window_size = max(1, int(self.config["workers"]) * 2)
        max_pages = int(self.config["max_pages"])
        continuous = max_pages <= 0
        delay = float(self.config["scan_delay_seconds"])

        cycle = 1
        page = 1
        next_submit = 1
        futures = {}
        active = set()
        dup_streak = 0
        stopping = False
        drain_deadline = 0.0

        def reset_cycle():
            nonlocal cycle, page, next_submit, futures, active, dup_streak
            cycle += 1
            page = 1
            next_submit = 1
            futures = {}
            active = set()
            dup_streak = 0
            self.stats.cycle = cycle
            self.stats.dup_streak = 0

        while True:
            if self.stop_event.is_set():
                if not stopping:
                    stopping = True
                    drain_deadline = time.time() + DRAIN_TIMEOUT
                    self.post_event({"type": "stopping"})

            self.stats.current_page = page
            self.stats.in_flight = len(active)

            # Fill the window (skip while stopping so we can drain quickly).
            if not stopping:
                dup_stop = continuous and cycle > 1 and dup_streak >= DUP_PAGE_STOP_THRESHOLD
                while len(active) < window_size:
                    if max_pages > 0 and next_submit > max_pages:
                        break
                    if dup_stop:
                        break
                    fut = executor.submit(self.client.fetch_page, next_submit)
                    futures[next_submit] = fut
                    active.add(next_submit)
                    next_submit += 1

            if not active:
                if stopping:
                    break
                if continuous:
                    self._end_cycle(delay)
                    if self.stop_event.is_set():
                        break
                    reset_cycle()
                    continue
                break  # one-pass done

            fut = futures[page]
            while not fut.done():
                if stopping and time.time() > drain_deadline:
                    break
                time.sleep(0.1)
            if not fut.done():
                break  # gave up waiting during drain

            try:
                data = fut.result()
            except InvalidAPIKey as exc:
                self.post_event({"type": "error", "message": str(exc)})
                self.stop_event.set()
                stopping = True
                active.discard(page)
                futures.pop(page, None)
                page += 1
                continue
            except CancelledError:
                active.discard(page)
                futures.pop(page, None)
                page += 1
                continue
            except Exception as exc:
                self.stats.errors += 1
                self.stats.consecutive_errors += 1
                self.stats.last_error = str(exc)
                self.post_event({"type": "error", "message": f"page {page}: {exc}"})
                active.discard(page)
                futures.pop(page, None)
                page += 1
                if self.stats.consecutive_errors >= 10:
                    self.post_event({"type": "error", "message": "Too many consecutive errors - stopping."})
                    self.stop_event.set()
                    stopping = True
                continue

            self.stats.consecutive_errors = 0
            results = data.get("results") or []
            next_url = data.get("next")
            self.queue.put({"page": page, "pulses": results})
            active.discard(page)
            futures.pop(page, None)
            self.stats.pages_completed += 1

            # In-order duplicate detection (only meaningful from cycle 2 on).
            if cycle > 1:
                ids = [p.get("id") for p in results if isinstance(p, dict) and p.get("id")]
                if results and ids and all(i in self.seen for i in ids):
                    dup_streak += 1
                else:
                    dup_streak = 0
                self.stats.dup_streak = dup_streak

            is_end = (next_url is None) or (not results)
            self.stats.feed_end = is_end
            if is_end:
                if stopping or not continuous:
                    break
                self._end_cycle(delay)
                if self.stop_event.is_set():
                    break
                reset_cycle()
                continue

            page += 1

            if continuous and cycle > 1 and dup_streak >= DUP_PAGE_STOP_THRESHOLD and not active:
                self._end_cycle(delay)
                if self.stop_event.is_set():
                    break
                reset_cycle()
                continue

            if not continuous and next_submit > max_pages and not active:
                break

    def _end_cycle(self, delay):
        self._save_checkpoint()
        self.post_event({"type": "feed_end", "cycle": self.stats.cycle})
        self.stop_event.wait(delay)

    # ------------------------------------------------------------ consumer

    def _consumer_loop(self):
        jsonl_path = resolve_output_path(self.config["jsonl_file"], INITIAL_OUTPUT_DIR)
        seen_path = resolve_output_path(self.config["seen_ids_file"], INITIAL_OUTPUT_DIR)
        new_ids = []
        last_flush = time.time()
        with open(jsonl_path, "a", encoding="utf-8") as fh:
            while True:
                try:
                    item = self.queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                if item is None:
                    break
                pulses = item.get("pulses") or []
                new = 0
                for pulse in pulses:
                    if not isinstance(pulse, dict):
                        continue
                    pid = pulse.get("id")
                    if not pid or pid in self.seen:
                        continue
                    self.seen.add(pid)
                    new_ids.append(pid)
                    fh.write(json.dumps(pulse, ensure_ascii=False) + "\n")
                    fh.flush()
                    new += 1
                self.stats.total_records += new
                now = time.time()
                if len(new_ids) >= 500 or (now - last_flush) >= 60:
                    self._append_seen(seen_path, new_ids)
                    new_ids = []
                    last_flush = now
        self._append_seen(seen_path, new_ids)

    # ------------------------------------------------------------- persist

    def _load_seen(self):
        path = resolve_output_path(self.config["seen_ids_file"], INITIAL_OUTPUT_DIR)
        s = set()
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if line:
                            s.add(line)
            except Exception:
                s = set()
        self.seen = s

    def _append_seen(self, path, ids):
        if not ids:
            return
        try:
            with open(path, "a", encoding="utf-8") as fh:
                for i in ids:
                    fh.write(i + "\n")
        except Exception:
            pass

    def _save_seen(self):
        # Nothing to flush beyond what the consumer already persisted.
        pass

    def _save_checkpoint(self):
        path = resolve_output_path(self.config["progress_file"], INITIAL_OUTPUT_DIR)
        doc = {
            "last_updated": utc_now_iso(),
            "total_records": self.stats.total_records,
            "pages_completed": self.stats.pages_completed,
            "cycle": self.stats.cycle,
            "feed_end": self.stats.feed_end,
            "errors": self.stats.errors,
            "last_error": self.stats.last_error,
        }
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, indent=2)
            os.replace(tmp, path)
        except Exception:
            pass


# ---------------------------------------------------------------------- GUI


class App:
    def __init__(self, root):
        self.root = root
        self.root.title("OTX Pulse Dataset Extractor")
        self.config = load_config()
        self.engine = None
        self.events = queue.Queue()
        self.start_time = None
        self.rate_samples = deque(maxlen=120)
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.poll_events()

    def _build_ui(self):
        pad = {"padx": 6, "pady": 4}

        frm = ttk.LabelFrame(self.root, text="OTX settings")
        frm.pack(fill="x", padx=8, pady=6)
        frm.columnconfigure(1, weight=1)

        ttk.Label(frm, text="API key:").grid(row=0, column=0, sticky="w", **pad)
        self.key_var = tk.StringVar(value=self.config.get("api_key", ""))
        ttk.Entry(frm, textvariable=self.key_var, show="*", width=60).grid(
            row=0, column=1, columnspan=3, sticky="we", **pad
        )

        ttk.Label(frm, text="Workers:").grid(row=1, column=0, sticky="w", **pad)
        self.workers_var = tk.IntVar(value=int(self.config.get("workers", 8)))
        ttk.Spinbox(frm, from_=1, to=32, textvariable=self.workers_var, width=6).grid(
            row=1, column=1, sticky="w", **pad
        )

        ttk.Label(frm, text="Rate (req/min):").grid(row=1, column=2, sticky="w", **pad)
        self.rate_var = tk.IntVar(value=int(self.config.get("rate_per_minute", 30)))
        ttk.Spinbox(frm, from_=1, to=120, textvariable=self.rate_var, width=6).grid(
            row=1, column=3, sticky="w", **pad
        )

        ttk.Label(frm, text="Scan delay (s):").grid(row=2, column=0, sticky="w", **pad)
        self.delay_var = tk.IntVar(value=int(self.config.get("scan_delay_seconds", 10)))
        ttk.Spinbox(frm, from_=0, to=300, textvariable=self.delay_var, width=6).grid(
            row=2, column=1, sticky="w", **pad
        )

        ttk.Label(frm, text="Max pages (0=continuous):").grid(row=2, column=2, sticky="w", **pad)
        self.maxpages_var = tk.IntVar(value=int(self.config.get("max_pages", 0)))
        ttk.Spinbox(frm, from_=0, to=1000000, textvariable=self.maxpages_var, width=10).grid(
            row=2, column=3, sticky="w", **pad
        )

        self.start_btn = ttk.Button(frm, text="Start", command=self.on_start)
        self.start_btn.grid(row=3, column=1, sticky="we", **pad)
        self.stop_btn = ttk.Button(frm, text="Stop", command=self.on_stop, state="disabled")
        self.stop_btn.grid(row=3, column=2, sticky="we", **pad)

        sf = ttk.LabelFrame(self.root, text="Live status")
        sf.pack(fill="x", padx=8, pady=6)
        self.stat_labels = {}
        items = [
            ("records", "Pulses fetched"),
            ("inflight", "In flight"),
            ("page", "Current page"),
            ("pages", "Pages completed"),
            ("cycle", "Cycle"),
            ("rate", "Rate (pulses/min)"),
            ("feed", "Feed status"),
            ("errors", "Errors"),
            ("elapsed", "Elapsed"),
        ]
        for i, (key, label) in enumerate(items):
            row, col = divmod(i, 3)
            ttk.Label(sf, text=label + ":").grid(
                row=row, column=col * 2, sticky="w", padx=(10, 4), pady=3
            )
            var = tk.StringVar(value="-")
            ttk.Label(sf, textvariable=var, width=16).grid(
                row=row, column=col * 2 + 1, sticky="w", padx=(0, 10)
            )
            self.stat_labels[key] = var

        lf = ttk.LabelFrame(self.root, text="Log")
        lf.pack(fill="both", expand=True, padx=8, pady=6)
        self.log_txt = tk.Text(lf, height=10, state="disabled", wrap="word")
        sb = ttk.Scrollbar(lf, command=self.log_txt.yview)
        self.log_txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.log_txt.pack(fill="both", expand=True, padx=4, pady=4)

    # ------------------------------------------------------------- actions

    def on_start(self):
        key = self.key_var.get().strip()
        if not key:
            messagebox.showwarning("API key required", "Please enter your OTX API key.")
            return
        self.config.update({
            "api_key": key,
            "workers": int(self.workers_var.get()),
            "rate_per_minute": int(self.rate_var.get()),
            "scan_delay_seconds": int(self.delay_var.get()),
            "max_pages": int(self.maxpages_var.get()),
        })
        save_config(self.config)

        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self._clear_log()
        self.start_time = time.time()
        self.rate_samples.clear()
        for var in self.stat_labels.values():
            var.set("-")

        self.engine = ScanEngine(dict(self.config), self.events.put)
        self.engine.start()
        self._log("Scan started.")

    def on_stop(self):
        if self.engine is not None:
            self.engine.stop()
            self._log("Stop requested - draining in-flight pages...")

    def on_close(self):
        if self.engine is not None and self.engine.is_alive():
            self.engine.stop()
            self.engine.join(timeout=8)
        self.root.destroy()

    # ------------------------------------------------------------ polling

    def poll_events(self):
        try:
            while True:
                self._handle_event(self.events.get_nowait())
        except queue.Empty:
            pass
        if self.engine is not None and self.engine.is_alive():
            self._refresh_stats()
        self.root.after(200, self.poll_events)

    def _handle_event(self, ev):
        etype = ev.get("type")
        if etype == "error":
            self._log("ERROR: " + str(ev.get("message", "")))
        elif etype == "cycle":
            self._log(f"Re-scan cycle {ev['cycle']} started (catching new pulses).")
        elif etype == "feed_end":
            self._log(f"Feed end reached (cycle {ev.get('cycle', '?')}). Waiting before next scan...")
        elif etype == "stopping":
            self._log("Stopping...")
        elif etype == "scan_finished":
            self._log("Extraction stopped. Finalizing trimmed JSON...")
            threading.Thread(target=self._finalize_worker, daemon=True).start()
        elif etype == "finalized":
            self.engine = None
            self.start_btn.config(state="normal")
            self.stop_btn.config(state="disabled")
            path = ev.get("path")
            if path:
                self._log(f"FINAL: wrote {ev['count']} trimmed pulses "
                          f"({ev['raw']} unique raw) to {path}")
            else:
                self._log("No data to finalize.")

    def _finalize_worker(self):
        path, count, raw = finalize(self.config)
        self.events.put({"type": "finalized", "path": path, "count": count, "raw": raw})

    def _refresh_stats(self):
        s = self.engine.stats.snapshot()
        self.stat_labels["records"].set(f"{s['total_records']:,}")
        self.stat_labels["inflight"].set(str(s["in_flight"]))
        self.stat_labels["page"].set(str(s["current_page"]))
        self.stat_labels["pages"].set(f"{s['pages_completed']:,}")
        self.stat_labels["cycle"].set(str(s["cycle"]))
        self.stat_labels["feed"].set("feed end" if s["feed_end"] else "scanning")
        self.stat_labels["errors"].set(str(s["errors"]))
        if self.start_time:
            secs = int(time.time() - self.start_time)
            self.stat_labels["elapsed"].set(f"{secs // 60:02d}:{secs % 60:02d}")

        self.rate_samples.append((time.time(), s["total_records"]))
        if len(self.rate_samples) >= 2:
            t0, r0 = self.rate_samples[0]
            t1, r1 = self.rate_samples[-1]
            dt = (t1 - t0) / 60.0
            if dt > 0:
                self.stat_labels["rate"].set(f"{(r1 - r0) / dt:.1f}")

    # ---------------------------------------------------------------- log

    def _log(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_txt.configure(state="normal")
        self.log_txt.insert("end", f"[{ts}] {msg}\n")
        self.log_txt.see("end")
        self.log_txt.configure(state="disabled")

    def _clear_log(self):
        self.log_txt.configure(state="normal")
        self.log_txt.delete("1.0", "end")
        self.log_txt.configure(state="disabled")


def main():
    if not TK_OK:
        print("tkinter is not available - install Python with Tk support.")
        sys.exit(1)
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
