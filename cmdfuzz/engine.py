"""The fuzzing engine: expand markers, run commands, collect results."""
from __future__ import annotations

import itertools
import shlex
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .sources import Source, SourceError

MARKER = "{{%s}}"


@dataclass
class Result:
    combo: Dict[str, str]
    command: str
    code: Optional[int] = None
    out_len: int = 0
    err_len: int = 0
    duration: float = 0.0
    timed_out: bool = False
    error: Optional[str] = None
    stdout: str = ""      # possibly truncated for storage
    stderr: str = ""      # possibly truncated for storage
    _full_out: str = field(default="", repr=False)   # transient, for filters
    _full_err: str = field(default="", repr=False)

    def key(self) -> str:
        return "|".join(f"{k}={self.combo[k]}" for k in sorted(self.combo))


@dataclass
class Plan:
    template: str
    sources: List[Source]
    chains: Dict[str, Callable[[str], str]]
    mode: str = "product"          # product | zip
    shell: bool = True
    raw: bool = False              # insert payloads verbatim (no shlex.quote)
    timeout: float = 15.0
    capture_bytes: int = 2000

    def validate(self) -> None:
        names = [s.name for s in self.sources]
        if not names:
            raise SourceError("no payload sources given")
        for n in names:
            if MARKER % n not in self.template:
                raise SourceError(
                    f"marker {{{{{n}}}}} not found in command template"
                )
        if self.mode == "zip":
            lengths = {len(s) for s in self.sources}
            if len(lengths) != 1:
                raise SourceError(
                    "zip mode needs all sources the same length; got "
                    + ", ".join(f"{s.name}={len(s)}" for s in self.sources)
                )

    def total(self) -> int:
        if self.mode == "zip":
            return len(self.sources[0]) if self.sources else 0
        n = 1
        for s in self.sources:
            n *= len(s)
        return n

    def _combos(self):
        names = [s.name for s in self.sources]
        if self.mode == "zip":
            for tup in zip(*[s.values for s in self.sources]):
                yield dict(zip(names, tup))
        else:
            for tup in itertools.product(*[s.values for s in self.sources]):
                yield dict(zip(names, tup))

    def render(self, combo: Dict[str, str]) -> str:
        cmd = self.template
        for name, value in combo.items():
            v = self.chains.get(name, lambda x: x)(value)
            if not self.raw:
                v = shlex.quote(v)
            cmd = cmd.replace(MARKER % name, v)
        return cmd


def _run_one(plan: Plan, combo: Dict[str, str]) -> Result:
    cmd = plan.render(combo)
    r = Result(combo=combo, command=cmd)
    start = time.perf_counter()
    try:
        args = cmd if plan.shell else shlex.split(cmd)
        proc = subprocess.run(
            args, shell=plan.shell, capture_output=True,
            timeout=plan.timeout, text=True, errors="replace",
        )
        r.code = proc.returncode
        out, err = proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired as e:
        r.timed_out = True
        out = (e.stdout or "") if isinstance(e.stdout, str) else ""
        err = (e.stderr or "") if isinstance(e.stderr, str) else ""
    except Exception as e:  # noqa: BLE001 - surface any launch error per-task
        r.error = f"{type(e).__name__}: {e}"
        out, err = "", ""
    r.duration = time.perf_counter() - start
    r.out_len, r.err_len = len(out), len(err)
    r._full_out, r._full_err = out, err
    r.stdout = out[: plan.capture_bytes]
    r.stderr = err[: plan.capture_bytes]
    return r


class RateLimiter:
    """Bound dispatch to `rate` tasks/sec (and/or a fixed per-task delay)."""

    def __init__(self, rate: float = 0.0, delay: float = 0.0):
        self.min_interval = (1.0 / rate) if rate and rate > 0 else 0.0
        self.delay = delay
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if self.delay:
            time.sleep(self.delay)
        if self.min_interval:
            with self._lock:
                now = time.perf_counter()
                if now < self._next:
                    time.sleep(self._next - now)
                self._next = max(now, self._next) + self.min_interval


def run(plan: Plan, threads: int = 10, rate: float = 0.0, delay: float = 0.0,
        skip_keys: Optional[set] = None,
        on_result: Optional[Callable[[Result], None]] = None,
        stop_event: Optional[threading.Event] = None,
        limit: int = 0):
    """Execute the plan, yielding Results as they complete.

    `on_result` (if given) is called for EVERY completed result, before the
    caller's filtering, so user plugins can observe raw outcomes.
    """
    plan.validate()
    skip_keys = skip_keys or set()
    limiter = RateLimiter(rate, delay)
    stop_event = stop_event or threading.Event()

    def task(combo):
        if stop_event.is_set():
            return None
        limiter.wait()
        if stop_event.is_set():
            return None
        res = _run_one(plan, combo)
        if on_result:
            on_result(res)
        return res

    with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futures = []
        submitted = 0
        for combo in plan._combos():
            if limit and submitted >= limit:
                break
            r = Result(combo=combo, command="")
            if r.key() in skip_keys:
                continue
            futures.append(ex.submit(task, combo))
            submitted += 1
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                yield res
