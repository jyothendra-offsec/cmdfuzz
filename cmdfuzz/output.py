"""Terminal output + JSONL results file."""
from __future__ import annotations

import json
import sys
from typing import Optional, TextIO


class C:
    RESET = "\033[0m"; DIM = "\033[2m"; BOLD = "\033[1m"
    RED = "\033[31m"; GREEN = "\033[32m"; YELLOW = "\033[33m"
    BLUE = "\033[34m"; CYAN = "\033[36m"; GREY = "\033[90m"


def _supports_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


class Reporter:
    def __init__(self, color: Optional[bool] = None, silent: bool = False,
                 show_cmd: bool = False, stream: TextIO = sys.stdout):
        self.color = _supports_color(stream) if color is None else color
        self.silent = silent
        self.show_cmd = show_cmd
        self.stream = stream
        self.shown = 0

    def _c(self, s, col):
        return f"{col}{s}{C.RESET}" if self.color else str(s)

    def _code_col(self, code):
        if code is None:
            return C.YELLOW
        if code == 0:
            return C.GREEN
        return C.RED

    def header(self, plan, total: int):
        if self.silent:
            return
        markers = ",".join(s.name for s in plan.sources)
        self.stream.write(
            self._c(f":: cmdfuzz :: {total} jobs :: markers [{markers}] :: "
                    f"mode {plan.mode}\n", C.CYAN))
        cols = f"{'CODE':>5}  {'SIZE':>8}  {'TIME':>7}  PAYLOAD"
        self.stream.write(self._c(cols + "\n", C.BOLD))
        self.stream.write(self._c("-" * 60 + "\n", C.GREY))
        self.stream.flush()

    def result(self, r):
        self.shown += 1
        if self.silent:
            return
        code = "TIME" if r.timed_out else ("ERR" if r.error else r.code)
        code_s = self._c(f"{str(code):>5}", self._code_col(None if r.timed_out else r.code))
        size_s = f"{r.out_len:>8}"
        time_s = f"{r.duration:>6.2f}s"
        payload = "  ".join(f"{k}={v}" for k, v in r.combo.items())
        line = f"{code_s}  {size_s}  {time_s}  {payload}"
        if self.show_cmd:
            line += self._c(f"   | {r.command}", C.GREY)
        if r.error:
            line += self._c(f"   ({r.error})", C.RED)
        self.stream.write(line + "\n")
        self.stream.flush()

    def summary(self, total_run: int, elapsed: float):
        if self.silent:
            return
        self.stream.write(self._c("-" * 60 + "\n", C.GREY))
        self.stream.write(self._c(
            f":: done :: {total_run} executed, {self.shown} shown, "
            f"{elapsed:.2f}s\n", C.CYAN))
        self.stream.flush()


class JsonlWriter:
    def __init__(self, path: str, mode: str = "a"):
        self.fh = open(path, mode, encoding="utf-8")

    def write(self, r):
        rec = {
            "combo": r.combo,
            "command": r.command,
            "code": r.code,
            "timed_out": r.timed_out,
            "error": r.error,
            "out_len": r.out_len,
            "err_len": r.err_len,
            "duration": round(r.duration, 4),
            "stdout": r.stdout,
            "stderr": r.stderr,
            "_key": r.key(),
        }
        self.fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.fh.flush()

    def close(self):
        try:
            self.fh.close()
        except Exception:
            pass
