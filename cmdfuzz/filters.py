"""Match / hide filtering, ffuf-style.

Semantics:
  * a result is HIDDEN if it matches ANY of the hide filters (fc/fs/fr/ft);
  * if ANY match filter (mc/ms/mr/mt) is set, a result is SHOWN only when it
    satisfies ALL of the set match filters;
  * with no match filters set, everything not hidden is shown.

Numeric specs (size in bytes, time in seconds) accept comma-separated terms:
    N  >N  >=N  <N  <=N  A-B
e.g.  --ms '>200'   --ft '1-5,>30'
"""
from __future__ import annotations

import re
from typing import List, Optional


def _num_pred(spec: str):
    """Compile a numeric spec into a predicate float -> bool."""
    terms = [t.strip() for t in spec.split(",") if t.strip()]
    checks = []
    for t in terms:
        if "-" in t and not t[0] in "<>=" and "-" in t[1:]:
            lo, hi = t.split("-", 1)
            lo_f, hi_f = float(lo), float(hi)
            checks.append(lambda v, a=lo_f, b=hi_f: a <= v <= b)
        elif t.startswith(">="):
            checks.append(lambda v, n=float(t[2:]): v >= n)
        elif t.startswith("<="):
            checks.append(lambda v, n=float(t[2:]): v <= n)
        elif t.startswith(">"):
            checks.append(lambda v, n=float(t[1:]): v > n)
        elif t.startswith("<"):
            checks.append(lambda v, n=float(t[1:]): v < n)
        else:
            checks.append(lambda v, n=float(t): v == n)
    return lambda v: any(c(v) for c in checks)


def _codes(spec: str):
    vals = set()
    for t in spec.split(","):
        t = t.strip()
        if t:
            vals.add(int(t))
    return vals


class Filter:
    def __init__(self, mc=None, fc=None, ms=None, fs=None,
                 mr=None, fr=None, mt=None, ft=None):
        self.mc = _codes(mc) if mc else None
        self.fc = _codes(fc) if fc else None
        self.ms = _num_pred(ms) if ms else None
        self.fs = _num_pred(fs) if fs else None
        # MULTILINE so ^/$ anchor per line (e.g. matching an HTTP status that
        # a command prints on its own line).
        self.mr = re.compile(mr, re.MULTILINE) if mr else None
        self.fr = re.compile(fr, re.MULTILINE) if fr else None
        self.mt = _num_pred(mt) if mt else None
        self.ft = _num_pred(ft) if ft else None

    @property
    def has_matchers(self) -> bool:
        return any(x is not None for x in (self.mc, self.ms, self.mr, self.mt))

    def _text(self, r) -> str:
        return (r._full_out or "") + "\n" + (r._full_err or "")

    def show(self, r) -> bool:
        # --- hide filters take precedence ---
        if self.fc is not None and r.code in self.fc:
            return False
        if self.fs is not None and self.fs(r.out_len):
            return False
        if self.ft is not None and self.ft(r.duration):
            return False
        if self.fr is not None and self.fr.search(self._text(r)):
            return False

        if not self.has_matchers:
            return True

        # --- all set matchers must pass ---
        if self.mc is not None and r.code not in self.mc:
            return False
        if self.ms is not None and not self.ms(r.out_len):
            return False
        if self.mt is not None and not self.mt(r.duration):
            return False
        if self.mr is not None and not self.mr.search(self._text(r)):
            return False
        return True
