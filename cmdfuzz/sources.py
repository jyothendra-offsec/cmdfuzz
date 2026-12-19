"""Payload sources.

Every source is declared as ``name=SPEC`` and optionally carries a transform
chain after a double colon, e.g. ``id=ids.txt::urlencode,upper``.

    -w  wordlist   name=path/to/list.txt
    -l  list       name=a,b,c
    -r  range      name=START-END[/STEP]        (inclusive)
    -b  brute      name=CHARSET:LENGTH          (cartesian, can be huge)

The marker ``{{name}}`` in the command template is replaced by each value.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import List


class SourceError(Exception):
    pass


@dataclass
class Source:
    name: str
    values: List[str]
    transforms: List[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.values)


def _split(spec: str):
    """`name=rest[::transforms]` -> (name, rest, [transforms])."""
    if "=" not in spec:
        raise SourceError(f"bad source {spec!r}: expected name=VALUE")
    name, rest = spec.split("=", 1)
    name = name.strip()
    if not name.isidentifier():
        raise SourceError(f"bad marker name {name!r}: use letters/digits/underscore")
    transforms: List[str] = []
    if "::" in rest:
        rest, tpart = rest.split("::", 1)
        transforms = [t for t in tpart.split(",") if t.strip()]
    return name, rest, transforms


def parse_wordlist(spec: str) -> Source:
    name, path, tf = _split(spec)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            values = [ln.rstrip("\n") for ln in fh]
    except OSError as e:
        raise SourceError(f"wordlist {path!r}: {e}") from e
    # drop a trailing blank line but keep intentional empties elsewhere
    if values and values[-1] == "":
        values.pop()
    if not values:
        raise SourceError(f"wordlist {path!r} is empty")
    return Source(name, values, tf)


def parse_list(spec: str) -> Source:
    name, body, tf = _split(spec)
    values = [v for v in body.split(",")]
    if not values:
        raise SourceError(f"list for {name!r} is empty")
    return Source(name, values, tf)


def parse_range(spec: str) -> Source:
    name, body, tf = _split(spec)
    step = 1
    if "/" in body:
        body, step_s = body.split("/", 1)
        try:
            step = int(step_s)
        except ValueError:
            raise SourceError(f"range step {step_s!r} is not an integer")
        if step == 0:
            raise SourceError("range step cannot be 0")
    if "-" not in body:
        raise SourceError(f"range {body!r}: expected START-END")
    lo_s, hi_s = body.split("-", 1)
    try:
        lo, hi = int(lo_s), int(hi_s)
    except ValueError:
        raise SourceError(f"range {body!r}: bounds must be integers")
    rng = range(lo, hi + 1, step) if step > 0 else range(lo, hi - 1, step)
    values = [str(n) for n in rng]
    if not values:
        raise SourceError(f"range {body!r} produced no values")
    return Source(name, values, tf)


def parse_brute(spec: str) -> Source:
    name, body, tf = _split(spec)
    if ":" not in body:
        raise SourceError(f"brute {body!r}: expected CHARSET:LENGTH")
    charset, length_s = body.rsplit(":", 1)
    if not charset:
        raise SourceError("brute charset is empty")
    try:
        length = int(length_s)
    except ValueError:
        raise SourceError(f"brute length {length_s!r} is not an integer")
    if length < 1:
        raise SourceError("brute length must be >= 1")
    values = ["".join(p) for p in itertools.product(charset, repeat=length)]
    return Source(name, values, tf)


# dispatch by CLI flag
PARSERS = {
    "wordlist": parse_wordlist,
    "list": parse_list,
    "range": parse_range,
    "brute": parse_brute,
}
