"""Payload transforms.

A transform is just ``str -> str``. They can be chained per marker
(``-w id=ids.txt:urlencode,upper``) and you can add your own in a plain Python
file (``--transform-file mymod.py``) that defines a ``TRANSFORMS`` dict. That
file is the main "customise it with Python" entry point.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import urllib.parse
from typing import Callable, Dict

Transform = Callable[[str], str]


# --- built-ins ---------------------------------------------------------------
BUILTIN: Dict[str, Transform] = {
    "urlencode":  lambda s: urllib.parse.quote(s, safe=""),
    "urlencode2": lambda s: urllib.parse.quote(urllib.parse.quote(s, safe=""), safe=""),
    "b64":        lambda s: base64.b64encode(s.encode()).decode(),
    "b64url":     lambda s: base64.urlsafe_b64encode(s.encode()).decode(),
    "hex":        lambda s: s.encode().hex(),
    "upper":      str.upper,
    "lower":      str.lower,
    "strip":      str.strip,
    "reverse":    lambda s: s[::-1],
    "md5":        lambda s: hashlib.md5(s.encode()).hexdigest(),
    "sha1":       lambda s: hashlib.sha1(s.encode()).hexdigest(),
    "sha256":     lambda s: hashlib.sha256(s.encode()).hexdigest(),
}


class TransformError(Exception):
    pass


def load_plugin(path: str) -> Dict[str, Transform]:
    """Import a user file and return its ``TRANSFORMS`` dict (if any)."""
    spec = importlib.util.spec_from_file_location("cmdfuzz_user_transforms", path)
    if spec is None or spec.loader is None:
        raise TransformError(f"cannot load transform file: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # user code, by explicit request
    user = getattr(module, "TRANSFORMS", {})
    if not isinstance(user, dict):
        raise TransformError(f"{path}: TRANSFORMS must be a dict of name -> callable")
    for name, fn in user.items():
        if not callable(fn):
            raise TransformError(f"{path}: transform {name!r} is not callable")
    return user


def build_registry(plugin_path: str | None = None) -> Dict[str, Transform]:
    reg = dict(BUILTIN)
    if plugin_path:
        reg.update(load_plugin(plugin_path))
    return reg


def resolve_chain(names, registry: Dict[str, Transform]):
    """Turn ['urlencode','upper'] into a single callable applying them in order."""
    fns = []
    for n in names:
        n = n.strip()
        if not n:
            continue
        if n not in registry:
            raise TransformError(
                f"unknown transform {n!r}. available: {', '.join(sorted(registry))}"
            )
        fns.append(registry[n])

    def apply(value: str) -> str:
        for f in fns:
            value = f(value)
        return value

    return apply
