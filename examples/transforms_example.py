"""Example custom transforms for cmdfuzz.

Load with:  cmdfuzz --transform-file examples/transforms_example.py ...
Use in a source with the `::name` suffix, e.g.:

    cmdfuzz -l id=1,2,3::sqli --raw 'curl "https://t/item?id={{id}}"'

The only contract is a module-level dict ``TRANSFORMS`` mapping a name to a
``str -> str`` callable. Builtins (urlencode, b64, hex, upper, ...) stay
available alongside yours.
"""
import codecs


def rot13(s: str) -> str:
    return codecs.encode(s, "rot_13")


def sqli(s: str) -> str:
    """Wrap a value in a trivial boolean-based SQLi probe."""
    return f"' OR {s}=1-- -"


def nullbyte(s: str) -> str:
    """Append a URL-encoded null byte (old-school extension bypass)."""
    return s + "%00"


def double_ext(s: str) -> str:
    """shell.php -> shell.php.jpg style upload bypass."""
    return s + ".jpg"


TRANSFORMS = {
    "rot13": rot13,
    "sqli": sqli,
    "nullbyte": nullbyte,
    "double_ext": double_ext,
}
