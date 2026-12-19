"""cmdfuzz command-line interface."""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time

from . import __version__
from .engine import Plan, run
from .filters import Filter
from .output import JsonlWriter, Reporter
from .sources import PARSERS, Source, SourceError
from .transforms import TransformError, build_registry, resolve_chain

EPILOG = """\
examples:
  # fuzz a long curl, keep only HTTP 200/301 by matching the status we print
  cmdfuzz -w p=paths.txt --mr '^(200|301)$' \\
      'curl -s -o /dev/null -w "%{http_code}" https://target{{p}}'

  # two markers in lockstep (pitchfork): user/pass pairs
  cmdfuzz -w u=users.txt -w p=passwords.txt --mode zip --fc 1 \\
      'sshpass -p {{p}} ssh -o StrictHostKeyChecking=no {{u}}@host id'

  # numeric id sweep, hide the "not found" size
  cmdfuzz -r id=1-500 --fs 42 'curl -s https://target/api/user/{{id}}'

  # brute a 4-digit pin, your own transform from a Python file
  cmdfuzz -b pin=0123456789:4 --transform-file mymods.py \\
      'curl -s -d token={{pin}} https://target/verify'

marker syntax:  {{name}}        transforms:  name=VALUE::urlencode,upper
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cmdfuzz",
        description="Fuzz long/complex shell commands by substituting payloads "
                    "into {{markers}}. Customise payloads with Python.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("template", help="command template containing {{markers}}")

    g = p.add_argument_group("payload sources (repeatable)")
    g.add_argument("-w", "--wordlist", action="append", default=[], metavar="name=FILE")
    g.add_argument("-l", "--list", action="append", default=[], metavar="name=a,b,c")
    g.add_argument("-r", "--range", action="append", default=[], metavar="name=LO-HI[/STEP]")
    g.add_argument("-b", "--brute", action="append", default=[], metavar="name=CHARSET:LEN")
    g.add_argument("--transform-file", metavar="PATH",
                   help="Python file defining a TRANSFORMS dict")

    e = p.add_argument_group("execution")
    e.add_argument("-t", "--threads", type=int, default=10)
    e.add_argument("--timeout", type=float, default=15.0, help="per-command seconds")
    e.add_argument("--mode", choices=["product", "zip"], default="product",
                   help="product = every combination; zip = lockstep")
    e.add_argument("--no-shell", action="store_true",
                   help="run argv-style instead of through /bin/sh")
    e.add_argument("--raw", action="store_true",
                   help="insert payloads verbatim (default shell-quotes them)")
    e.add_argument("--rate", type=float, default=0.0, help="max commands/sec")
    e.add_argument("--delay", type=float, default=0.0, help="sleep per command (s)")
    e.add_argument("--capture-bytes", type=int, default=2000)
    e.add_argument("--limit", type=int, default=0, help="cap number of jobs")

    f = p.add_argument_group("filters (size=bytes, time=seconds)")
    f.add_argument("--mc", help="match exit codes, e.g. 0,2")
    f.add_argument("--fc", help="hide exit codes")
    f.add_argument("--ms", help="match stdout size, e.g. '>200'")
    f.add_argument("--fs", help="hide stdout size")
    f.add_argument("--mr", help="match regex in stdout/stderr")
    f.add_argument("--fr", help="hide regex in stdout/stderr")
    f.add_argument("--mt", help="match duration, e.g. '>5'")
    f.add_argument("--ft", help="hide duration")

    o = p.add_argument_group("output / control")
    o.add_argument("-o", "--output", metavar="FILE", help="write results as JSONL")
    o.add_argument("--only-matches", action="store_true",
                   help="only write shown results to the JSONL")
    o.add_argument("--resume", metavar="FILE",
                   help="skip payload combos already present in this JSONL")
    o.add_argument("-x", "--stop-on-match", action="store_true")
    o.add_argument("--dry-run", action="store_true",
                   help="print the commands that would run, then exit")
    o.add_argument("--show-cmd", action="store_true", help="print each rendered command")
    o.add_argument("--silent", action="store_true")
    o.add_argument("--no-color", action="store_true")
    o.add_argument("--version", action="version", version=f"cmdfuzz {__version__}")
    return p


def collect_sources(args, registry):
    sources = []
    chains = {}
    for kind, specs in (("wordlist", args.wordlist), ("list", args.list),
                        ("range", args.range), ("brute", args.brute)):
        for spec in specs:
            src: Source = PARSERS[kind](spec)
            if src.name in chains:
                raise SourceError(f"duplicate marker name {src.name!r}")
            chains[src.name] = resolve_chain(src.transforms, registry)
            sources.append(src)
    return sources, chains


def load_resume_keys(path):
    keys = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    keys.add(json.loads(line).get("_key"))
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        pass
    return {k for k in keys if k}


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        registry = build_registry(args.transform_file)
        sources, chains = collect_sources(args, registry)
        plan = Plan(
            template=args.template, sources=sources, chains=chains,
            mode=args.mode, shell=not args.no_shell, raw=args.raw,
            timeout=args.timeout, capture_bytes=args.capture_bytes,
        )
        plan.validate()
    except (SourceError, TransformError) as e:
        print(f"cmdfuzz: error: {e}", file=sys.stderr)
        return 2

    total = plan.total()
    if args.limit and args.limit < total:
        total = args.limit

    # dry run: show rendered commands only
    if args.dry_run:
        for i, combo in enumerate(plan._combos()):
            if args.limit and i >= args.limit:
                break
            print(plan.render(combo))
        return 0

    filt = Filter(args.mc, args.fc, args.ms, args.fs, args.mr, args.fr, args.mt, args.ft)
    reporter = Reporter(color=False if args.no_color else None,
                        silent=args.silent, show_cmd=args.show_cmd)
    writer = JsonlWriter(args.output) if args.output else None
    skip = load_resume_keys(args.resume) if args.resume else None

    reporter.header(plan, total)
    stop_event = threading.Event()
    executed = 0
    start = time.perf_counter()
    try:
        for res in run(plan, threads=args.threads, rate=args.rate, delay=args.delay,
                       skip_keys=skip, stop_event=stop_event, limit=args.limit):
            executed += 1
            shown = filt.show(res)
            if writer and (shown or not args.only_matches):
                writer.write(res)
            if shown:
                reporter.result(res)
                if args.stop_on_match:
                    stop_event.set()
                    break
    except KeyboardInterrupt:
        stop_event.set()
        print("\ncmdfuzz: interrupted", file=sys.stderr)
    finally:
        if writer:
            writer.close()

    reporter.summary(executed, time.perf_counter() - start)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
