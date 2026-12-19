<p align="center">
  <img src="assets/banner.png" alt="cmdfuzz" width="100%">
</p>

<p align="center">
  <a href="https://github.com/jyothendra-offsec/cmdfuzz/actions/workflows/ci.yml"><img src="https://github.com/jyothendra-offsec/cmdfuzz/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.8%2B-3776AB.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/dependencies-none-success.svg" alt="No dependencies">
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT">
</p>

# cmdfuzz

Tools like `ffuf` and `wfuzz` fuzz *HTTP requests*. But on a real engagement the
thing you actually want to iterate is often a **long, fiddly shell command** —
a `curl` with ten headers, an `sshpass`/`ssh` one-liner, an `openssl` probe, a
custom client binary. `cmdfuzz` fuzzes *any command*: drop `{{markers}}` into it,
feed each marker a payload source, and it runs every combination concurrently,
filters the results, and saves them.

The part that makes it yours: **payload transforms are plain Python**. Built-ins
cover the usual encoders; for anything else you write a function in a file and
reference it by name. No plugin API to learn — just a dict.

```bash
cmdfuzz -w vhost=subdomains.txt --fr '^404$' -t 40 \
  'curl -s -o /dev/null -w "%{http_code}" -H "Host: {{vhost}}.target.com" https://target.com/'
```

> ⚠️ Fuzzing sends real traffic and runs real commands. Use it only against
> systems you are **explicitly authorized** to test.

---

## Why it exists

| | ffuf / wfuzz | **cmdfuzz** |
|---|---|---|
| Fuzzes | HTTP requests | **any shell command** |
| Multiple inject points | yes | yes (`product` + `zip`) |
| Custom payload mangling | limited DSL | **arbitrary Python** |
| Runtime deps | Go / Python pkgs | **none** (stdlib only) |
| Output | HTTP-centric | exit code · size · time · regex |

If the task is HTTP, use ffuf. If the task is "run *this exact command* 5,000
ways and tell me which ones behaved differently", that's `cmdfuzz`.

---

## Install

Zero dependencies — clone and run, or install the console script.

```bash
git clone https://github.com/jyothendra-offsec/cmdfuzz
cd cmdfuzz
python3 -m cmdfuzz --help          # run in place
./cmdfuzz.py --help                # or via the launcher
pip install -e .                   # or install the `cmdfuzz` command
```

---

## Core ideas (90 seconds)

**Markers.** Put `{{name}}` anywhere in the command. Each marker gets a source:

```
-w name=FILE            wordlist file
-l name=a,b,c           inline list
-r name=LO-HI[/STEP]    numeric range (inclusive)
-b name=CHARSET:LEN     charset brute force (cartesian)
```

**Modes.** `--mode product` (default) runs every combination (Burp's
*clusterbomb*); `--mode zip` walks markers in lockstep (*pitchfork*).

**Transforms.** Append `::t1,t2` to a source to mangle each payload:

```bash
cmdfuzz -l id=1,2,3::urlencode,upper ...        # built-ins, chained
cmdfuzz -l id=1,2,3::sqli --transform-file mymods.py ...   # your own
```

A transform file is just:

```python
# mymods.py
TRANSFORMS = {"sqli": lambda s: f"' OR {s}=1-- -"}
```

**Filters** (match `m*` / hide `f*`):

```
--mc/--fc  exit code      e.g. --fc 1
--ms/--fs  stdout bytes   e.g. --ms '>200'  --fs 42
--mr/--fr  regex (stdout+stderr, multiline)   e.g. --mr '^200$'
--mt/--ft  duration sec   e.g. --mt '>5'     (time-based detection)
```

**Everything else:** `-t` threads, `--rate`/`--delay` throttling, `--timeout`
per command, `-o results.jsonl`, `--resume` to continue an interrupted run,
`-x` stop on first hit, and `--dry-run` to print commands without running them.

---

## Examples

```bash
# user/password spray in lockstep, stop on the first that logs in
cmdfuzz -w u=users.txt -w p=passwords.txt --mode zip -x --fc 1 \
  'sshpass -p {{p}} ssh -o StrictHostKeyChecking=no {{u}}@10.0.0.5 id'

# numeric IDOR sweep, hide the 42-byte "not found", save + be resumable
cmdfuzz -r id=1-5000 --fs 42 -t 20 -o ids.jsonl --resume ids.jsonl \
  'curl -s https://target/api/user/{{id}}'

# time-based blind SQLi: flag payloads that take >5s
cmdfuzz -w p=sqli-time.txt --raw --mt '>5' --timeout 15 \
  'curl -s -o /dev/null "https://target/item?id=1{{p}}"'

# always sanity-check a long command first
cmdfuzz -r id=1-3 --dry-run 'curl -s https://target/api/user/{{id}}'
#   curl -s https://target/api/user/1
#   curl -s https://target/api/user/2
#   curl -s https://target/api/user/3
```

More in [`examples/recipes.md`](examples/recipes.md). Sample wordlists and a
transform plugin are under [`examples/`](examples/).

---

## Quoting: `--raw` vs default

By default each payload is `shlex.quote`d so odd characters can't break your
command. For injection payloads (quotes, spaces, SQL) that you *want* inserted
verbatim, pass `--raw`. Pair `--raw` with `--dry-run` to see exactly what runs.

---

## Repository layout

```
cmdfuzz/
├── cmdfuzz/
│   ├── cli.py          # argument parsing + wiring
│   ├── sources.py      # wordlist / list / range / brute parsing
│   ├── transforms.py   # built-in encoders + user-plugin loader
│   ├── engine.py       # marker expansion, threaded execution, rate limit
│   ├── filters.py      # match/hide on code · size · regex · time
│   └── output.py       # colored table + JSONL
├── examples/           # recipes, wordlists, a transform plugin
├── tests/              # 31 unit + end-to-end tests (stdlib unittest)
└── pyproject.toml
```

## Tests

```bash
python3 -m unittest discover -s tests -v     # 31 tests, no deps
```

CI runs the suite on Python 3.10–3.13 and executes a real fuzz run against a
throwaway local HTTP server on every push.

## License

[MIT](LICENSE) © jyothendra-offsec
