# Recipes

Real tasks where `cmdfuzz` beats hand-editing a long command in a loop. Point
these at systems you are **authorized** to test.

> Tip: add `--dry-run` to any recipe first to print the exact commands that
> would run, without running them.

---

### 1. Vhost / subdomain discovery with a long `curl`

Keep only responses whose status isn't `404` (we print the code and filter it):

```bash
cmdfuzz -w vh=examples/wordlists/subdomains.txt --fr '^404$' -t 40 \
  'curl -s -o /dev/null -w "%{http_code}" -H "Host: {{vh}}.target.com" https://target.com/'
```

### 2. Parameter value sweep against an API

Numeric IDs 1–1000, hide the "not found" body size (say 42 bytes):

```bash
cmdfuzz -r id=1-1000 --fs 42 -t 20 -o ids.jsonl \
  'curl -s https://target.com/api/v1/user/{{id}}'
```

Interrupted? Resume without repeating work:

```bash
cmdfuzz -r id=1-1000 --fs 42 -t 20 -o ids.jsonl --resume ids.jsonl \
  'curl -s https://target.com/api/v1/user/{{id}}'
```

### 3. Credential spray in lockstep (pitchfork)

Equal-length user/password lists, one pair at a time, stop on first success:

```bash
cmdfuzz -w u=users.txt -w p=passwords.txt --mode zip -x --fc 1 \
  'sshpass -p {{p}} ssh -o StrictHostKeyChecking=no -o BatchMode=no {{u}}@10.0.0.5 id'
```

### 4. Extension fuzzing with a custom bypass transform

Use the `double_ext` transform from `transforms_example.py`:

```bash
cmdfuzz -l f='shell.php,cmd.php::double_ext' --raw \
  --transform-file examples/transforms_example.py \
  'curl -s -F "file=@/dev/null;filename={{f}}" https://target/upload'
```

### 5. Time-based blind injection detection

Flag payloads that make the response take longer than 5s:

```bash
cmdfuzz -w p=examples/wordlists/sqli-time.txt --raw --mt '>5' --timeout 15 \
  'curl -s -o /dev/null "https://target/item?id=1{{p}}"'
```

### 6. PIN brute (bounded) with throttling

4-digit PIN, 5 requests/sec to stay polite, match the success string:

```bash
cmdfuzz -b pin=0123456789:4 --rate 5 --mr 'welcome' \
  'curl -s -d "pin={{pin}}" https://target/unlock'
```

### 7. Two markers, full product (clusterbomb)

Every path × extension combination:

```bash
cmdfuzz -w path=dirs.txt -l ext=php,txt,bak --mr '^200$' \
  'curl -s -o /dev/null -w "%{http_code}" https://target/{{path}}.{{ext}}'
```
