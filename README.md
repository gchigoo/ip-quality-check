# ip-quality-check

[中文说明](README.zh-CN.md)

A self-contained Bash script that inspects the **current public IPv4 exit** of the machine it runs on. It answers:

- What is the public IP, ASN, prefix, organization, and country?
- Do independent sources flag hosting, proxy, VPN, Tor, or other risk?
- Is the address on common DNSBLs, and does it have a PTR?
- Can it speak SMTP on port 25?
- Do Netflix, YouTube, ChatGPT, Gemini, Grok, and Claude accept this exit for an anonymous visit?

It talks to public data sources and official service entry points directly. It does **not** call `check.place`, IPQuality aggregation APIs, or any third-party “unlock API”.

## One-liner (VPS)

Requires `bash`, `curl`, `jq`, and `dig`. On a typical Ubuntu/Debian VPS:

```bash
curl -fsSL https://raw.githubusercontent.com/gchigoo/ip-quality-check/main/ip-quality.sh | bash
```

JSON only on stdout:

```bash
curl -fsSL https://raw.githubusercontent.com/gchigoo/ip-quality-check/main/ip-quality.sh | bash -s -- --json
```

If GitHub raw is slow, jsDelivr:

```bash
curl -fsSL https://cdn.jsdelivr.net/gh/gchigoo/ip-quality-check@main/ip-quality.sh | bash
```

Process substitution (script is not attached to stdin, so flags are a bit nicer):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/gchigoo/ip-quality-check/main/ip-quality.sh) --no-color
```

Read the script before piping it to a shell. The remote run creates only a temporary directory and deletes it on exit. It does not install packages or leave files on the VPS.

## Local run

```bash
git clone https://github.com/gchigoo/ip-quality-check.git
cd ip-quality-check
bash ip-quality.sh
bash ip-quality.sh --full-ip
bash ip-quality.sh -x socks5h://127.0.0.1:1080
bash ip-quality.sh --json
bash ip-quality.sh --no-color
bash ip-quality.sh --no-neighbors
bash ip-quality.sh --help
```

## Dependencies

| Command | Required | Notes |
|---|---|---|
| `bash` | yes | 3.2+ compatible syntax |
| `curl` | yes | HTTP collection |
| `jq` | yes | JSON parse / render |
| `dig` | yes | Team Cymru, PTR, DNSBL |
| `link` | yes | POSIX hardlink utility (coreutils / macOS base) |
| `timeout` / `gtimeout` | optional | SMTP/25 probe is skipped if missing |

On Debian/Ubuntu: `sudo apt-get install -y curl jq dnsutils`.

## What the report contains

1. **Network / ownership** — IPv4, IPv6 (or unavailable), ASN, prefix, organization (case-insensitive agreement), country, and whether sources agree. Text reports mask IPs/prefixes by default for safer screenshots; pass `-f` / `--full-ip` to print full addresses (`--json` always keeps unmasked data). Pass `-x` / `--proxy URL` (`http`, `https`, `socks4`, `socks4a`, `socks5`, `socks5h`) to inspect a proxy exit.
2. **Risk attributes** — hosting, proxy, VPN, Tor, compromised, anonymous, proxycheck score, official Tor exit list.
3. **PTR and DNSBL** — forward-confirmed PTR when possible; eight DNSBL datasets (Spamhaus SBL/CSS/XBL via ZEN, GBUdb Truncate, Mailspike, SpamCop, PSBL, blocklist.de). Unknown lists are not treated as clean.
4. **Mail** — one safe handshake to `smtp.freesmtpservers.com:25` (banner / EHLO / QUIT only, default 7s timeout via `SMTP_TIMEOUT`, automatically skipped in `--proxy` mode). No mail is sent.
5. **Streaming** — Netflix (anonymous flow, full catalog vs originals-only, detected region) and YouTube (watch playability with anti-bot `LOGIN_REQUIRED` preserved as `reachable_only`, detected region including `CN`, and Premium availability).
6. **AI** — ChatGPT, Gemini, Grok, Claude. Status is `normal_flow`, `region_blocked`, `risk_blocked`, `reachable_only`, or `failed`.
7. **Subnet neighbors (`/24`)** — scans the already-downloaded official Tor exit list across the entire `/24` (excluding self) and samples 12 neighbors in the same `/24` (4 adjacent `±1/±2` + 8 stratified across `/24`, configurable via `NEIGHBOR_SAMPLE_SIZE`, or skip with `--no-neighbors`) against healthy DNSBL zones. Reports `clean`, `noisy`, `bad`, `unknown`, or `skipped` without changing your own IP's summary grade.
8. **Summary** — good / average / poor, with reasons and limitations (including bad/noisy neighbor advisories). Hosting-only and blocked SMTP do not by themselves make the grade poor.

Anonymous checks only tell you whether the official entry accepted this IP and region. They do **not** prove login, playback catalog, registration, payment, or model chat.

## JSON

`--json` prints one compact object to stdout. Diagnostics go to stderr. Top-level keys:

`meta`, `network`, `sources`, `reputation`, `dnsbl`, `mail`, `streaming`, `ai`, `neighbors`, `summary`

## Safety

- No cookies, accounts, API keys, or SSH keys are read.
- No `MAIL FROM` / `RCPT TO` / `DATA`.
- Every `curl` and `dig` call has timeouts; the whole run also has a 90s deadline (`RUN_MAX_SECONDS`, `0` disables).
- HTTP bodies are size-capped. Third-party text is not dumped raw into the terminal.
- The script is an independent implementation. It is not affiliated with [xykt/IPQuality](https://github.com/xykt/IPQuality).

## Tests

```bash
bash tests/run-fixture-tests.sh
```

Needs `jq` locally. The suite is fixture-based and does not require a public IP.

## License

[MIT](LICENSE)
