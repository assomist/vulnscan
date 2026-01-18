# ⚡ VULNSCAN

```
██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ██║
██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ██║
╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗██║
 ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║███████║╚██████╗██║  ██║██║ ╚████║
  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
```

Offensive web vulnerability scanner. 12 modules. 700+ payloads. Zero bullshit.

---

## Modules

| Module | Target |
|--------|--------|
| `SQLi` | Error / Blind / Time-based / WAF Bypass |
| `XSS` | Reflected / DOM / Context-aware |
| `XXE` | File Read / SSRF / OOB |
| `LFI` | Traversal / PHP Wrappers / Log Poison |
| `SSTI` | Jinja2 / Twig / Freemarker |
| `SSRF` | Cloud Meta / Internal Scan / Gopher |
| `CMDi` | Output / Time-based / Reverse Shell |
| `IDOR` | Sequential / Path / Hidden Fields |
| `Redirect` | Open Redirect / Protocol Tricks |
| `Auth` | Default Creds / Weak Tokens / Admin Panels |
| `Headers` | CORS / CSP / Clickjack / Cookies |
| `Info` | Debug / Backups / Source Maps |

---

## Install

```bash
git clone https://github.com/assomist/vulnscan.git
cd vulnscan
pip install -e .
```

---

## Usage

```bash
vulnscan https://target.com/

vulnscan https://target.com/ --aggressive

vulnscan https://target.com/ -o report.html --json
```

| Flag | Effect |
|------|--------|
| `--aggressive` | Deep scan with time-based & blind techniques |
| `--depth N` | Crawl depth (default: 3) |
| `--timeout N` | Request timeout (default: 10s) |
| `-o FILE` | Output file |
| `--json` | JSON output |
| `--no-sqli` | Disable SQLi module |
| `--no-xss` | Disable XSS module |
| `--no-xxe` | Disable XXE module |
| `--no-lfi` | Disable LFI module |
| `--no-ssrf` | Disable SSRF module |
| `--no-cmdi` | Disable CMDi module |

---

## Output

```
[*] Target: https://target.com/
[*] Mode: AGGRESSIVE
[+] Found 15 URLs, 4 forms

[*] SQLiScanner...
  [!!!] SQLi Error: id
[*] XSSScanner...  
  [!!!] XSS: search
[*] HeadersScanner...
  [!] Missing: CSP

============================================================
SCAN COMPLETE
============================================================
[*] Vulnerabilities: 8
    [!] High: 3
    [~] Medium: 2
    [-] Low: 3
[+] Report: vulnscan_report.html
```

---

## Disclaimer

For authorized testing only.

---

## Links

Website: [lcpnet.fr](https://lcpnet.fr)

Discord: [discord.gg/lcp](https://discord.gg/lcp)

---

## License

MIT
