#!/usr/bin/env python3
import sys
import argparse
from vulnscan import VulnScanner
from vulnscan.models import ScanConfig

BANNER = """
 __   __  __   __  ___      __    _  _______  _______  _______  __    _ 
|  | |  ||  | |  ||   |    |  |  | ||       ||       ||   _   ||  |  | |
|  |_|  ||  | |  ||   |    |   |_| ||  _____||       ||  |_|  ||   |_| |
|       ||  |_|  ||   |    |       || |_____ |       ||       ||       |
|       ||       ||   |___ |  _    ||_____  ||      _||       ||  _    |
 |     | |       ||       || | |   | _____| ||     |_ |   _   || | |   |
  |___|  |_______||_______||_|  |__||_______||_______||__| |__||_|  |__|
      v3.0 by d4rp - 12 MODULES - SQLi/XSS/XXE/LFI/SSTI/SSRF/CMDi
"""

def main():
    parser = argparse.ArgumentParser(description='VulnScan v3.0 - Hardcore Web Vulnerability Scanner')
    parser.add_argument('target', help='Target URL')
    parser.add_argument('-o', '--output', default='vulnscan_report.html')
    parser.add_argument('-j', '--json')
    parser.add_argument('-q', '--quiet', action='store_true')
    parser.add_argument('--no-crawl', action='store_true')
    parser.add_argument('--aggressive', action='store_true')
    parser.add_argument('--depth', type=int, default=3)
    parser.add_argument('--max-urls', type=int, default=100)
    parser.add_argument('--timeout', type=int, default=15)
    parser.add_argument('--delay', type=float, default=0.05)
    parser.add_argument('--no-sqli', action='store_true')
    parser.add_argument('--no-xss', action='store_true')
    parser.add_argument('--no-xxe', action='store_true')
    parser.add_argument('--no-lfi', action='store_true')
    parser.add_argument('--no-ssti', action='store_true')
    parser.add_argument('--no-redirect', action='store_true')
    parser.add_argument('--no-auth', action='store_true')
    parser.add_argument('--no-headers', action='store_true')
    parser.add_argument('--no-idor', action='store_true')
    parser.add_argument('--no-info', action='store_true')
    parser.add_argument('--no-ssrf', action='store_true')
    parser.add_argument('--no-cmdi', action='store_true')

    args = parser.parse_args()

    if not args.quiet:
        print(BANNER)

    config = ScanConfig(
        sqli=not args.no_sqli,
        xss=not args.no_xss,
        xxe=not args.no_xxe,
        lfi=not args.no_lfi,
        ssti=not args.no_ssti,
        open_redirect=not args.no_redirect,
        auth=not args.no_auth,
        headers=not args.no_headers,
        idor=not args.no_idor,
        info=not args.no_info,
        ssrf=not args.no_ssrf,
        cmdi=not args.no_cmdi,
        max_depth=args.depth,
        max_urls=args.max_urls,
        timeout=args.timeout,
        delay=args.delay,
        verbose=not args.quiet,
        aggressive=args.aggressive,
    )

    print(f"[*] Target: {args.target}")
    print(f"[*] Mode: {'AGGRESSIVE!' if args.aggressive else 'Normal'}")
    modules = []
    if config.sqli: modules.append("SQLi")
    if config.xss: modules.append("XSS")
    if config.xxe: modules.append("XXE")
    if config.lfi: modules.append("LFI")
    if config.ssti: modules.append("SSTI")
    if config.ssrf: modules.append("SSRF")
    if config.cmdi: modules.append("CMDi")
    if config.auth: modules.append("Auth")
    if config.headers: modules.append("Headers")
    if config.idor: modules.append("IDOR")
    if config.info: modules.append("Info")
    print(f"[*] Modules ({len(modules)}): {', '.join(modules)}")
    print()

    try:
        scanner = VulnScanner(target=args.target, config=config)
        results = scanner.run(crawl=not args.no_crawl)

        print()
        print("=" * 60)
        print("SCAN COMPLETE")
        print("=" * 60)
        print(f"[*] URLs: {len(results.urls)} | Forms: {len(results.forms)} | Time: {results.duration:.1f}s")
        print()
        
        s = results.stats
        print(f"[*] Vulnerabilities: {s['total']}")
        if s['critical']:
            print(f"    [!!] Critical: {s['critical']}")
        if s['high']:
            print(f"    [!] High: {s['high']}")
        if s['medium']:
            print(f"    [~] Medium: {s['medium']}")
        if s['low']:
            print(f"    [-] Low: {s['low']}")
        print()

        scanner.report(args.output)
        print(f"[+] Report: {args.output}")

        if args.json:
            with open(args.json, 'w', encoding='utf-8') as f:
                f.write(results.to_json())
            print(f"[+] JSON: {args.json}")

        sys.exit(2 if s['critical'] else 1 if s['high'] else 0)

    except KeyboardInterrupt:
        print("\n[!] Interrupted")
        sys.exit(130)
    except Exception as e:
        print(f"[!] Error: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()
