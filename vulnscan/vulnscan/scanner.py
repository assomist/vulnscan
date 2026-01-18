import time
from .crawler import Crawler
from .modules import (SQLiScanner, XSSScanner, XXEScanner, LFIScanner, 
                      SSTIScanner, RedirectScanner, AuthScanner, 
                      HeadersScanner, IDORScanner, InfoScanner,
                      SSRFScanner, CMDiScanner)
from .report import ReportGenerator
from .utils import normalize_url, is_valid_url
from .models import ScanConfig, ScanResult

class VulnScanner:
    def __init__(self, target: str, config: ScanConfig = None):
        if not is_valid_url(target):
            raise ValueError(f"Invalid URL: {target}")
        self.target = normalize_url(target)
        self.config = config or ScanConfig()
        self.results = None
        self.modules = []
        self._init_modules()

    def _init_modules(self):
        if self.config.sqli:
            self.modules.append(SQLiScanner(self.config))
        if self.config.xss:
            self.modules.append(XSSScanner(self.config))
        if self.config.xxe:
            self.modules.append(XXEScanner(self.config))
        if self.config.lfi:
            self.modules.append(LFIScanner(self.config))
        if self.config.ssti:
            self.modules.append(SSTIScanner(self.config))
        if self.config.open_redirect:
            self.modules.append(RedirectScanner(self.config))
        if self.config.auth:
            self.modules.append(AuthScanner(self.config))
        if self.config.headers:
            self.modules.append(HeadersScanner(self.config))
        if self.config.idor:
            self.modules.append(IDORScanner(self.config))
        if self.config.info:
            self.modules.append(InfoScanner(self.config))
        if getattr(self.config, 'ssrf', True):
            self.modules.append(SSRFScanner(self.config))
        if getattr(self.config, 'cmdi', True):
            self.modules.append(CMDiScanner(self.config))

    def run(self, crawl: bool = True) -> ScanResult:
        start = time.time()
        self.results = ScanResult(target=self.target, start_time=start, config=self.config)

        if crawl:
            self._log(f"Crawling {self.target}...")
            crawler = Crawler(
                self.target,
                max_depth=self.config.max_depth,
                max_urls=self.config.max_urls,
                timeout=self.config.timeout,
                user_agent=self.config.user_agent,
                delay=self.config.delay
            )
            urls, forms = crawler.crawl()
            self.results.urls = urls
            self.results.forms = forms
            self._log(f"Found {len(urls)} URLs, {len(forms)} forms")
        else:
            self.results.urls = [self.target]
            self.results.forms = []

        for module in self.modules:
            name = module.__class__.__name__
            self._log(f"Running {name}...")
            try:
                vulns = module.scan(self.results.urls, self.results.forms)
                self.results.vulns.extend(vulns)
            except Exception as e:
                self._log(f"Error in {name}: {e}", "error")

        self.results.end_time = time.time()
        self.results.duration = self.results.end_time - start
        return self.results

    def report(self, path: str = "vulnscan_report.html") -> str:
        if not self.results:
            raise RuntimeError("Run scan() first")
        return ReportGenerator(self.results).generate(path)

    def _log(self, msg: str, level: str = "info"):
        if self.config.verbose:
            icons = {"info": "*", "error": "!", "ok": "+"}
            print(f"[{icons.get(level, '*')}] {msg}")
