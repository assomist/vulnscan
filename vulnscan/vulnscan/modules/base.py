import time
import requests
from abc import ABC, abstractmethod
from urllib.parse import urlencode
from ..models import ScanConfig, Form, Vulnerability

class BaseScanner(ABC):
    def __init__(self, config: ScanConfig):
        self.config = config
        self.sess = requests.Session()
        self.sess.headers.update({
            'User-Agent': config.user_agent,
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
        })
        self.sess.headers.update(config.headers_dict)
        self.sess.cookies.update(config.cookies)

    @abstractmethod
    def scan(self, urls: list[str], forms: list[Form]) -> list[Vulnerability]:
        pass

    def get(self, url: str, **kwargs) -> requests.Response | None:
        try:
            r = self.sess.get(url, timeout=self.config.timeout, allow_redirects=self.config.follow_redirects, **kwargs)
            time.sleep(self.config.delay)
            return r
        except:
            return None

    def post(self, url: str, data, content_type: str = None) -> requests.Response | None:
        try:
            headers = {}
            if content_type:
                headers['Content-Type'] = content_type
            
            if isinstance(data, str):
                r = self.sess.post(url, data=data, headers=headers, timeout=self.config.timeout)
            else:
                r = self.sess.post(url, data=data, headers=headers, timeout=self.config.timeout)
            time.sleep(self.config.delay)
            return r
        except:
            return None

    def log(self, msg: str, level: str = "info"):
        if self.config.verbose:
            icons = {"info": "*", "warn": "!", "vuln": "!!", "ok": "+"}
            print(f"  [{icons.get(level, '*')}] {msg}")
