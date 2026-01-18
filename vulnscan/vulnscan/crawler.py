import time
import requests
from collections import deque
from urllib.parse import urljoin
from bs4 import BeautifulSoup
from .models import Form, FormField
from .utils import normalize_url, same_domain, is_static, is_valid_url

class Crawler:
    def __init__(self, base_url: str, max_depth: int = 3, max_urls: int = 100, timeout: int = 10, user_agent: str = "", delay: float = 0.05):
        self.base = base_url
        self.max_depth = max_depth
        self.max_urls = max_urls
        self.timeout = timeout
        self.delay = delay
        self.visited = set()
        self.urls = []
        self.forms = []
        self.sess = requests.Session()
        self.sess.headers['User-Agent'] = user_agent or "Mozilla/5.0"
        self.sess.headers['Accept'] = 'text/html,*/*'

    def crawl(self) -> tuple[list[str], list[Form]]:
        q = deque([(self.base, 0)])
        
        while q and len(self.urls) < self.max_urls:
            url, depth = q.popleft()
            norm = normalize_url(url)
            
            if norm in self.visited or depth > self.max_depth:
                continue
            if not same_domain(url, self.base) or is_static(url):
                continue
            
            self.visited.add(norm)
            
            try:
                r = self.sess.get(url, timeout=self.timeout, allow_redirects=True)
                if 'text/html' not in r.headers.get('Content-Type', '').lower():
                    continue
                
                self.urls.append(url)
                
                soup = BeautifulSoup(r.text, 'html.parser')
                
                for a in soup.find_all('a', href=True):
                    href = a['href']
                    if href.startswith(('javascript:', 'mailto:', 'tel:', '#')):
                        continue
                    abs_url = urljoin(url, href)
                    if is_valid_url(abs_url) and normalize_url(abs_url) not in self.visited:
                        q.append((abs_url, depth + 1))
                
                for form in soup.find_all('form'):
                    action = form.get('action', '')
                    method = form.get('method', 'GET').upper()
                    action_url = urljoin(url, action) if action else url
                    
                    fields = []
                    for inp in form.find_all(['input', 'textarea', 'select']):
                        name = inp.get('name', '')
                        if name:
                            fields.append(FormField(name=name, field_type=inp.get('type', 'text'), value=inp.get('value', '')))
                    
                    self.forms.append(Form(url=url, action=action_url, method=method, fields=fields))
                
                time.sleep(self.delay)
            except:
                pass
        
        return self.urls, self.forms
