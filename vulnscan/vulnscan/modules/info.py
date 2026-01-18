import re
from urllib.parse import urlparse, urljoin
from .base import BaseScanner
from ..models import Vulnerability, Severity, VulnType, Form

class InfoScanner(BaseScanner):
    
    ERROR_PATTERNS = [
        (r'Parse error:.*?in\s+(/[^\s]+\.php)', 'PHP Parse Error', Severity.MEDIUM),
        (r'Fatal error:.*?in\s+(/[^\s]+\.php)', 'PHP Fatal Error', Severity.MEDIUM),
        (r'Warning:.*?in\s+(/[^\s]+\.php)', 'PHP Warning', Severity.LOW),
        (r'Notice:.*?in\s+(/[^\s]+\.php)', 'PHP Notice', Severity.LOW),
        (r'Stack trace:', 'Stack Trace Exposed', Severity.MEDIUM),
        (r'Traceback \(most recent call last\)', 'Python Traceback', Severity.MEDIUM),
        (r'at\s+[\w\.]+\([\w]+\.java:\d+\)', 'Java Stack Trace', Severity.MEDIUM),
        (r'Exception in thread', 'Java Exception', Severity.MEDIUM),
        (r'Microsoft OLE DB', 'OLEDB Error', Severity.MEDIUM),
        (r'\.NET Framework', '.NET Error', Severity.MEDIUM),
        (r'\[ASP\.NET\]', 'ASP.NET Error', Severity.MEDIUM),
        (r'Server Error in', 'IIS Server Error', Severity.MEDIUM),
        (r'Laravel.*?Exception', 'Laravel Exception', Severity.MEDIUM),
        (r'Symfony.*?Exception', 'Symfony Exception', Severity.MEDIUM),
        (r'Django.*?Error', 'Django Error', Severity.MEDIUM),
        (r'Rails.*?Error', 'Rails Error', Severity.MEDIUM),
        (r'NODE_ENV', 'Node Environment', Severity.LOW),
        (r'DEBUG\s*=\s*True', 'Debug Mode Enabled', Severity.HIGH),
        (r'DOCUMENT_ROOT', 'Document Root Exposed', Severity.MEDIUM),
    ]
    
    PATH_PATTERNS = [
        (r'(/var/www/[^\s<>"\']+)', 'Server Path'),
        (r'(/home/[^\s<>"\']+)', 'Home Directory'),
        (r'(/usr/[^\s<>"\']+)', 'System Path'),
        (r'(C:\\[^\s<>"\']+)', 'Windows Path'),
        (r'(/opt/[^\s<>"\']+)', 'Opt Path'),
        (r'(/srv/[^\s<>"\']+)', 'Srv Path'),
    ]
    
    VERSION_PATTERNS = [
        (r'PHP[/\s]*([\d\.]+)', 'PHP'),
        (r'Apache[/\s]*([\d\.]+)', 'Apache'),
        (r'nginx[/\s]*([\d\.]+)', 'nginx'),
        (r'MySQL[/\s]*([\d\.]+)', 'MySQL'),
        (r'WordPress[/\s]*([\d\.]+)', 'WordPress'),
        (r'jQuery[/\s]*v?([\d\.]+)', 'jQuery'),
        (r'Bootstrap[/\s]*v?([\d\.]+)', 'Bootstrap'),
        (r'Laravel[/\s]*([\d\.]+)', 'Laravel'),
        (r'Django[/\s]*([\d\.]+)', 'Django'),
        (r'Express[/\s]*([\d\.]+)', 'Express'),
        (r'ASP\.NET[/\s]*([\d\.]+)', 'ASP.NET'),
    ]
    
    DEBUG_ENDPOINTS = [
        '/debug', '/debug/', '/debug.php', '/_debug',
        '/profiler', '/_profiler', '/phpinfo', '/phpinfo.php',
        '/info.php', '/test.php', '/debug/default/view',
        '/__debug__', '/api/debug', '/admin/debug',
        '/elmah.axd', '/trace.axd', '/errorlog.txt',
        '/.well-known/security.txt',
    ]

    def scan(self, urls: list[str], forms: list[Form]) -> list[Vulnerability]:
        vulns = []
        
        for url in urls:
            r = self.get(url)
            if r:
                vulns.extend(self._check_errors(url, r.text))
                vulns.extend(self._check_paths(url, r.text))
                vulns.extend(self._check_versions(url, r.text))
                vulns.extend(self._check_comments(url, r.text))
        
        if urls:
            base = urlparse(urls[0])
            base_url = f"{base.scheme}://{base.netloc}"
            vulns.extend(self._check_debug_endpoints(base_url))
        
        return vulns

    def _check_errors(self, url: str, text: str) -> list[Vulnerability]:
        vulns = []
        
        for pattern, name, severity in self.ERROR_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                vulns.append(Vulnerability(
                    vuln_type=VulnType.INFO_DISCLOSURE,
                    severity=severity,
                    url=url,
                    param=None,
                    payload=None,
                    evidence=f"{name}: {str(matches[0])[:200]}",
                    description=f"Error message exposed: {name}",
                    impact="Reveals internal paths, technology stack, code structure. Aids further attacks.",
                    remediation="Disable verbose errors in production. Log errors server-side only. Use custom error pages.",
                    exploit=f"# Error disclosed:\n{name}\n\n# Use this info to:\n# 1. Identify technology for targeted exploits\n# 2. Map internal file structure\n# 3. Find code vulnerabilities",
                    cvss=4.3 if severity == Severity.MEDIUM else 2.1,
                    confidence=0.9,
                ))
                self.log(f"Error: {name}", "warn")
        
        return vulns

    def _check_paths(self, url: str, text: str) -> list[Vulnerability]:
        vulns = []
        found_paths = set()
        
        for pattern, name in self.PATH_PATTERNS:
            matches = re.findall(pattern, text)
            for match in matches:
                if match not in found_paths and len(match) > 5:
                    found_paths.add(match)
        
        if found_paths:
            vulns.append(Vulnerability(
                vuln_type=VulnType.INFO_DISCLOSURE,
                severity=Severity.MEDIUM,
                url=url,
                param=None,
                payload=None,
                evidence="Paths found:\n" + "\n".join(list(found_paths)[:10]),
                description="Internal server paths exposed",
                impact="Reveals server structure. Useful for LFI/path traversal attacks.",
                remediation="Never expose internal paths. Use relative paths. Filter error output.",
                exploit="# Use exposed paths for:\n# - LFI: " + (list(found_paths)[0] if found_paths else "/etc/passwd"),
                cvss=4.3,
                confidence=0.85,
            ))
            self.log(f"Paths exposed: {len(found_paths)}", "warn")
        
        return vulns

    def _check_versions(self, url: str, text: str) -> list[Vulnerability]:
        vulns = []
        found_versions = []
        
        for pattern, name in self.VERSION_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                found_versions.append(f"{name}: {matches[0]}")
        
        if found_versions:
            vulns.append(Vulnerability(
                vuln_type=VulnType.INFO_DISCLOSURE,
                severity=Severity.LOW,
                url=url,
                param=None,
                payload=None,
                evidence="Versions:\n" + "\n".join(found_versions),
                description="Software versions disclosed",
                impact="Attacker can search for known CVEs for these specific versions.",
                remediation="Remove version info from responses. Update software regularly.",
                exploit="# Search for vulnerabilities:\n" + "\n".join([f"searchsploit {v.split(':')[0]}" for v in found_versions[:5]]),
                cvss=2.1,
                confidence=0.9,
            ))
            self.log(f"Versions found: {len(found_versions)}", "warn")
        
        return vulns

    def _check_comments(self, url: str, text: str) -> list[Vulnerability]:
        vulns = []
        
        html_comments = re.findall(r'<!--(.*?)-->', text, re.DOTALL)
        
        sensitive_keywords = ['password', 'secret', 'api_key', 'token', 'admin', 'todo', 
                            'fixme', 'hack', 'bug', 'debug', 'test', 'temp', 'credential']
        
        sensitive_comments = []
        for comment in html_comments:
            comment_lower = comment.lower()
            if any(kw in comment_lower for kw in sensitive_keywords):
                sensitive_comments.append(comment.strip()[:200])
        
        if sensitive_comments:
            vulns.append(Vulnerability(
                vuln_type=VulnType.INFO_DISCLOSURE,
                severity=Severity.LOW,
                url=url,
                param=None,
                payload=None,
                evidence="Sensitive comments:\n" + "\n---\n".join(sensitive_comments[:5]),
                description="Sensitive information in HTML comments",
                impact="May reveal credentials, TODOs, debug info, internal notes.",
                remediation="Remove comments in production. Use build process to strip comments.",
                exploit="# Found in source:\n" + sensitive_comments[0] if sensitive_comments else "",
                cvss=3.1,
                confidence=0.7,
            ))
            self.log(f"Sensitive comments: {len(sensitive_comments)}", "warn")
        
        return vulns

    def _check_debug_endpoints(self, base_url: str) -> list[Vulnerability]:
        vulns = []
        
        self.log(f"Debug endpoints: {base_url}...")
        
        for endpoint in self.DEBUG_ENDPOINTS:
            url = base_url + endpoint
            r = self.get(url)
            
            if r and r.status_code == 200:
                is_debug = any(x in r.text.lower() for x in 
                              ['phpinfo', 'debug', 'profiler', 'stack trace', 
                               'environment', 'configuration', 'var_dump'])
                
                if is_debug or len(r.text) > 1000:
                    vulns.append(Vulnerability(
                        vuln_type=VulnType.INFO_DISCLOSURE,
                        severity=Severity.HIGH,
                        url=url,
                        param=None,
                        payload=None,
                        evidence=f"Debug endpoint accessible: {endpoint}\nResponse length: {len(r.text)}",
                        description=f"Debug/info endpoint exposed: {endpoint}",
                        impact="Exposes configuration, environment variables, potentially credentials.",
                        remediation="Remove debug endpoints in production. Restrict access by IP.",
                        exploit=f"curl {url}",
                        cvss=7.5,
                        confidence=0.85,
                    ))
                    self.log(f"Debug endpoint: {endpoint}", "vuln")
        
        return vulns
