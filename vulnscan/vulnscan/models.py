from dataclasses import dataclass, field
from typing import Optional
from enum import Enum
import json

class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class VulnType(Enum):
    SQLI = "SQL Injection"
    SQLI_ERROR = "Error-based SQLi"
    SQLI_BLIND = "Blind SQLi"
    SQLI_TIME = "Time-based SQLi"
    SQLI_UNION = "UNION SQLi"
    XSS = "Cross-Site Scripting"
    XSS_REFLECTED = "Reflected XSS"
    XSS_STORED = "Stored XSS"
    XSS_DOM = "DOM XSS"
    XXE = "XML External Entity"
    XXE_FILE = "XXE File Read"
    XXE_SSRF = "XXE SSRF"
    XXE_BLIND = "Blind XXE"
    SSTI = "Server-Side Template Injection"
    LFI = "Local File Inclusion"
    RCE = "Remote Code Execution"
    OPEN_REDIRECT = "Open Redirect"
    CSRF = "CSRF"
    IDOR = "Insecure Direct Object Reference"
    INFO_DISCLOSURE = "Information Disclosure"
    AUTH_BYPASS = "Authentication Bypass"
    WEAK_AUTH = "Weak Authentication"
    MISSING_HEADER = "Missing Security Header"
    CORS = "CORS Misconfiguration"
    COOKIE = "Insecure Cookie"

@dataclass
class ScanConfig:
    sqli: bool = True
    xss: bool = True
    xxe: bool = True
    lfi: bool = True
    ssti: bool = True
    open_redirect: bool = True
    auth: bool = True
    headers: bool = True
    idor: bool = True
    info: bool = True
    ssrf: bool = True
    cmdi: bool = True
    max_depth: int = 3
    max_urls: int = 100
    timeout: int = 15
    delay: float = 0.05
    threads: int = 5
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    cookies: dict = field(default_factory=dict)
    headers_dict: dict = field(default_factory=dict)
    verbose: bool = True
    aggressive: bool = False
    follow_redirects: bool = True

@dataclass
class FormField:
    name: str
    field_type: str
    value: Optional[str] = None

@dataclass
class Form:
    url: str
    action: str
    method: str
    fields: list[FormField] = field(default_factory=list)

@dataclass
class Vulnerability:
    vuln_type: VulnType
    severity: Severity
    url: str
    param: Optional[str] = None
    payload: Optional[str] = None
    evidence: Optional[str] = None
    description: str = ""
    impact: str = ""
    remediation: str = ""
    exploit: str = ""
    cvss: float = 0.0
    confidence: float = 1.0
    request: str = ""
    response: str = ""

    def to_dict(self) -> dict:
        return {k: v.value if isinstance(v, Enum) else v for k, v in self.__dict__.items()}

@dataclass
class ScanResult:
    target: str
    start_time: float
    config: ScanConfig
    urls: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    vulns: list[Vulnerability] = field(default_factory=list)
    end_time: float = 0
    duration: float = 0
    
    @property
    def stats(self) -> dict:
        return {
            "total": len(self.vulns),
            "critical": len([v for v in self.vulns if v.severity == Severity.CRITICAL]),
            "high": len([v for v in self.vulns if v.severity == Severity.HIGH]),
            "medium": len([v for v in self.vulns if v.severity == Severity.MEDIUM]),
            "low": len([v for v in self.vulns if v.severity == Severity.LOW]),
        }

    def to_json(self) -> str:
        return json.dumps({
            "target": self.target,
            "duration": self.duration,
            "stats": self.stats,
            "vulnerabilities": [v.to_dict() for v in self.vulns]
        }, indent=2, default=str)
