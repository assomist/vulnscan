import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from .base import BaseScanner
from ..models import Vulnerability, Severity, VulnType, Form

class IDORScanner(BaseScanner):
    
    ID_PARAMS = [
        'id', 'uid', 'user_id', 'userid', 'account', 'account_id',
        'profile', 'profile_id', 'doc', 'doc_id', 'document', 'document_id',
        'order', 'order_id', 'invoice', 'invoice_id', 'file', 'file_id',
        'report', 'report_id', 'item', 'item_id', 'product', 'product_id',
        'msg', 'message', 'message_id', 'post', 'post_id', 'comment_id',
        'no', 'num', 'number', 'ref', 'reference', 'ticket', 'ticket_id',
    ]

    def scan(self, urls: list[str], forms: list[Form]) -> list[Vulnerability]:
        vulns = []
        
        for url in urls:
            vulns.extend(self._check_url(url))
        
        for form in forms:
            vulns.extend(self._check_form(form))
        
        return vulns

    def _check_url(self, url: str) -> list[Vulnerability]:
        vulns = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        for param, values in params.items():
            if not values:
                continue
            
            value = values[0]
            param_lower = param.lower()
            
            is_id_param = any(p in param_lower for p in self.ID_PARAMS)
            is_numeric = value.isdigit()
            looks_like_id = is_numeric or re.match(r'^[a-f0-9]{8,}$', value.lower())
            
            if is_id_param or looks_like_id:
                r_orig = self.get(url)
                if not r_orig:
                    continue
                
                test_values = self._generate_test_ids(value)
                
                for test_val in test_values:
                    test_url = self._inject(url, param, test_val)
                    r_test = self.get(test_url)
                    
                    if r_test and r_test.status_code == 200:
                        if len(r_test.text) > 100 and r_test.text != r_orig.text:
                            diff_ratio = self._similarity(r_orig.text, r_test.text)
                            
                            if diff_ratio < 0.9:
                                vulns.append(Vulnerability(
                                    vuln_type=VulnType.IDOR,
                                    severity=Severity.HIGH,
                                    url=url,
                                    param=param,
                                    payload=f"{value} -> {test_val}",
                                    evidence=f"Different response for ID {test_val}\nOriginal length: {len(r_orig.text)}\nTest length: {len(r_test.text)}\nSimilarity: {diff_ratio:.0%}",
                                    description=f"Potential IDOR in parameter '{param}' - different data returned for different IDs",
                                    impact="Access other users' data. Information disclosure. Privacy violation. Data theft.",
                                    remediation="Implement proper authorization checks. Verify user owns requested resource. Use indirect references.",
                                    exploit=self._exploit_idor(url, param, value),
                                    cvss=7.5,
                                    confidence=0.7,
                                ))
                                self.log(f"Potential IDOR: {param}", "warn")
                                break
        
        path_vulns = self._check_path_idor(url)
        vulns.extend(path_vulns)
        
        return vulns

    def _check_path_idor(self, url: str) -> list[Vulnerability]:
        vulns = []
        parsed = urlparse(url)
        path = parsed.path
        
        id_match = re.search(r'/(\d+)(?:/|$)', path)
        if id_match:
            orig_id = id_match.group(1)
            
            for test_id in self._generate_test_ids(orig_id):
                test_path = path.replace(f'/{orig_id}', f'/{test_id}')
                test_url = urlunparse((parsed.scheme, parsed.netloc, test_path, '', parsed.query, ''))
                
                r = self.get(test_url)
                if r and r.status_code == 200:
                    vulns.append(Vulnerability(
                        vuln_type=VulnType.IDOR,
                        severity=Severity.HIGH,
                        url=url,
                        param=f"path ID: {orig_id}",
                        payload=f"{orig_id} -> {test_id}",
                        evidence=f"Path-based IDOR: /{orig_id} -> /{test_id} returns HTTP 200",
                        description="Path-based IDOR - resource IDs in URL path are enumerable",
                        impact="Enumerate and access all resources by ID.",
                        remediation="Check authorization for each request. Use UUIDs instead of sequential IDs.",
                        exploit=self._exploit_path_idor(url, orig_id),
                        cvss=7.5,
                        confidence=0.7,
                    ))
                    self.log(f"Path IDOR: /{orig_id}", "warn")
                    break
        
        return vulns

    def _check_form(self, form: Form) -> list[Vulnerability]:
        vulns = []
        
        for field in form.fields:
            if field.field_type == 'hidden':
                name_lower = field.name.lower()
                
                if any(p in name_lower for p in self.ID_PARAMS):
                    vulns.append(Vulnerability(
                        vuln_type=VulnType.IDOR,
                        severity=Severity.MEDIUM,
                        url=form.action,
                        param=field.name,
                        payload=f"Hidden field: {field.value}",
                        evidence=f"Hidden ID field: {field.name}={field.value}",
                        description=f"Hidden field '{field.name}' may be vulnerable to IDOR by modifying the value",
                        impact="Modify hidden ID to access/modify other users' resources.",
                        remediation="Never trust client-side data. Validate authorization server-side.",
                        exploit=self._exploit_hidden_idor(form, field.name, field.value),
                        cvss=6.5,
                        confidence=0.6,
                    ))
                    self.log(f"Hidden ID field: {field.name}", "warn")
        
        return vulns

    def _generate_test_ids(self, orig_id: str) -> list[str]:
        test_ids = []
        
        if orig_id.isdigit():
            num = int(orig_id)
            test_ids.extend([
                str(num - 1),
                str(num + 1),
                str(num - 10),
                str(num + 10),
                '1',
                '0',
                str(num * 2),
            ])
        else:
            test_ids.extend([
                orig_id[:-1] + chr(ord(orig_id[-1]) + 1) if orig_id else '',
                orig_id[:-1] + chr(ord(orig_id[-1]) - 1) if orig_id else '',
            ])
        
        return [t for t in test_ids if t and t != orig_id]

    def _similarity(self, s1: str, s2: str) -> float:
        if not s1 or not s2:
            return 0.0
        shorter, longer = (s1, s2) if len(s1) < len(s2) else (s2, s1)
        
        if len(longer) == 0:
            return 1.0
        
        return (len(longer) - abs(len(s1) - len(s2))) / len(longer)

    def _inject(self, url: str, param: str, value: str) -> str:
        p = urlparse(url)
        params = parse_qs(p.query, keep_blank_values=True)
        params[param] = [value]
        return urlunparse((p.scheme, p.netloc, p.path, '', urlencode(params, doseq=True), ''))

    def _exploit_idor(self, url: str, param: str, orig_id: str) -> str:
        return f"""# IDOR Exploitation - Parameter: {param}
# Vulnerable URL: {url}
# Original ID: {orig_id}

# ===== 1. MANUAL ENUMERATION =====
curl.exe "{self._inject(url, param, '1')}"
curl.exe "{self._inject(url, param, str(int(orig_id)-1) if orig_id.isdigit() else '1')}"
curl.exe "{self._inject(url, param, str(int(orig_id)+1) if orig_id.isdigit() else '2')}"

# ===== 2. BASH ENUMERATION LOOP =====
for i in $(seq 1 100); do
    echo "Testing ID: $i"
    curl.exe -s "{self._inject(url, param, '$i')}" | head -5
done

# ===== 3. WITH FFUF =====
seq 1 1000 > ids.txt
ffuf -u "{url.replace(f'{param}={orig_id}', f'{param}=FUZZ')}" -w ids.txt -mc 200 -ac

# ===== 4. PYTHON SCRIPT =====
import requests
for i in range(1, 101):
    r = requests.get("{self._inject(url, param, '')}" + str(i))
    if r.status_code == 200 and len(r.text) > 100:
        print(f"ID {{i}}: {{len(r.text)}} bytes")

# ===== 5. BURP INTRUDER =====
# 1. Send request to Intruder
# 2. Set payload position on {param} value  
# 3. Use Numbers payload: 1-1000
# 4. Sort by response length
"""

    def _exploit_path_idor(self, url: str, orig_id: str) -> str:
        return f"""# Path-based IDOR
# Vulnerable URL: {url}
# Original ID: {orig_id}

# ===== 1. MANUAL ENUMERATION =====
curl.exe "{url.replace(f'/{orig_id}', '/1')}"
curl.exe "{url.replace(f'/{orig_id}', f'/{int(orig_id)-1}' if orig_id.isdigit() else '/1')}"
curl.exe "{url.replace(f'/{orig_id}', f'/{int(orig_id)+1}' if orig_id.isdigit() else '/2')}"

# ===== 2. BASH LOOP =====
for i in $(seq 1 100); do
    resp=$(curl.exe -s -o /dev/null -w "%{{http_code}}:%{{size_download}}" "{url.replace(f'/{orig_id}', '/$i')}")
    echo "ID $i: $resp"
done

# ===== 3. FFUF =====
ffuf -u "{url.replace(f'/{orig_id}', '/FUZZ')}" -w <(seq 1 1000) -mc 200 -ac
"""

    def _exploit_hidden_idor(self, form: Form, field: str, value: str) -> str:
        method = form.method.upper()
        return f"""# Hidden Field IDOR
# URL: {form.action}
# Method: {method}
# Hidden field: {field}={value}

# ===== 1. MANUAL CURL =====
curl.exe -X {method} "{form.action}" -d "{field}=1"
curl.exe -X {method} "{form.action}" -d "{field}={int(value)-1 if value.isdigit() else 1}"
curl.exe -X {method} "{form.action}" -d "{field}={int(value)+1 if value.isdigit() else 2}"

# ===== 2. ENUMERATION LOOP =====
for i in $(seq 1 100); do
    curl.exe -s -X {method} "{form.action}" -d "{field}=$i" | head -5
done

# ===== 3. BURP SUITE =====
# Intercept request, modify {field} value
"""
