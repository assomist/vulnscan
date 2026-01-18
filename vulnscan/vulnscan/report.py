import html
from datetime import datetime
from .models import ScanResult, Severity

class ReportGenerator:
    def __init__(self, results: ScanResult):
        self.r = results

    def generate(self, path: str = "report.html") -> str:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(self._html())
        return path

    def _html(self) -> str:
        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VulnScan Report - {html.escape(self.r.target)}</title>
<style>
* {{
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}}
body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: #0f0f17;
    color: #e4e4e7;
    line-height: 1.6;
    min-height: 100vh;
}}
.container {{
    max-width: 1200px;
    margin: 0 auto;
    padding: 20px;
}}
.header {{
    text-align: center;
    padding: 50px 20px;
    background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
    border-bottom: 1px solid #2d2d44;
    margin-bottom: 30px;
}}
.header h1 {{
    font-size: 2.5rem;
    background: linear-gradient(90deg, #667eea, #764ba2);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
    margin-bottom: 15px;
}}
.target {{
    font-family: 'Courier New', monospace;
    color: #a1a1aa;
    font-size: 1.1rem;
    word-break: break-all;
}}
.meta {{
    margin-top: 15px;
    color: #71717a;
    font-size: 0.9rem;
}}
.stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 15px;
    margin-bottom: 40px;
}}
.stat {{
    background: #1a1a2e;
    border: 1px solid #2d2d44;
    border-radius: 12px;
    padding: 25px 15px;
    text-align: center;
}}
.stat-num {{
    font-size: 2.5rem;
    font-weight: 700;
    line-height: 1;
}}
.stat-label {{
    color: #71717a;
    font-size: 0.75rem;
    text-transform: uppercase;
    letter-spacing: 1px;
    margin-top: 8px;
}}
.stat-total .stat-num {{ color: #667eea; }}
.stat-critical .stat-num {{ color: #ef4444; }}
.stat-high .stat-num {{ color: #f97316; }}
.stat-medium .stat-num {{ color: #eab308; }}
.stat-low .stat-num {{ color: #22c55e; }}
.section-title {{
    font-size: 1.5rem;
    margin-bottom: 20px;
    color: #e4e4e7;
}}
.vuln {{
    background: #1a1a2e;
    border: 1px solid #2d2d44;
    border-radius: 12px;
    margin-bottom: 15px;
    overflow: hidden;
}}
.vuln-header {{
    padding: 18px 20px;
    cursor: pointer;
    display: flex;
    justify-content: space-between;
    align-items: center;
    transition: background 0.2s;
}}
.vuln-header:hover {{
    background: #232340;
}}
.vuln-title {{
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
}}
.badge {{
    padding: 5px 12px;
    border-radius: 20px;
    font-size: 0.7rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}}
.badge-critical {{
    background: rgba(239, 68, 68, 0.15);
    color: #ef4444;
    border: 1px solid #ef4444;
}}
.badge-high {{
    background: rgba(249, 115, 22, 0.15);
    color: #f97316;
    border: 1px solid #f97316;
}}
.badge-medium {{
    background: rgba(234, 179, 8, 0.15);
    color: #eab308;
    border: 1px solid #eab308;
}}
.badge-low {{
    background: rgba(34, 197, 94, 0.15);
    color: #22c55e;
    border: 1px solid #22c55e;
}}
.badge-info {{
    background: rgba(59, 130, 246, 0.15);
    color: #3b82f6;
    border: 1px solid #3b82f6;
}}
.vuln-type {{
    font-weight: 600;
    font-size: 1rem;
    color: #e4e4e7;
}}
.cvss {{
    padding: 4px 10px;
    border-radius: 6px;
    font-size: 0.75rem;
    font-weight: 600;
}}
.cvss-critical {{ background: rgba(239, 68, 68, 0.2); color: #ef4444; }}
.cvss-high {{ background: rgba(249, 115, 22, 0.2); color: #f97316; }}
.cvss-medium {{ background: rgba(234, 179, 8, 0.2); color: #eab308; }}
.cvss-low {{ background: rgba(34, 197, 94, 0.2); color: #22c55e; }}
.arrow {{
    color: #71717a;
    transition: transform 0.2s;
    font-size: 0.8rem;
}}
.vuln.open .arrow {{
    transform: rotate(180deg);
}}
.vuln-body {{
    display: none;
    padding: 0 20px 20px;
    border-top: 1px solid #2d2d44;
}}
.vuln.open .vuln-body {{
    display: block;
}}
.field {{
    margin-top: 18px;
}}
.field-label {{
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 1px;
    color: #71717a;
    margin-bottom: 6px;
}}
.field-value {{
    background: #0f0f17;
    padding: 14px;
    border-radius: 8px;
    font-family: 'Courier New', monospace;
    font-size: 0.85rem;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
    color: #a1a1aa;
}}
.field-value-text {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    white-space: normal;
}}
.exploit-box {{
    background: linear-gradient(135deg, rgba(249, 115, 22, 0.1), rgba(239, 68, 68, 0.1));
    border: 1px solid rgba(249, 115, 22, 0.3);
    border-radius: 8px;
    padding: 18px;
    margin-top: 18px;
}}
.exploit-title {{
    color: #f97316;
    font-weight: 600;
    margin-bottom: 12px;
    font-size: 0.9rem;
}}
.exploit-code {{
    margin: 0;
    white-space: pre-wrap;
    word-break: break-all;
    font-family: 'Courier New', monospace;
    font-size: 0.8rem;
    color: #fbbf24;
    line-height: 1.8;
}}
.footer {{
    text-align: center;
    padding: 40px 20px;
    border-top: 1px solid #2d2d44;
    margin-top: 40px;
    color: #71717a;
    font-size: 0.85rem;
}}
.empty {{
    text-align: center;
    padding: 60px 20px;
    background: #1a1a2e;
    border-radius: 12px;
}}
.empty h3 {{
    color: #22c55e;
    margin-bottom: 10px;
}}
</style>
</head>
<body>
<div class="container">
{self._header()}
{self._stats()}
{self._vulns()}
{self._footer()}
</div>
<script>
document.addEventListener('DOMContentLoaded', function() {{
    var first = document.querySelector('.vuln');
    if (first) first.classList.add('open');
    
    document.querySelectorAll('.vuln-header').forEach(function(header) {{
        header.addEventListener('click', function() {{
            this.parentElement.classList.toggle('open');
        }});
    }});
}});
</script>
</body>
</html>'''

    def _header(self) -> str:
        ts = datetime.fromtimestamp(self.r.start_time).strftime('%Y-%m-%d %H:%M:%S')
        return f'''<header class="header">
<h1>VulnScan Report</h1>
<div class="target">{html.escape(self.r.target)}</div>
<div class="meta">{ts} | Duration: {self.r.duration:.1f}s | {len(self.r.urls)} URLs | {len(self.r.forms)} Forms</div>
</header>'''

    def _stats(self) -> str:
        s = self.r.stats
        return f'''<div class="stats">
<div class="stat stat-total"><div class="stat-num">{s['total']}</div><div class="stat-label">Total</div></div>
<div class="stat stat-critical"><div class="stat-num">{s['critical']}</div><div class="stat-label">Critical</div></div>
<div class="stat stat-high"><div class="stat-num">{s['high']}</div><div class="stat-label">High</div></div>
<div class="stat stat-medium"><div class="stat-num">{s['medium']}</div><div class="stat-label">Medium</div></div>
<div class="stat stat-low"><div class="stat-num">{s['low']}</div><div class="stat-label">Low</div></div>
</div>'''

    def _vulns(self) -> str:
        if not self.r.vulns:
            return '<div class="empty"><h3>No vulnerabilities found</h3><p>Scan completed successfully</p></div>'

        order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
        sorted_vulns = sorted(self.r.vulns, key=lambda v: order.get(v.severity, 5))

        cards = ''.join(self._card(v, i) for i, v in enumerate(sorted_vulns))
        return f'<h2 class="section-title">Vulnerabilities ({len(sorted_vulns)})</h2>{cards}'

    def _card(self, v, idx: int) -> str:
        sev = v.severity.value
        cvss_class = 'critical' if v.cvss >= 9 else 'high' if v.cvss >= 7 else 'medium' if v.cvss >= 4 else 'low'

        fields = ''
        
        if v.url:
            fields += f'<div class="field"><div class="field-label">URL</div><div class="field-value">{html.escape(v.url)}</div></div>'
        
        if v.param:
            fields += f'<div class="field"><div class="field-label">Parameter / Sink</div><div class="field-value">{html.escape(v.param)}</div></div>'
        
        if v.payload:
            fields += f'<div class="field"><div class="field-label">Payload</div><div class="field-value">{html.escape(v.payload)}</div></div>'
        
        if v.evidence:
            fields += f'<div class="field"><div class="field-label">Evidence</div><div class="field-value">{html.escape(v.evidence)}</div></div>'
        
        if v.description:
            fields += f'<div class="field"><div class="field-label">Description</div><div class="field-value field-value-text">{html.escape(v.description)}</div></div>'
        
        if v.impact:
            fields += f'<div class="field"><div class="field-label">Impact</div><div class="field-value field-value-text">{html.escape(v.impact)}</div></div>'
        
        if v.remediation:
            fields += f'<div class="field"><div class="field-label">Remediation</div><div class="field-value field-value-text">{html.escape(v.remediation)}</div></div>'

        if v.exploit:
            fields += f'''<div class="exploit-box">
<div class="exploit-title">EXPLOIT / POC</div>
<pre class="exploit-code">{html.escape(v.exploit)}</pre>
</div>'''

        fields += f'<div class="field"><div class="field-label">Confidence</div><div class="field-value">{v.confidence*100:.0f}%</div></div>'

        return f'''<div class="vuln" id="v{idx}">
<div class="vuln-header">
<div class="vuln-title">
<span class="badge badge-{sev}">{sev}</span>
<span class="vuln-type">{v.vuln_type.value}</span>
<span class="cvss cvss-{cvss_class}">CVSS {v.cvss}</span>
</div>
<span class="arrow">&#9660;</span>
</div>
<div class="vuln-body">{fields}</div>
</div>'''

    def _footer(self) -> str:
        return '''<footer class="footer">
<p>VulnScan v3.0 - Web Vulnerability Scanner</p>
<p>Only test systems you own or have explicit permission to test</p>
</footer>'''
