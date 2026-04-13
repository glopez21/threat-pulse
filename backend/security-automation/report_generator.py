#!/usr/bin/env python3
"""
Report Generator - Generates security reports from scan results.
"""

import json
import argparse
from datetime import datetime

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Report - {target}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f5f5f5; color: #333; }}
        .container {{ max-width: 900px; margin: 40px auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        header {{ background: linear-gradient(135deg, #1a1a2e, #16213e); color: white; padding: 30px; border-radius: 8px 8px 0 0; }}
        h1 {{ font-size: 28px; margin-bottom: 10px; }}
        .meta {{ opacity: 0.8; font-size: 14px; }}
        .content {{ padding: 30px; }}
        .summary {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin-bottom: 30px; }}
        .stat {{ text-align: center; padding: 20px; border-radius: 8px; }}
        .stat.high {{ background: #fee2e2; color: #dc2626; }}
        .stat.medium {{ background: #fef3c7; color: #d97706; }}
        .stat.low {{ background: #d1fae5; color: #059669; }}
        .stat.total {{ background: #e0e7ff; color: #4f46e5; }}
        .stat-value {{ font-size: 32px; font-weight: bold; }}
        .stat-label {{ font-size: 12px; text-transform: uppercase; margin-top: 5px; }}
        .section {{ margin-bottom: 30px; }}
        .section h2 {{ border-bottom: 2px solid #e5e7eb; padding-bottom: 10px; margin-bottom: 15px; }}
        .finding {{ padding: 15px; border-left: 4px solid #ccc; background: #f9fafb; margin-bottom: 10px; border-radius: 4px; }}
        .finding.high {{ border-color: #dc2626; }}
        .finding.medium {{ border-color: #d97706; }}
        .finding.low {{ border-color: #059669; }}
        .finding-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
        .severity {{ padding: 4px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; text-transform: uppercase; }}
        .severity.high {{ background: #fee2e2; color: #dc2626; }}
        .severity.medium {{ background: #fef3c7; color: #d97706; }}
        .severity.low {{ background: #d1fae5; color: #059669; }}
        .severity.info {{ background: #e0e7ff; color: #4f46e5; }}
        .detail {{ font-size: 14px; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ Security Report</h1>
            <div class="meta">
                <div>Target: {target}</div>
                <div>Generated: {timestamp}</div>
            </div>
        </header>
        <div class="content">
            <div class="summary">
                <div class="stat total">
                    <div class="stat-value">{total}</div>
                    <div class="stat-label">Total Findings</div>
                </div>
                <div class="stat high">
                    <div class="stat-value">{high}</div>
                    <div class="stat-label">High</div>
                </div>
                <div class="stat medium">
                    <div class="stat-value">{medium}</div>
                    <div class="stat-label">Medium</div>
                </div>
                <div class="stat low">
                    <div class="stat-value">{low}</div>
                    <div class="stat-label">Low</div>
                </div>
            </div>
            
            <div class="section">
                <h2>Findings</h2>
                {findings_html}
            </div>
        </div>
    </div>
</body>
</html>"""

def generate_report(data, format='html'):
    """Generate a security report from scan data."""
    
    if isinstance(data, str):
        with open(data, 'r') as f:
            data = json.load(f)
    
    findings = data.get('findings', [])
    target = data.get('target', 'Unknown')
    timestamp = data.get('timestamp', datetime.now().isoformat())
    
    counts = {'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for f in findings:
        counts[f.get('severity', 'info')] = counts.get(f.get('severity', 'info'), 0) + 1
    
    if format == 'html':
        findings_html = []
        for f in findings:
            severity = f.get('severity', 'info')
            findings_html.append(f'''
                <div class="finding {severity}">
                    <div class="finding-header">
                        <strong>{f.get('vuln', 'Unknown')}</strong>
                        <span class="severity {severity}">{severity}</span>
                    </div>
                    <div class="detail">{f.get('detail', 'No details')}</div>
                </div>
            ''')
        
        html = HTML_TEMPLATE.format(
            target=target,
            timestamp=datetime.fromisoformat(timestamp).strftime('%Y-%m-%d %H:%M:%S'),
            total=len(findings),
            high=counts['high'],
            medium=counts['medium'],
            low=counts['low'] + counts['info'],
            findings_html=''.join(findings_html) or '<p>No findings.</p>'
        )
        return html
    
    elif format == 'json':
        return json.dumps({
            'target': target,
            'timestamp': timestamp,
            'summary': counts,
            'findings': findings
        }, indent=2)
    
    elif format == 'markdown':
        md = f"""# Security Report

**Target:** {target}
**Generated:** {datetime.fromisoformat(timestamp).strftime('%Y-%m-%d %H:%M:%S')}

## Summary

| Severity | Count |
|----------|-------|
| High | {counts['high']} |
| Medium | {counts['medium']} |
| Low | {counts['low']} |
| Info | {counts['info']} |

## Findings

"""
        for f in findings:
            md += f"### [{f.get('severity', 'info').upper()}] {f.get('vuln', 'Unknown')}\n\n"
            md += f"{f.get('detail', 'No details')}\n\n"
        
        return md
    
    return str(data)

def main():
    parser = argparse.ArgumentParser(description='Generate security reports')
    parser.add_argument('--input', '-i', required=True, help='Input JSON file')
    parser.add_argument('--output', '-o', help='Output file')
    parser.add_argument('--format', '-f', choices=['html', 'json', 'markdown'], default='html', help='Output format')
    args = parser.parse_args()
    
    print(f"[*] Generating {args.format} report...")
    
    report = generate_report(args.input, args.format)
    
    if args.output:
        with open(args.output, 'w') as f:
            f.write(report)
        print(f"[+] Report saved to: {args.output}")
    else:
        print(report)

if __name__ == '__main__':
    main()
