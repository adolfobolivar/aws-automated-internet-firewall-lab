"""Traffic report built from the alert log.

Native traffic analysis reports (StartAnalysisReport) are not available for IGW
firewalls in the preview, so this reproduces their columns from the logs:
domain, protocol, hits, unique sources, first and last seen, plus the action.
Usage: python report.py <phase> <seconds_back>
"""
import sys
from common import lq, save_raw

phase, back = sys.argv[1], int(sys.argv[2])
q = ('filter ispresent(event.tls.sni) or ispresent(event.http.hostname) '
     '| fields coalesce(event.tls.sni, event.http.hostname) as domain, '
     'if(ispresent(event.tls.sni), "TLS_SNI", "HTTP_HOST") as type '
     '| stats count(*) as hits, count_distinct(event.src_ip) as unique_sources, '
     'min(@timestamp) as first_seen, max(@timestamp) as last_seen '
     'by firewall_name, type, domain, event.alert.action as action | sort firewall_name, hits desc | limit 200')
rows = lq("/nfwlab/alert", q, back)
lines = ["| firewall (VPC) | type | domain | action | hits | unique sources | first seen (UTC) | last seen (UTC) |",
         "|---|---|---|---|---|---|---|---|"]
for r in rows:
    lines.append(f"| {r.get('firewall_name')} | {r.get('type')} | {r.get('domain')} | {r.get('action')} | {r.get('hits')} | "
                 f"{r.get('unique_sources')} | {r.get('first_seen','')[:19]} | {r.get('last_seen','')[:19]} |")
txt = "\n".join(lines)
save_raw(f"{phase}/REPORT-from-logs.md", txt)
print(txt)
