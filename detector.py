from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote
import json

log_file = "/var/log/apache2/access.log"

# -----------------------------
# DATA STRUCTURES
# -----------------------------
ip_requests    = defaultdict(int)
malicious_ips  = defaultdict(int)
sqli_hits      = []
xss_hits       = []
bruteforce_ips = defaultdict(int)
ddos_ips       = defaultdict(int)
status_counts  = defaultdict(int)
hourly_hits    = defaultdict(int)
total_bytes    = 0
total_lines    = 0

# -----------------------------
# ANALYSIS FUNCTION
# -----------------------------
def analyze(line):
    global total_bytes, total_lines
    parts = line.split()
    if len(parts) < 9:
        return

    ip     = parts[0]
    status = parts[8] if len(parts) > 8 else "0"
    size   = parts[9] if len(parts) > 9 and parts[9].isdigit() else "0"
    total_lines += 1
    total_bytes += int(size)

    # Hour extraction  (field index 3 looks like: [04/May/2026:05:05:50)
    try:
        ts_raw = parts[3].lstrip("[")          # 04/May/2026:05:05:50
        hour   = ts_raw.split(":")[1]          # "05"
        hourly_hits[hour] += 1
    except Exception:
        pass

    ip_requests[ip] += 1
    status_counts[status] += 1

    lower = unquote(line).lower()

    # SQL Injection
    if any(p in lower for p in ["union", "select", "or 1=1", "drop table", "insert into"]):
        sqli_hits.append((ip, line.strip()))
        malicious_ips[ip] += 1

    # XSS
    if any(p in lower for p in ["<script", "javascript:", "onerror=", "onload="]):
        xss_hits.append((ip, line.strip()))
        malicious_ips[ip] += 1

    # Brute force
    if "post /login" in lower:
        bruteforce_ips[ip] += 1
        if bruteforce_ips[ip] > 20:
            malicious_ips[ip] += 1

    # DDoS
    ddos_ips[ip] += 1


# -----------------------------
# READ LOG FILE
# -----------------------------
with open(log_file, "r") as f:
    for line in f:
        analyze(line)

# DDoS — flag IPs with > 200 requests
for ip, count in ddos_ips.items():
    if count > 200:
        malicious_ips[ip] += 1

# -----------------------------
# CLI OUTPUT
# -----------------------------
print("\n" + "="*60)
print("       WEB FORENSICS REPORT —", datetime.now().strftime("%Y-%m-%d %H:%M"))
print("="*60)
print(f"  Total Requests  : {total_lines}")
print(f"  Total Bytes     : {total_bytes:,}")
print(f"  Unique IPs      : {len(ip_requests)}")
print(f"  Malicious IPs   : {len(malicious_ips)}")
print()

print("[SQL Injection Attempts]")
for ip, line in sqli_hits:
    print(f"  {ip} -> {line[:100]}")

print("\n[XSS Attempts]")
for ip, line in xss_hits:
    print(f"  {ip} -> {line[:100]}")

print("\n[Brute Force]")
for ip, count in bruteforce_ips.items():
    if count > 20:
        print(f"  {ip} -> {count} attempts")

print("\n[DDoS Suspected]")
for ip, count in ddos_ips.items():
    if count > 200:
        print(f"  {ip} -> {count} requests")

print("\n[Top Malicious IPs]")
for ip, score in sorted(malicious_ips.items(), key=lambda x: x[1], reverse=True)[:5]:
    print(f"  {ip} -> score {score}")

# -----------------------------
# TXT REPORT
# -----------------------------
txt = ["=== WEB FORENSICS REPORT ===", f"Generated: {datetime.now()}", ""]
txt.append(f"Total Requests : {total_lines}")
txt.append(f"Total Bytes    : {total_bytes:,}")
txt.append(f"Unique IPs     : {len(ip_requests)}")
txt.append("")
txt.append("SQL Injection:")
for ip, line in sqli_hits:
    txt.append(f"  {ip} -> {line}")
txt.append("\nXSS:")
for ip, line in xss_hits:
    txt.append(f"  {ip} -> {line}")
txt.append("\nBrute Force:")
for ip, count in bruteforce_ips.items():
    if count > 20:
        txt.append(f"  {ip} -> {count} attempts")

with open("forensic_report.txt", "w") as f:
    f.write("\n".join(txt))

# -----------------------------
# CHART DATA
# -----------------------------
top_ips    = sorted(malicious_ips.items(), key=lambda x: x[1], reverse=True)[:5]
ip_labels  = json.dumps([ip for ip, _ in top_ips])
ip_values  = json.dumps([v  for _, v  in top_ips])

hours_sorted = sorted(hourly_hits.items())
hour_labels  = json.dumps([h for h, _ in hours_sorted])
hour_values  = json.dumps([v for _, v in hours_sorted])

status_items   = sorted(status_counts.items())
status_labels  = json.dumps([s for s, _ in status_items])
status_values  = json.dumps([v for _, v in status_items])

# Metric helpers
def fmt_bytes(b):
    if b >= 1_048_576: return f"{b/1_048_576:.2f} MiB"
    if b >= 1_024:     return f"{b/1_024:.2f} KiB"
    return f"{b} B"

failed_reqs = status_counts.get("404",0) + status_counts.get("500",0) + status_counts.get("403",0)
now_str     = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
date_str    = datetime.now().strftime("%d/%b/%Y")

# -----------------------------
# HTML DASHBOARD (GoAccess style)
# -----------------------------
html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta http-equiv="refresh" content="10"/>
<title>Web Forensics Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;color:#c9d1d9;min-height:100vh}}
header{{background:#161b22;padding:12px 24px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #30363d}}
header h1{{font-size:20px;color:#58a6ff;display:flex;align-items:center;gap:8px}}
header .updated{{font-size:12px;color:#8b949e}}
.metrics{{display:grid;grid-template-columns:repeat(8,1fr);gap:1px;background:#30363d;border-bottom:1px solid #30363d}}
.metric-box{{background:#161b22;padding:14px 16px}}
.metric-box .label{{font-size:10px;color:#8b949e;margin-bottom:4px;display:flex;align-items:center;gap:4px}}
.metric-box .value{{font-size:22px;font-weight:600;color:#e6edf3}}
.metric-box .bar{{height:3px;border-radius:2px;margin-top:8px}}
.bar-blue{{background:#1f6feb}} .bar-green{{background:#238636}} .bar-red{{background:#da3633}}
.bar-purple{{background:#8957e5}} .bar-cyan{{background:#0891b2}}
.charts{{display:grid;grid-template-columns:1fr 1fr;gap:1px;background:#30363d;margin-top:1px}}
.chart-card{{background:#161b22;padding:20px}}
.chart-title{{font-size:12px;font-weight:600;color:#e6edf3;margin-bottom:4px;letter-spacing:.05em}}
.chart-sub{{font-size:10px;color:#8b949e;margin-bottom:16px}}
.chart-wrap{{position:relative;height:220px}}
.table-section{{margin:1px 0;background:#161b22;padding:20px;border-top:1px solid #30363d}}
.table-title{{font-size:12px;font-weight:600;color:#e6edf3;margin-bottom:12px;letter-spacing:.05em}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th{{text-align:left;padding:8px 12px;color:#8b949e;font-weight:500;border-bottom:1px solid #30363d;font-size:11px}}
td{{padding:8px 12px;border-bottom:1px solid #21262d;color:#c9d1d9}}
tr:hover td{{background:#1c2128}}
.badge{{display:inline-block;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:600}}
.badge-red{{background:#3d1a1a;color:#f85149}}
.badge-yellow{{background:#3d2e00;color:#e3b341}}
.badge-blue{{background:#0d2044;color:#58a6ff}}
.badge-green{{background:#0d2f1a;color:#3fb950}}
.badge-method{{background:#1a2942;color:#58a6ff;padding:2px 6px;border-radius:3px;font-size:10px}}
</style>
</head>
<body>

<header>
  <h1>&#127737; Web Forensics Dashboard</h1>
  <span class="updated">Last Updated: {now_str}</span>
</header>

<!-- TOP METRICS -->
<div class="metrics">
  <div class="metric-box">
    <div class="label">&#9636; Total Requests</div>
    <div class="value">{total_lines}</div>
    <div class="bar bar-blue" style="width:100%"></div>
  </div>
  <div class="metric-box">
    <div class="label">&#9636; Valid Requests</div>
    <div class="value">{status_counts.get('200',0)}</div>
    <div class="bar bar-green" style="width:100%"></div>
  </div>
  <div class="metric-box">
    <div class="label">&#9636; Failed Requests</div>
    <div class="value">{failed_reqs}</div>
    <div class="bar bar-red" style="width:100%"></div>
  </div>
  <div class="metric-box">
    <div class="label">&#9636; Unique Visitors</div>
    <div class="value">{len(ip_requests)}</div>
    <div class="bar bar-cyan" style="width:100%"></div>
  </div>
  <div class="metric-box">
    <div class="label">&#9636; Log Size</div>
    <div class="value">{fmt_bytes(total_bytes)}</div>
    <div class="bar bar-purple" style="width:100%"></div>
  </div>
  <div class="metric-box">
    <div class="label">&#9636; SQLi Hits</div>
    <div class="value" style="color:#f85149">{len(sqli_hits)}</div>
    <div class="bar bar-red" style="width:100%"></div>
  </div>
  <div class="metric-box">
    <div class="label">&#9636; XSS Hits</div>
    <div class="value" style="color:#e3b341">{len(xss_hits)}</div>
    <div class="bar bar-yellow" style="width:100%"></div>
  </div>
  <div class="metric-box">
    <div class="label">&#9636; Malicious IPs</div>
    <div class="value" style="color:#f85149">{len(malicious_ips)}</div>
    <div class="bar bar-red" style="width:100%"></div>
  </div>
</div>

<!-- CHARTS ROW 1 -->
<div class="charts">
  <div class="chart-card">
    <div class="chart-title">REQUESTS PER HOUR</div>
    <div class="chart-sub">Hits distribution across hours of the day</div>
    <div class="chart-wrap"><canvas id="hourChart"></canvas></div>
  </div>
  <div class="chart-card">
    <div class="chart-title">TOP MALICIOUS IPs — ATTACK SCORE</div>
    <div class="chart-sub">IPs ranked by number of detected attack signatures</div>
    <div class="chart-wrap"><canvas id="ipChart"></canvas></div>
  </div>
</div>

<!-- CHARTS ROW 2 -->
<div class="charts">
  <div class="chart-card">
    <div class="chart-title">HTTP STATUS CODE DISTRIBUTION</div>
    <div class="chart-sub">Response codes across all requests</div>
    <div class="chart-wrap"><canvas id="statusChart"></canvas></div>
  </div>
  <div class="chart-card">
    <div class="chart-title">ATTACK TYPE BREAKDOWN</div>
    <div class="chart-sub">Count of each attack category detected</div>
    <div class="chart-wrap"><canvas id="attackChart"></canvas></div>
  </div>
</div>

<!-- SQL INJECTION TABLE -->
<div class="table-section">
  <div class="table-title">SQL INJECTION ATTEMPTS</div>
  <table>
    <thead><tr><th>#</th><th>IP Address</th><th>Request (truncated)</th></tr></thead>
    <tbody>
"""
for i,(ip,line) in enumerate(sqli_hits[:20], 1):
    html += f'<tr><td>{i}</td><td><span class="badge badge-red">{ip}</span></td><td style="font-family:monospace;font-size:11px">{line[:120]}</td></tr>\n'

html += f"""
    </tbody>
  </table>
</div>

<!-- XSS TABLE -->
<div class="table-section">
  <div class="table-title">XSS ATTEMPTS</div>
  <table>
    <thead><tr><th>#</th><th>IP Address</th><th>Request (truncated)</th></tr></thead>
    <tbody>
"""
for i,(ip,line) in enumerate(xss_hits[:20], 1):
    html += f'<tr><td>{i}</td><td><span class="badge badge-yellow">{ip}</span></td><td style="font-family:monospace;font-size:11px">{line[:120]}</td></tr>\n'

html += """
    </tbody>
  </table>
</div>

<!-- BRUTE FORCE TABLE -->
<div class="table-section">
  <div class="table-title">BRUTE FORCE ATTEMPTS</div>
  <table>
    <thead><tr><th>IP Address</th><th>Login Attempts</th><th>Threat Level</th></tr></thead>
    <tbody>
"""
for ip,count in sorted(bruteforce_ips.items(), key=lambda x: x[1], reverse=True):
    if count > 20:
        level = "HIGH" if count > 40 else "MEDIUM"
        badge = "badge-red" if count > 40 else "badge-yellow"
        html += f'<tr><td><span class="badge badge-blue">{ip}</span></td><td>{count}</td><td><span class="badge {badge}">{level}</span></td></tr>\n'

html += f"""
    </tbody>
  </table>
</div>

<!-- TOP IPs TABLE -->
<div class="table-section">
  <div class="table-title">TOP MALICIOUS IPs SUMMARY</div>
  <table>
    <thead><tr><th>#</th><th>IP Address</th><th>Total Requests</th><th>Attack Score</th><th>Status</th></tr></thead>
    <tbody>
"""
for i,(ip,score) in enumerate(sorted(malicious_ips.items(), key=lambda x: x[1], reverse=True)[:10], 1):
    total = ip_requests.get(ip, 0)
    html += f'<tr><td>{i}</td><td><span class="badge badge-red">{ip}</span></td><td>{total}</td><td>{score}</td><td><span class="badge badge-red">MALICIOUS</span></td></tr>\n'

html += f"""
    </tbody>
  </table>
</div>

<script>
const chartDefaults = {{
  color: '#8b949e',
  plugins: {{ legend: {{ labels: {{ color: '#8b949e', font: {{ size: 11 }} }} }} }},
  scales: {{
    x: {{ ticks: {{ color: '#8b949e', font: {{ size: 10 }} }}, grid: {{ color: '#21262d' }} }},
    y: {{ ticks: {{ color: '#8b949e', font: {{ size: 10 }} }}, grid: {{ color: '#21262d' }} }}
  }}
}};

new Chart(document.getElementById('hourChart'), {{
  type: 'line',
  data: {{
    labels: {hour_labels},
    datasets: [{{
      label: 'Hits', data: {hour_values},
      borderColor: '#1f6feb', backgroundColor: 'rgba(31,111,235,0.15)',
      tension: 0.4, fill: true, pointRadius: 4, pointBackgroundColor: '#58a6ff'
    }}]
  }},
  options: {{ ...chartDefaults, responsive: true, maintainAspectRatio: false }}
}});

new Chart(document.getElementById('ipChart'), {{
  type: 'bar',
  data: {{
    labels: {ip_labels},
    datasets: [{{
      label: 'Attack Score', data: {ip_values},
      backgroundColor: ['#da3633','#e3b341','#f85149','#ff7b72','#ffa657'],
      borderRadius: 4
    }}]
  }},
  options: {{ ...chartDefaults, responsive: true, maintainAspectRatio: false, plugins: {{ legend: {{ display: false }} }} }}
}});

new Chart(document.getElementById('statusChart'), {{
  type: 'doughnut',
  data: {{
    labels: {status_labels},
    datasets: [{{
      data: {status_values},
      backgroundColor: ['#238636','#1f6feb','#e3b341','#da3633','#8957e5','#0891b2'],
      borderColor: '#161b22', borderWidth: 2
    }}]
  }},
  options: {{ responsive: true, maintainAspectRatio: false,
    plugins: {{ legend: {{ position: 'right', labels: {{ color: '#8b949e', font: {{ size: 11 }} }} }} }} }}
}});

new Chart(document.getElementById('attackChart'), {{
  type: 'bar',
  data: {{
    labels: ['SQL Injection', 'XSS', 'Brute Force', 'DDoS'],
    datasets: [{{
      label: 'Detections',
      data: [{len(sqli_hits)}, {len(xss_hits)},
             {sum(1 for c in bruteforce_ips.values() if c > 20)},
             {sum(1 for c in ddos_ips.values() if c > 200)}],
      backgroundColor: ['#da3633','#e3b341','#1f6feb','#8957e5'],
      borderRadius: 4
    }}]
  }},
  options: {{ ...chartDefaults, responsive: true, maintainAspectRatio: false,
    plugins: {{ legend: {{ display: false }} }},
    indexAxis: 'y'
  }}
}});
</script>
</body>
</html>"""

with open("report.html", "w") as f:
    f.write(html)

print("\nFiles generated:")
print("  forensic_report.txt")
print("  report.html  →  open with: firefox report.html")
