from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import uvicorn
import socket
import threading
import subprocess
import time
import requests
import platform
import os
import random
import sqlite3
from datetime import datetime, timedelta
from collections import defaultdict

app = FastAPI()

def load_env_file(env_path):
    """Load KEY=VALUE pairs from a local .env file without overriding existing env vars."""
    if not os.path.isfile(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, value)


# --- CONFIG & PATHS ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_env_file(os.path.join(BASE_DIR, ".env"))

DB_PATH = os.path.join(BASE_DIR, "database", "aegis.db")
os.makedirs(os.path.join(BASE_DIR, "database"), exist_ok=True)
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "app/static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "app/templates"))

ABUSE_IPDB_KEY = os.getenv("ABUSE_IPDB_KEY", "")

HONEYPOTS = [
    (8021, "FTP"), (8022, "SSH"), (8023, "Telnet"), 
    (8389, "RDP"), (8306, "MySQL"), (8379, "Redis"), 
    (8445, "SMB"), (8080, "Web-HTTP")
]

# --- DATABASE SETUP ---
def init_db():
    conn = sqlite3.connect(DB_PATH); cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT, event TEXT, ip TEXT, location TEXT,
        target_port TEXT, abuse_score INTEGER, threat_score INTEGER,
        risk_level TEXT, action TEXT, lat REAL, lon REAL
    )''')
    cursor.execute("PRAGMA table_info(logs)")
    cols = [c[1] for c in cursor.fetchall()]
    if 'target_port' not in cols: cursor.execute("ALTER TABLE logs ADD COLUMN target_port TEXT DEFAULT 'N/A'")
    if 'lat' not in cols: cursor.execute("ALTER TABLE logs ADD COLUMN lat REAL DEFAULT 0.0")
    if 'lon' not in cols: cursor.execute("ALTER TABLE logs ADD COLUMN lon REAL DEFAULT 0.0")
    cursor.execute('''CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, reason TEXT, timestamp TEXT)''')
    conn.commit(); conn.close()

init_db()

class ThreatManager:
    def __init__(self):
        self.ip_scores = defaultdict(int); self.ip_activity = defaultdict(list)
        self.ip_ports = defaultdict(set); self.whitelist = ["127.0.0.1", "localhost"]
        self.lock = threading.Lock()

    def clear_state(self):
        with self.lock: self.ip_scores.clear(); self.ip_activity.clear(); self.ip_ports.clear()

    def process_event(self, ip, port=None):
        if ip in self.whitelist: return 0, "SAFE"
        with self.lock:
            now = datetime.now(); self.ip_activity[ip].append(now)
            if port: self.ip_ports[ip].add(port)
            score = self.ip_scores[ip] + 10
            if len([t for t in self.ip_activity[ip] if now - t < timedelta(seconds=10)]) >= 5: score += 30
            if len(self.ip_ports[ip]) > 1: score += 15
            self.ip_scores[ip] = score
            risk = "HIGH" if score >= 60 else ("MEDIUM" if score >= 30 else "LOW")
            return score, risk

threat_engine = ThreatManager()

def get_threat_intel(ip):
    intel = {"city": "Internal", "country": "Local", "isp": "Intranet", "abuse_score": 0, "lat": 34.05, "lon": -118.24} 
    if ip.startswith(("192.168.", "10.", "127.0.0.1", "172.")): return intel
    try:
        res = requests.get(f"http://ip-api.com/json/{ip}", timeout=2).json()
        if res.get("status") == "success":
            intel.update({"city": res.get("city"), "country": res.get("country"), "lat": res.get("lat"), "lon": res.get("lon")})
        if ABUSE_IPDB_KEY:
            headers = {'Key': ABUSE_IPDB_KEY, 'Accept': 'application/json'}
            abuse_res = requests.get(f'https://api.abuseipdb.com/api/v2/check?ipAddress={ip}', headers=headers, timeout=2).json()
            intel["abuse_score"] = abuse_res.get("data", {}).get("abuseConfidenceScore", 0)
    except: pass
    return intel

def block_ip(ip):
    try:
        cmd = f'netsh advfirewall firewall add rule name="AEGIS_BLOCK_{ip.replace(".", "_")}" dir=in action=block remoteip={ip}' if platform.system() == "Windows" else f'sudo iptables -A INPUT -s {ip} -j DROP'
        subprocess.run(cmd, shell=True, capture_output=True); return True
    except: return False

def log_to_db(event, ip, intel, threat_score, risk_level, action, port="N/A"):
    conn = sqlite3.connect(DB_PATH); cursor = conn.cursor()
    cursor.execute("INSERT INTO logs (timestamp, event, ip, location, target_port, abuse_score, threat_score, risk_level, action, lat, lon) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (datetime.now().strftime("%H:%M:%S"), event, ip, f"{intel['city']}, {intel['country']}", str(port), intel['abuse_score'], threat_score, risk_level, action, intel['lat'], intel['lon']))
    if action == "BLOCKED": cursor.execute("INSERT OR REPLACE INTO blocked_ips (ip, reason, timestamp) VALUES (?, ?, ?)", (ip, event, datetime.now().isoformat()))
    conn.commit(); conn.close()

def start_honeypot(port, service_name):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(('0.0.0.0', port)); server.listen(100)
        while True:
            client, addr = server.accept(); ip = addr[0]
            score, risk = threat_engine.process_event(ip, port)
            intel = get_threat_intel(ip); action = "BLOCKED" if score >= 60 else "MONITORING"
            if action == "BLOCKED": threading.Thread(target=block_ip, args=(ip,)).start()
            log_to_db(f"HONEYPOT HIT: {service_name}", ip, intel, score, risk, action, port)
            client.close()
    except Exception as e: print(f"Port {port} error: {e}")

@app.get("/", response_class=HTMLResponse)
async def index(request: Request): return templates.TemplateResponse(request=request, name="index.html")

@app.get("/favicon.ico", include_in_schema=False)
async def favicon(): return Response(status_code=204)

@app.get("/api/logs")
async def get_logs():
    conn = sqlite3.connect(DB_PATH); conn.row_factory = sqlite3.Row; cursor = conn.cursor()
    cursor.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 50")
    logs = [dict(row) for row in cursor.fetchall()]
    cursor.execute("SELECT COUNT(*) FROM blocked_ips"); blocked_ips_count = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM logs"); total_attacks = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(DISTINCT ip) FROM logs WHERE risk_level = 'HIGH'"); high_risk = cursor.fetchone()[0]
    conn.close()
    return {
        "logs": logs, "honeypots": [{"port": p, "name": n} for p, n in HONEYPOTS], 
        "stats": {"total_attacks": total_attacks, "ips_blocked": blocked_ips_count, "high_risk": high_risk, "decoys": len(HONEYPOTS)}
    }

@app.get("/api/simulate")
async def simulate():
    ips = [{"ip": "1.2.3.4", "lat": 37.77, "lon": -122.41, "city": "San Francisco", "country": "US"}, {"ip": "185.222.57.42", "lat": 55.75, "lon": 37.61, "city": "Moscow", "country": "RU"}]
    target = random.choice(ips); port = random.choice(HONEYPOTS)[0]
    score, risk = threat_engine.process_event(target['ip'], port); intel = {"city": target['city'], "country": target['country'], "abuse_score": 95, "lat": target['lat'], "lon": target['lon']}
    log_to_db("SIMULATED ATTACK", target['ip'], intel, score, risk, "BLOCKED" if score >= 40 else "MONITORING", port)
    return {"status": "Simulated"}

@app.get("/api/clear")
async def clear():
    conn = sqlite3.connect(DB_PATH); cursor = conn.cursor()
    cursor.execute("DELETE FROM logs"); cursor.execute("DELETE FROM blocked_ips"); conn.commit(); conn.close()
    threat_engine.clear_state(); return {"status": "Cleared"}

if __name__ == "__main__":
    for port, name in HONEYPOTS: threading.Thread(target=start_honeypot, args=(port, name), daemon=True).start()
    uvicorn.run(app, host="0.0.0.0", port=8000)
