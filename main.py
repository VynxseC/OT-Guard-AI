from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from datetime import datetime
import socket
import threading
import asyncio
import time
import json
import os
import random
import secrets
import hmac
import hashlib
import urllib.request

app = FastAPI(title="NEXUS OT-Guard | Enterprise Industrial Digital Twin")

CONFIG_FILE = "config.json"
ALERT_COOLDOWN = {}

def load_config():
    cfg = {
        "secret_key": secrets.token_hex(32),
        "gemini_api_key": "",
        "telegram_token": "",
        "telegram_chat_id": "",
        "active_sensor_ip": "",
        "recon_severity": "WARNING",
        "auto_defense": False,
        "temp_threshold": 85
    }
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
                cfg.update(saved)
        except Exception:
            pass
    if not cfg.get("secret_key"):
        cfg["secret_key"] = secrets.token_hex(32)
    save_config(cfg)
    return cfg

def save_config(cfg):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)

app_config = load_config()

def make_token(operator_id: str) -> str:
    op_hex = operator_id.encode("utf-8").hex()
    sig = hmac.new(
        app_config["secret_key"].encode("utf-8"),
        op_hex.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()
    return f"{op_hex}:{sig}"

def verify_token(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token tələb olunur")
    token = authorization.split(" ", 1)[1]
    if ":" not in token:
        raise HTTPException(status_code=401, detail="Yanlış token formatı")
    op_hex, sig = token.rsplit(":", 1)
    expected = hmac.new(
        app_config["secret_key"].encode("utf-8"),
        op_hex.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=401, detail="Sessiya etibarsızdır")

def get_local_ips():
    ips = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    res = sorted(list(ips)) or ["127.0.0.1"]
    if not app_config.get("active_sensor_ip") or app_config["active_sensor_ip"] not in res:
        app_config["active_sensor_ip"] = res[0]
    return res

DAILY_HISTORY = [
    {"day": "26 Noy", "output": 424, "downtime": 4, "loss_pct": 1.0, "anomaly": False, "cause": "Stabil iş rejimi"},
    {"day": "27 Noy", "output": 438, "downtime": 0, "loss_pct": 0.7, "anomaly": False, "cause": "Optimal performans"},
    {"day": "28 Noy", "output": 272, "downtime": 49, "loss_pct": 6.5, "anomaly": True, "cause": "Soyutma B2 nasos filtrində tıxanma"},
    {"day": "29 Noy", "output": 419, "downtime": 7, "loss_pct": 1.2, "anomaly": False, "cause": "Filtr dəyişdirildi"},
    {"day": "30 Noy", "output": 442, "downtime": 0, "loss_pct": 0.6, "anomaly": False, "cause": "Maksimum OEE"},
    {"day": "01 Dek", "output": 308, "downtime": 36, "loss_pct": 5.3, "anomaly": True, "cause": "PLC Modbus icazəsiz paket axını"},
    {"day": "02 Dek", "output": 435, "downtime": 3, "loss_pct": 0.8, "anomaly": False, "cause": "Cari növbə (Aktiv)"}
]

factory_state = {
    "status": "NORMAL",
    "status_text": "Bütün 7 sənaye zonası stabil işləyir",
    "host_ips": get_local_ips(),
    "active_sensor_ip": app_config.get("active_sensor_ip", ""),
    "listening_ports": [],
    "metrics": {
        "daily_output": 435,
        "downtime_min": 3,
        "defect_rate": 0.8,
        "oee": 97.1,
        "temperature": 63.8,
        "modbus_pps": 14
    },
    "daily_history": [dict(d) for d in DAILY_HISTORY],
    "buildings": {
        "firewall_gw": {"id": "firewall_gw", "name": "OT Perimetr Firewall", "code": "FW-01", "status": "ok", "metric": "IDS/IPS Aktiv", "detail": "Perimetr şlüzü normal rejimdə paketləri filtrasiya edir."},
        "plc_core": {"id": "plc_core", "name": "SCADA / PLC Mərkəzi", "code": "PLC-CORE", "status": "ok", "metric": "14 pkt/s", "detail": "Modbus TCP və S7comm registrləri kilidlənib."},
        "warehouse_a": {"id": "warehouse_a", "name": "Xammal Anbarı A", "code": "WH-A", "status": "ok", "metric": "Stok 86%", "detail": "Çəki sensorları ilə ERP qalığı tam uyğundur."},
        "line_1": {"id": "line_1", "name": "İstehsalat Xətti #1", "code": "LINE-01", "status": "ok", "metric": "1450 RPM", "detail": "Gündəlik istehsal həcmi 435 ton səviyyəsindədir."},
        "line_2": {"id": "line_2", "name": "Robotik Qablaşdırma #2", "code": "LINE-02", "status": "ok", "metric": "98.4% Sürət", "detail": "Optik keyfiyyət nəzarəti xətasız işləyir."},
        "cooling_b2": {"id": "cooling_b2", "name": "Soyutma Qülləsi B2", "code": "COOL-B2", "status": "ok", "metric": "63.8 °C", "detail": "Soyutma konturu təzyiqi 4.3 bar, optimaldır."},
        "warehouse_b": {"id": "warehouse_b", "name": "Hazır Məhsul Anbarı B", "code": "WH-B", "status": "ok", "metric": "Brak 0.8%", "detail": "Yükləmə platforması və logistika hazır vəziyyətdədir."}
    },
    "diagnosis": {
        "what_happened": "02 Dekabr cari növbəsində istehsal həcmi 435 ton səviyyəsində stabildir. Bütün 7 sənaye zonası normal işləyir.",
        "possible_cause": "Kiber müdaxilə və ya mexaniki avadanlıq nasazlığı aşkarlanmayıb.",
        "what_to_check": "Sistem avtonom rejimdə şəbəkə və telemetriya axınını izləyir. Əlavə müdaxilə tələb olunmur."
    },
    "agent_steps": [
        {"agent": "Agent 1 · Telemetry Monitor", "status": "Aktiv", "text": "7 zonadan gələn sensor və şəbəkə axını fasiləsiz oxunur."},
        {"agent": "Agent 2 · Root-Cause Analyst", "status": "Gözləmədə", "text": "Anomaliya qeydə alınmayıb, bazalar sinxronlaşdırılıb."},
        {"agent": "Agent 3 · Autonomous Executor", "status": "Hazır", "text": "Firewall və ehtiyat klapan ssenariləri gözləmə rejimindədir."}
    ],
    "packet_events": []
}

def send_telegram_alert(title: str, body: str, dedup_key: str = ""):
    token = app_config.get("telegram_token", "").strip()
    chat_id = app_config.get("telegram_chat_id", "").strip()
    if not token or not chat_id:
        return False

    now_ts = time.time()
    if dedup_key:
        if now_ts - ALERT_COOLDOWN.get(dedup_key, 0) < 8:
            return False
        ALERT_COOLDOWN[dedup_key] = now_ts

    text = f"*{title}*\n\n{body}\n\nVaxt: `{datetime.now().strftime('%H:%M:%S')}`"
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({"chat_id": chat_id, "text": text, "parse_mode": "Markdown"}).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=4)
        return True
    except Exception:
        return False

def register_network_event(src_ip: str, proto: str, port: int, activity: str, is_heavy: bool = False):
    now = datetime.now().strftime("%H:%M:%S")
    sev = "CRITICAL" if is_heavy else app_config.get("recon_severity", "WARNING")

    if sev == "CRITICAL":
        factory_state["status"] = "CRITICAL"
        factory_state["status_text"] = f"Kritik müdaxilə: {src_ip} ({activity})"
        factory_state["metrics"].update({"daily_output": 265, "downtime_min": 38, "defect_rate": 6.4, "oee": 58.2, "modbus_pps": 490})
        factory_state["daily_history"][-1].update({"output": 265, "downtime": 38, "loss_pct": 6.4, "anomaly": True, "cause": f"{activity} ({src_ip})"})
        factory_state["buildings"]["firewall_gw"].update({"status": "danger", "metric": "Hücum Bloklanır", "detail": f"{src_ip} ünvanından intensiv paket seli."})
        factory_state["buildings"]["plc_core"].update({"status": "danger", "metric": "490 pkt/s", "detail": f"Port {port} üzərindən icazəsiz yazma cəhdi."})
        factory_state["buildings"]["line_1"].update({"status": "warning", "metric": "Yavaşladılıb", "detail": "PLC təhlükəsizlik rejiminə keçirildi."})
    else:
        if factory_state["status"] != "CRITICAL":
            factory_state["status"] = "WARNING"
            factory_state["status_text"] = f"Şəbəkə xəbərdarlığı: {src_ip} · {activity}"
        factory_state["metrics"]["modbus_pps"] = random.randint(48, 85)
        if factory_state["buildings"]["firewall_gw"]["status"] != "danger":
            factory_state["buildings"]["firewall_gw"].update({
                "status": "warning",
                "metric": "Kəşfiyyat Qeydi",
                "detail": f"{src_ip} cihazından {proto} ({port or 'ICMP'}) sorğusu qeydə alındı."
            })

    factory_state["diagnosis"] = {
        "what_happened": f"Şəbəkə sensoru {src_ip} ünvanından {proto} (Port {port or 'ICMP'}) üzərindən '{activity}' aktivliyi qeydə aldı.",
        "possible_cause": f"ŞƏBƏKƏ KƏŞFİYYATI / MÜDAXİLƏ: {src_ip} cihazı sənaye perimetrini yoxlayır (MITRE ICS T0846).",
        "what_to_check": f"1) {src_ip} ünvanının daxili mühəndis cihazı olub-olmadığını yoxlayın; 2) Lazım gələrsə AI Bərpa ilə perimetri kilidləyin."
    }
    factory_state["agent_steps"] = [
        {"agent": "Agent 1 · Telemetry Monitor", "status": "Xəbərdarlıq", "text": f"{src_ip} ünvanından {activity} paketi tutuldu."},
        {"agent": "Agent 2 · Root-Cause Analyst", "status": "Analiz Edildi", "text": f"Risk səviyyəsi: {sev}. PLC registrləri hələ də toxunulmazdır."},
        {"agent": "Agent 3 · Autonomous Executor", "status": "Təklif Hazır", "text": f"{src_ip} üçün izləmə və ya bloklama qaydası hazırdır."}
    ]

    factory_state["packet_events"].insert(0, {
        "time": now, "src_ip": src_ip, "proto": proto, "port": port, "type": activity, "severity": sev
    })
    if len(factory_state["packet_events"]) > 40:
        factory_state["packet_events"].pop()

    threading.Thread(
        target=send_telegram_alert,
        args=(
            f"NEXUS OT-Guard · {sev}",
            f"Aktivlik: *{activity}*\nMənbə IP: `{src_ip}`\nProtokol/Port: `{proto} / {port or 'ICMP'}`",
            f"{src_ip}_{activity}"
        ),
        daemon=True
    ).start()

async def handle_honeypot(reader, writer, port, service_name):
    addr = writer.get_extra_info("peername")
    src_ip = addr[0] if addr else "Unknown"
    register_network_event(src_ip, "TCP", port, f"Nmap / Port Scan ({service_name})", is_heavy=False)
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass

async def start_honeypots():
    ports = {502: "Modbus-TCP", 102: "Siemens-S7", 2222: "OT-SSH", 8080: "SCADA-HMI", 44818: "EtherNet-IP"}
    for port, name in ports.items():
        try:
            server = await asyncio.start_server(
                lambda r, w, p=port, n=name: handle_honeypot(r, w, p, n), "0.0.0.0", port
            )
            factory_state["listening_ports"].append(port)
            asyncio.create_task(server.serve_forever())
        except Exception:
            pass

def start_icmp_sniffer():
    try:
        if os.name == "nt":
            host_ip = get_local_ips()[0]
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((host_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)

        while True:
            raw_data, _ = sock.recvfrom(65535)
            if len(raw_data) >= 20 and raw_data[9] == 1:
                src_ip = socket.inet_ntoa(raw_data[12:16])
                if src_ip not in factory_state["host_ips"] and not src_ip.startswith("127."):
                    icmp_type = raw_data[20] if len(raw_data) > 20 else 8
                    if icmp_type == 8:
                        register_network_event(src_ip, "ICMP", 0, "ICMP Ping Recon", is_heavy=False)
    except Exception:
        pass

@app.on_event("startup")
async def on_startup():
    asyncio.create_task(start_honeypots())
    threading.Thread(target=start_icmp_sniffer, daemon=True).start()

class LoginReq(BaseModel):
    operator_id: str
    password: str

class SimReq(BaseModel):
    scenario: str
    custom_temp: float = 64.0
    custom_pps: int = 14
    target_zone: str = "plc_core"

class AskReq(BaseModel):
    question: str

class ConfigReq(BaseModel):
    gemini_api_key: str = ""
    telegram_token: str = ""
    telegram_chat_id: str = ""
    active_sensor_ip: str = ""
    recon_severity: str = "WARNING"
    auto_defense: bool = False
    temp_threshold: int = 85

@app.get("/", response_class=HTMLResponse)
def index():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.post("/api/login")
def login(req: LoginReq):
    op = req.operator_id.strip()
    if op and len(req.password) >= 4:
        return {"token": make_token(op), "operator": op}
    raise HTTPException(status_code=401, detail="Yanlış məlumatlar")

@app.get("/api/config")
def get_cfg(authorization: str = Header(None)):
    verify_token(authorization)
    return {
        "has_gemini": bool(app_config.get("gemini_api_key")),
        "has_telegram": bool(app_config.get("telegram_token") and app_config.get("telegram_chat_id")),
        "telegram_chat_id": app_config.get("telegram_chat_id", ""),
        "active_sensor_ip": app_config.get("active_sensor_ip", factory_state["host_ips"][0]),
        "recon_severity": app_config.get("recon_severity", "WARNING"),
        "auto_defense": app_config.get("auto_defense", False),
        "temp_threshold": app_config.get("temp_threshold", 85)
    }

@app.post("/api/config")
def set_cfg(req: ConfigReq, authorization: str = Header(None)):
    verify_token(authorization)
    if req.gemini_api_key.strip():
        app_config["gemini_api_key"] = req.gemini_api_key.strip()
    if req.telegram_token.strip():
        app_config["telegram_token"] = req.telegram_token.strip()
    if req.telegram_chat_id.strip():
        app_config["telegram_chat_id"] = req.telegram_chat_id.strip()
    if req.active_sensor_ip.strip():
        app_config["active_sensor_ip"] = req.active_sensor_ip.strip()
        factory_state["active_sensor_ip"] = req.active_sensor_ip.strip()
    app_config["recon_severity"] = req.recon_severity
    app_config["auto_defense"] = req.auto_defense
    app_config["temp_threshold"] = req.temp_threshold
    save_config(app_config)
    return {"status": "saved"}

@app.post("/api/test-telegram")
def test_tg(authorization: str = Header(None)):
    verify_token(authorization)
    ok = send_telegram_alert(
        "NEXUS OT-Guard Test Bildirişi",
        "Telegram SOC xəbərdarlıq kanalı aktivləşdirildi. İndi şəbəkə və avadanlıq bildirişləri birbaşa buraya gələcək."
    )
    if not ok:
        raise HTTPException(status_code=400, detail="Telegram göndərilmədi. Bot Token və Chat ID-ni yoxlayın.")
    return {"status": "sent"}

@app.get("/api/state")
def get_state(authorization: str = Header(None)):
    verify_token(authorization)
    if factory_state["status"] == "NORMAL":
        factory_state["metrics"]["temperature"] = round(63.8 + random.uniform(-0.3, 0.4), 1)
        factory_state["metrics"]["modbus_pps"] = 14 + random.randint(-2, 2)
    return factory_state

@app.post("/api/simulate")
def simulate(req: SimReq, authorization: str = Header(None)):
    verify_token(authorization)
    for b in factory_state["buildings"].values():
        b["status"] = "ok"

    sc = req.scenario
    if sc == "recon_ping":
        register_network_event("172.19.93.14", "ICMP/TCP", 8080, "Perimetr Kəşfiyyat Skanı", is_heavy=False)
    elif sc == "cyber_plc":
        register_network_event("10.10.44.205", "Modbus-TCP", 502, "Modbus Write Register Flood", is_heavy=True)
    elif sc == "fault_cooling":
        factory_state["status"] = "CRITICAL"
        factory_state["status_text"] = "Kritik istilik: Soyutma Qülləsi B2 (97.6 °C)"
        factory_state["metrics"].update({"daily_output": 288, "downtime_min": 42, "defect_rate": 5.6, "oee": 65.2, "temperature": 97.6})
        factory_state["daily_history"][-1].update({"output": 288, "downtime": 42, "loss_pct": 5.6, "anomaly": True, "cause": "Soyutma B2 nasazlığı"})
        factory_state["buildings"]["cooling_b2"].update({"status": "danger", "metric": "97.6 °C", "detail": "Nasos filtrində 94% mexaniki tıxanma aşkarlandı."})
        factory_state["buildings"]["line_1"].update({"status": "warning", "metric": "1120 RPM", "detail": "Termal qoruma səbəbindən sürət azaldılıb."})
        factory_state["diagnosis"] = {
            "what_happened": "Soyutma Qülləsi B2-də temperatur 97.6°C həddini keçdiyi üçün İstehsalat Xətti #1 yavaşladılıb və gündəlik həcm 34% azalıb.",
            "possible_cause": "MEXANİKİ NASAZLIQ: Şəbəkə trafiki təmizdir. Təmir və sensor qeydləri B2 nasos filtrində tıxanma göstərir.",
            "what_to_check": "1) Ehtiyat klapanı (#Valve-B2) açın; 2) Xammal Anbarı A-dan F-402 filtrini dəyişdirin."
        }
        factory_state["agent_steps"] = [
            {"agent": "Agent 1 · Telemetry Monitor", "status": "Kritik", "text": "Soyutma B2 çıxış temperaturu 97.6°C həddini keçdi."},
            {"agent": "Agent 2 · Root-Cause Analyst", "status": "Diaqnoz Hazır", "text": "Kiber müdaxilə yoxdur — nasos filtrində mexaniki tıxanma təsdiqləndi."},
            {"agent": "Agent 3 · Autonomous Executor", "status": "Gözləyir", "text": "Ehtiyat klapan açılışı və Anbar A filtr sifarişi hazırdır."}
        ]
    elif sc == "spoof_warehouse":
        factory_state["status"] = "CRITICAL"
        factory_state["status_text"] = "Sensor Spoofing: Xammal Anbarı A"
        factory_state["metrics"].update({"daily_output": 342, "downtime_min": 25, "defect_rate": 4.1, "oee": 74.8})
        factory_state["daily_history"][-1].update({"output": 342, "downtime": 25, "loss_pct": 4.1, "anomaly": True, "cause": "Anbar A IoT Spoofing"})
        factory_state["buildings"]["warehouse_a"].update({"status": "danger", "metric": "ERP Fərqi -1.4t", "detail": "IoT çəki sensoru ilə ERP stoku arasında uyğunsuzluq."})
        factory_state["diagnosis"] = {
            "what_happened": "Xammal Anbarı A-dan xəttə axın dayanıb, lakin IoT sensoru anbarı dolu göstərir.",
            "possible_cause": "IOT SENSOR SPOOFING: Daxili IoT şlüzündən saxta telemetriya paketləri yeridilib.",
            "what_to_check": "1) Anbar A IoT şlüzünü karantinə alın; 2) Fiziki anbar sayımı aparın."
        }
    elif sc == "line2_jam":
        factory_state["status"] = "WARNING"
        factory_state["status_text"] = "Xəbərdarlıq: Robotik Qablaşdırma #2 kalibrasiya sapması"
        factory_state["metrics"].update({"daily_output": 395, "downtime_min": 14, "defect_rate": 2.9, "oee": 83.4})
        factory_state["buildings"]["line_2"].update({"status": "warning", "metric": "Optik Sapma", "detail": "Qablaşdırma konveyerində sensor gecikməsi."})
        factory_state["diagnosis"] = {
            "what_happened": "Robotik Qablaşdırma #2 xəttində məhsul itkisi 0.8%-dən 2.9%-ə qalxıb.",
            "possible_cause": "Optik kamera sensorunun kalibrasiya sürüşməsi.",
            "what_to_check": "Robotik Xətt #2 optik sensorunu sıfırlayın."
        }
    elif sc == "custom":
        is_crit = req.custom_temp > app_config.get("temp_threshold", 85) or req.custom_pps > 200
        factory_state["status"] = "CRITICAL" if is_crit else "WARNING"
        factory_state["status_text"] = f"Xüsusi Simulyasiya: {req.custom_temp}°C · {req.custom_pps} pkt/s"
        factory_state["metrics"].update({"temperature": req.custom_temp, "modbus_pps": req.custom_pps, "oee": 68.5 if is_crit else 86.0})
        z = req.target_zone if req.target_zone in factory_state["buildings"] else "plc_core"
        factory_state["buildings"][z].update({
            "status": "danger" if is_crit else "warning",
            "metric": f"{req.custom_temp}°C / {req.custom_pps}p/s",
            "detail": "Xüsusi simulyasiya parametrləri tətbiq olundu."
        })
        factory_state["diagnosis"] = {
            "what_happened": f"Seçilmiş zonada ({factory_state['buildings'][z]['name']}) temperatur {req.custom_temp}°C və paket axını {req.custom_pps} pkt/s səviyyəsinə çıxarıldı.",
            "possible_cause": "Simulyasiya laboratoriyasından manual parametr testi.",
            "what_to_check": "AI Bərpa düyməsi ilə sistemi normal rejimə qaytarın."
        }
    return factory_state

@app.post("/api/heal")
def heal_all(authorization: str = Header(None)):
    verify_token(authorization)
    factory_state["status"] = "NORMAL"
    factory_state["status_text"] = "Bütün 7 sənaye zonası stabil işləyir"
    factory_state["metrics"].update({
        "daily_output": 435, "downtime_min": 3, "defect_rate": 0.8, "oee": 97.4, "temperature": 63.8, "modbus_pps": 14
    })
    factory_state["daily_history"][-1].update({
        "output": 435, "downtime": 3, "loss_pct": 0.8, "anomaly": False, "cause": "AI Agent Bərpası (Stabil)"
    })
    factory_state["buildings"] = {
        "firewall_gw": {"id": "firewall_gw", "name": "OT Perimetr Firewall", "code": "FW-01", "status": "ok", "metric": "IDS/IPS Aktiv", "detail": "Perimetr şlüzü normal rejimdə paketləri filtrasiya edir."},
        "plc_core": {"id": "plc_core", "name": "SCADA / PLC Mərkəzi", "code": "PLC-CORE", "status": "ok", "metric": "14 pkt/s", "detail": "Modbus TCP və S7comm registrləri kilidlənib."},
        "warehouse_a": {"id": "warehouse_a", "name": "Xammal Anbarı A", "code": "WH-A", "status": "ok", "metric": "Stok 86%", "detail": "Çəki sensorları ilə ERP qalığı tam uyğundur."},
        "line_1": {"id": "line_1", "name": "İstehsalat Xətti #1", "code": "LINE-01", "status": "ok", "metric": "1450 RPM", "detail": "Gündəlik istehsal həcmi 435 ton səviyyəsindədir."},
        "line_2": {"id": "line_2", "name": "Robotik Qablaşdırma #2", "code": "LINE-02", "status": "ok", "metric": "98.4% Sürət", "detail": "Optik keyfiyyət nəzarəti xətasız işləyir."},
        "cooling_b2": {"id": "cooling_b2", "name": "Soyutma Qülləsi B2", "code": "COOL-B2", "status": "ok", "metric": "63.8 °C", "detail": "Soyutma konturu təzyiqi 4.3 bar, optimaldır."},
        "warehouse_b": {"id": "warehouse_b", "name": "Hazır Məhsul Anbarı B", "code": "WH-B", "status": "ok", "metric": "Brak 0.8%", "detail": "Yükləmə platforması və logistika hazır vəziyyətdədir."}
    }
    factory_state["diagnosis"] = {
        "what_happened": "AI Agent avtonom müdaxiləsi ilə bütün insidentlər aradan qaldırıldı və zavod yaşıl rejimə qaytarıldı.",
        "possible_cause": "Bütün şəbəkə və mexaniki parametrlər normal həddədir.",
        "what_to_check": "Növbə təhvil jurnalına avtomatik hesabat yazıldı. Əlavə əməliyyat tələb olunmur."
    }
    factory_state["agent_steps"] = [
        {"agent": "Agent 1 · Telemetry Monitor", "status": "Stabil", "text": "Bütün 7 zonadan gələn göstəricilər normallaşdı."},
        {"agent": "Agent 2 · Root-Cause Analyst", "status": "Tamamlandı", "text": "İnsident hesabatı arxivləşdirildi."},
        {"agent": "Agent 3 · Autonomous Executor", "status": "İcra Olundu", "text": "Bütün zonalar yaşıl iş rejiminə qaytarıldı."}
    ]
    return factory_state

def call_gemini_smart(api_key: str, prompt: str) -> str:
    candidates = ["gemini-2.5-flash", "gemini-2.0-flash", "gemini-flash-latest"]
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    last_err = ""

    for model in candidates:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        try:
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data["candidates"][0]["content"]["parts"][0]["text"]
        except Exception as e:
            code = getattr(e, "code", None)
            last_err = f"HTTP {code}" if code else str(e)
            if code == 404:
                continue
            if hasattr(e, "read"):
                try:
                    err_body = json.loads(e.read().decode("utf-8"))
                    last_err = err_body.get("error", {}).get("message", last_err)
                except Exception:
                    pass
            break

    if "404" in last_err:
        list_url = f"https://generativelanguage.googleapis.com/v1beta/models?key={api_key}"
        with urllib.request.urlopen(list_url, timeout=10) as resp:
            models_data = json.loads(resp.read().decode("utf-8"))
            for m in models_data.get("models", []):
                if "generateContent" in m.get("supportedGenerationMethods", []):
                    m_name = m["name"].replace("models/", "")
                    url = f"https://generativelanguage.googleapis.com/v1beta/models/{m_name}:generateContent?key={api_key}"
                    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=15) as r2:
                        d2 = json.loads(r2.read().decode("utf-8"))
                        return d2["candidates"][0]["content"]["parts"][0]["text"]

    raise RuntimeError(last_err or "Gemini API cavab vermədi")

@app.post("/api/ask")
def ask_ai_agent(req: AskReq, authorization: str = Header(None)):
    verify_token(authorization)
    question = req.question.strip()
    api_key = app_config.get("gemini_api_key", "").strip()
    snapshot = {
        "status": factory_state["status"],
        "metrics": factory_state["metrics"],
        "7_day_kpis": factory_state["daily_history"],
        "diagnosis": factory_state["diagnosis"],
        "recent_packets": factory_state["packet_events"][:6]
    }

    if api_key:
        prompt = (
            "Sən Sənaye 4.0 müəssisəsinin Baş AI Analitikisən (NEXUS OT-Guard). "
            "Aşağıdakı real-vaxt zavod datasını, 7 günlük istehsal KPI-larını və şəbəkə loglarını analiz edərək "
            "suala Azərbaycan dilində təbii, aydın və konkret rəqəmlərlə cavab ver.\n\n"
            f"DATA:\n{json.dumps(snapshot, ensure_ascii=False)}\n\nSUAL: {question}"
        )
        try:
            return {"answer": call_gemini_smart(api_key, prompt)}
        except Exception:
            pass

    q = question.lower()
    m = factory_state["metrics"]
    if any(k in q for k in ["salam", "necesen", "necəsən", "hi", "hello"]):
        return {"answer": f"Salam! NEXUS OT-Guard AI Analitiki aktivdir. Hazırda zavod '{factory_state['status']}' rejimindədir, gündəlik istehsal {m['daily_output']} ton, OEE göstəricisi isə {m['oee']}% təşkil edir."}
    if "dünən" in q or "01 dek" in q or "plc" in q:
        return {"answer": "01 Dekabr tarixində istehsal həcmi 308 tona düşüb (36 dəqiqə dayanma, 5.3% məhsul itkisi). Kök-səbəb: SCADA / PLC Mərkəzinə icazəsiz Modbus TCP paket axını səbəbindən xətt təhlükəsizlik rejiminə keçirilib."}
    if "28" in q or "soyutma" in q:
        return {"answer": "28 Noyabr tarixində istehsal həcmi 272 tona düşüb (49 dəqiqə dayanma, 6.5% itki). Kök-səbəb: Soyutma Qülləsi B2 nasos filtrində tıxanma baş verib; şəbəkə trafiki həmin gün normal olub."}
    if any(k in q for k in ["nmap", "ping", "ip", "hücum", "scan", "şəbəkə", "paket"]):
        if factory_state["packet_events"]:
            ev = factory_state["packet_events"][0]
            return {"answer": f"Son qeydə alınan şəbəkə aktivliyi: {ev['src_ip']} ünvanından {ev['proto']} (Port {ev['port'] or 'ICMP'}) üzərindən '{ev['type']}' aşkarlanıb (Risk səviyyəsi: {ev['severity']})."}
        return {"answer": "Hazırda xarici ping və ya port skanı qeydə alınmayıb. Bütün perimetr portları (502, 102, 2222, 8080, 44818) stabil izlənilir."}
    if any(k in q for k in ["hesabat", "vəziyyət", "ümumi", "oee", "istehsal"]):
        return {"answer": f"Ümumi Zavod Hesabatı ({factory_state['status']}): Gündəlik istehsal {m['daily_output']} ton, dayanma {m['downtime_min']} dəq, brak {m['defect_rate']}%, zavod OEE səmərəliliyi {m['oee']}% və Soyutma B2 temperaturu {m['temperature']}°C-dir."}
    return {"answer": f"Cari analiz ({factory_state['status']}): {factory_state['diagnosis']['what_happened']} Mümkün səbəb: {factory_state['diagnosis']['possible_cause']}"}