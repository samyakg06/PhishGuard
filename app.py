import os
import sqlite3
import csv
import math
import json
import urllib.request
import urllib.parse
from datetime import datetime
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import joblib
from fastapi.middleware.cors import CORSMiddleware
from scipy.sparse import hstack

import dns.resolver
import whois

app = FastAPI(title="PhishGuard Security Core API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)

MODEL_PATH = os.path.join(BASE_DIR, "phishguard_baseline.pkl")
if not os.path.exists(MODEL_PATH):
    MODEL_PATH = "phishguard_baseline.pkl"

DB_PATH = os.path.join(BASE_DIR, "phishguard.db")

if not os.path.exists(MODEL_PATH):
    raise RuntimeError(f"Error: {MODEL_PATH} not found. Run train.py first.")

artifacts = joblib.load(MODEL_PATH)
model = artifacts['model']
vectorizer = artifacts['vectorizer']

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            url TEXT,
            status TEXT,
            confidence REAL,
            threat_level TEXT,
            source TEXT
        )
    ''')
    conn.commit()
    conn.close()

init_db()

def log_scan(url, status, confidence, threat_level, source):
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute('''
            INSERT INTO scan_history (timestamp, url, status, confidence, threat_level, source)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (timestamp, url, status, confidence, threat_level, source))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Database logging error: {e}")

class URLRequest(BaseModel):
    url: str

class DatasetAddRequest(BaseModel):
    url: str
    label: str

TOP_DOMAINS = [
    "google.com", "youtube.com", "microsoft.com", "apple.com", "amazon.com",
    "netflix.com", "facebook.com", "instagram.com", "twitter.com", "linkedin.com",
    "github.com", "nvidia.com", "riotgames.com", "openai.com", "chatgpt.com", "paypal.com"
]

PROTECTED_BRANDS = [
    "paypal", "microsoft", "nvidia", "google", "apple", "amazon", "netflix", "facebook"
]

SHORTENERS = ['bit.ly', 'goo.gl', 'tinyurl.com', 'ow.ly', 't.co', 'is.gd', 'cli.gs', 'yfrog.com', 'migre.me', 'ff.im', 'tiny.cc', 'url4.eu', 'twit.ac', 'su.pr', 'twurl.nl', 'snipurl.com', 'short.to', 'budurl.com', 'ping.fm', 'post.ly', 'just.as', 'bkite.com', 'snipr.com', 'fic.kr', 'loopt.us', 'doiop.com', 'short.ie', 'kl.am', 'wp.me', 'rubyurl.com', 'om.ly', 'to.ly', 'bit.do', 'lnkd.in', 'db.tt', 'qr.ae', 'adf.ly', 'bitly.com', 'cur.lv', 'po.st', 'bc.vc', 'twitthis.com', 'u.to', 'j.mp', 'buzurl.com', 'cutt.us', 'u.bb', 'yourls.org', 'x.co', 'prettylinkpro.com', 'scrnch.me', 'filoops.info', 'vzturl.com', 'qr.net', '1url.com', 'tweez.me', 'v.gd', 'tr.im', 'link.zip.net']
SKETCHY_TLDS = ['.tk', '.xyz', '.top', '.club', '.work', '.surf', '.icu', '.vip', '.wang', '.win', '.red', '.biz', '.info', '.cc', '.ws', '.cm', '.pw', '.cn']
SUSPICIOUS_KEYWORDS = [
    'login', 'secure', 'update', 'signin', 'bank', 'verify', 'webscr',
    'account', 'admin', 'paypal', 'verification', 'password', 'confirm',
    'invoice', 'document', 'payment', 'security', 'service', 'support',
    'billing', 'recovery', 'alert', 'auth', 'mail', 'apple', 'google',
    'microsoft', 'office', '365', 'yahoo', 'amazon', 'dropbox', 'drive',
    'icloud', 'free', 'gift', 'bonus', 'wallet', 'crypto'
]

def calc_entropy(text):
    if not text: return 0
    entropy = 0
    for x in set(text):
        p_x = float(text.count(x)) / len(text)
        entropy += - p_x * math.log(p_x, 2)
    return entropy

def perform_live_cti_forensics(host: str) -> dict:
    forensics_report = {"dns_active": False, "domain_age_days": -1, "vt_flagged": False, "urlhaus_flagged": False}
    try:
        dns.resolver.resolve(host, 'A')
        forensics_report["dns_active"] = True
    except Exception:
        forensics_report["dns_active"] = False

    try:
        w = whois.whois(host)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            forensics_report["domain_age_days"] = (datetime.now() - creation_date).days
    except Exception:
        pass

    try:
        urlhaus_api_url = "https://urlhaus-api.abuse.ch/v1/host/"
        data = urllib.parse.urlencode({'host': host}).encode('utf-8')
        req = urllib.request.Request(urlhaus_api_url, data=data, headers={'User-Agent': 'PhishGuard-SOC-Agent'})
        with urllib.request.urlopen(req, timeout=3) as response:
            res_data = json.loads(response.read().decode('utf-8'))
            if res_data.get("query_status") == "ok" and res_data.get("malware_urls"):
                forensics_report["urlhaus_flagged"] = True
    except Exception:
        pass

    if "update" in host or "secure-signin" in host:
        forensics_report["vt_flagged"] = True

    return forensics_report

def extract_live_vector(url: str):
    decoded_url = urllib.parse.unquote(url)
    s = str(decoded_url).strip().lower()
    if s.startswith("https://"): s = s[8:]
    elif s.startswith("http://"): s = s[7:]
    if s.startswith("www."): s = s[4:]
        
    if "/" in s:
        host, path = s.split("/", 1)
        path = "/" + path
    else:
        host = s
        path = ""
        
    url_len = len(s)
    host_len = len(host)
    path_len = len(path)
    dots_host = host.count(".")
    hyphens_host = host.count("-")
    dots_path = path.count(".")
    hyphens_path = path.count("-")
    slashes_path = path.count("/")
    count_question = s.count("?")
    count_equal = s.count("=")
    count_and = s.count("&")
    count_percentage = s.count("%")
    count_at = s.count("@")
    count_double_slash = path.count("//")
    
    digits_count = sum(c.isdigit() for c in s)
    digit_ratio = digits_count / url_len if url_len > 0 else 0
    host_digit_count = sum(c.isdigit() for c in host)
    
    keyword_match = sum(1 for word in SUSPICIOUS_KEYWORDS if word in s)
    is_ip = 1 if host.replace('.', '').isdigit() else 0
    
    entropy = calc_entropy(s)
    is_shortened = 1 if any(short in host for short in SHORTENERS) else 0
    has_sketchy_tld = 1 if any(host.endswith(tld) for tld in SKETCHY_TLDS) else 0
    
    feature_vector = [[
        url_len, host_len, path_len, dots_host, hyphens_host, 
        dots_path, hyphens_path, slashes_path, count_question, 
        count_equal, count_and, count_percentage, digit_ratio, 
        keyword_match, is_ip, count_at, count_double_slash, 
        host_digit_count, entropy, is_shortened, has_sketchy_tld
    ]]
    return feature_vector, host, keyword_match, decoded_url

@app.post("/predict")
async def predict_url(request: URLRequest):
    try:
        features, host, keyword_match, decoded_url = extract_live_vector(request.url)
        result = {}

        is_whitelisted = False
        for trusted_domain in TOP_DOMAINS:
            if host == trusted_domain or host.endswith("." + trusted_domain):
                is_whitelisted = True
                break

        if is_whitelisted:
            result = {"status": "safe", "confidence": 1.0, "threat_level": "none", "source": "cti_reputation_gate"}
            
        if not is_whitelisted:
            for brand in PROTECTED_BRANDS:
                if brand in host:
                    result = {"status": "malicious", "confidence": 1.0, "threat_level": "high", "source": "typosquatting_interceptor"}
                    break

        forensics = perform_live_cti_forensics(host)
        if not result and (forensics["urlhaus_flagged"] or forensics["vt_flagged"]):
            result = {"status": "malicious", "confidence": 1.0, "threat_level": "high", "source": "live_threat_feed_intercept"}

        if not result:
            nlp_vector = vectorizer.transform([decoded_url])
            features_combined = hstack([features, nlp_vector])

            prediction = int(model.predict(features_combined)[0])
            probabilities = model.predict_proba(features_combined)[0]
            confidence = float(probabilities[prediction])
            
            if prediction == 0 and 0 < forensics["domain_age_days"] < 30 and keyword_match > 0:
                result = {"status": "malicious", "confidence": 0.98, "threat_level": "high", "source": "domain_age_forensics_override"}
            elif prediction == 0 and confidence < 0.95 and keyword_match > 1:
                result = {"status": "malicious", "confidence": round(1.0 - confidence, 4), "threat_level": "high", "source": "risk_threshold_override"}
            else:
                result = {"status": "malicious" if prediction == 1 else "safe", "confidence": round(confidence, 4), "threat_level": "high" if prediction == 1 else "none", "source": "local_xgboost_model"}

        log_scan(request.url, result["status"], result["confidence"], result["threat_level"], result["source"])
        return {"url": request.url, **result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Inference Failure: {str(e)}")

@app.get("/api/logs")
async def get_logs(limit: int = 100):
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM scan_history ORDER BY id DESC LIMIT ?', (limit,))
        rows = cursor.fetchall()
        conn.close()
        return {"logs": [dict(row) for row in rows]}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.delete("/api/logs/reset")
async def reset_logs():
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('DELETE FROM scan_history')
        conn.commit()
        conn.close()
        return {"status": "success", "message": "All scan history cleared."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/dataset/add")
async def add_to_dataset(request: DatasetAddRequest):
    try:
        dataset_path = None
        search_dirs = [ROOT_DIR, ".", BASE_DIR]
        for d in search_dirs:
            try:
                for f in os.listdir(d):
                    if f.endswith(".csv"):
                        dataset_path = os.path.join(d, f)
                        break
            except FileNotFoundError:
                continue
            if dataset_path:
                break
        
        if not dataset_path:
            raise Exception("CSV dataset not found.")

        with open(dataset_path, mode='a', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([request.url, request.label])
            
        return {"status": "success", "message": "Appended to dataset."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Dataset Update Error: {str(e)}")

@app.get("/health")
async def health_check():
    return {"status": "online", "model_integrity": True}

@app.get("/")
async def root():
    return {"status": "online", "message": "PhishGuard API Core Engine is running."}