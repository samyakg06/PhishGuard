import os
import math
import joblib
import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from sklearn.feature_extraction.text import TfidfVectorizer
from scipy.sparse import hstack

print("Loading dataset...")
csv_files = [f for f in os.listdir() if f.endswith(".csv")]

if not csv_files:
    print("ERROR: No CSV file found in the execution directory.")
    exit()

csv_filename = csv_files[0]
print(f"Using dataset: {csv_filename}")
df = pd.read_csv(csv_filename)

url_col = "url"
label_col = "type" if "type" in df.columns else "label"

print("Mapping target labels...")
df["target"] = (
    df[label_col].astype(str).apply(lambda x: 0 if x.strip().lower() == "benign" else 1)
)

print("Extracting 21-dimensional advanced heuristic matrix...")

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

def extract_advanced_vector(url):
    s = str(url).strip().lower()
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
    
    return [
        url_len, host_len, path_len, dots_host, hyphens_host, 
        dots_path, hyphens_path, slashes_path, count_question, 
        count_equal, count_and, count_percentage, digit_ratio, 
        keyword_match, is_ip, count_at, count_double_slash, 
        host_digit_count, entropy, is_shortened, has_sketchy_tld
    ]

raw_urls = df[url_col].values
X_heuristics = pd.DataFrame([extract_advanced_vector(u) for u in raw_urls])

print("Extracting 400-dimensional NLP character vectors...")
vectorizer = TfidfVectorizer(analyzer='char', ngram_range=(2, 4), max_features=400)
X_nlp = vectorizer.fit_transform(raw_urls)

print("Fusing feature matrices...")
X_combined = hstack([X_heuristics.values, X_nlp])
y = df["target"]

print("Splitting dataset into train/test sets...")
X_train, X_test, y_train, y_test = train_test_split(X_combined, y, test_size=0.2, random_state=42)

print("Training hybrid XGBoost engine...")
model = xgb.XGBClassifier(
    eval_metric='logloss',
    max_depth=10,
    n_estimators=300,
    learning_rate=0.15,
    subsample=0.9,
    colsample_bytree=0.9,
    n_jobs=-1
)
model.fit(X_train, y_train)

print("Evaluating final pipeline performance...")
preds = model.predict(X_test)
acc = accuracy_score(y_test, preds)

print(f"\n--- EVALUATION METRICS ---")
print(f"Final Model Accuracy: {acc * 100:.2f}%")

print("\nSerializing updated model binary and NLP vectorizer...")
joblib.dump({'model': model, 'vectorizer': vectorizer}, "phishguard_baseline.pkl")
print("SUCCESS: Hybrid model saved to phishguard_baseline.pkl")