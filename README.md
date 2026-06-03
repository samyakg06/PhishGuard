# PhishGuard: Multi-Layered Threat Intelligence & Hybrid Phishing Detection Ecosystem

PhishGuard is a zero-trust, real-time phishing interception and security operations center (SOC) analytics platform. The system leverages a deterministic-to-probabilistic cascade, routing suspicious network traffic through a live Cyber Threat Intelligence (CTI) gateway, active WHOIS forensics, and a fallback localized hybrid Machine Learning (XGBoost) model before visualizing the network telemetry on a high-fidelity dashboard.

---

## Technical Architecture & Pipeline

1. **Client-Side Interception:** A lightweight Chrome Extension captures outbound URLs before page load events occur.
2. **Asynchronous Orchestration:** Telemetry is dispatched to a localized FastAPI backend gateway.
3. **The Security Cascade:**
   - **Tier 1 (Reputation Gate):** Checks URLs against an optimized global whitelist.
   - **Tier 2 (Typosquatting Interceptor):** Evaluates hostnames against protected enterprise brand matrices to catch targeting lookalikes.
   - **Tier 3 (Live Forensics Feed):** Issues concurrent requests to global malware signatures (URLhaus endpoints) and executes WHOIS records parsing.
   - **Tier 4 (Hybrid ML Engine):** Zero-day payloads passing previous layers are evaluated using an Extreme Gradient Boosting (XGBoost) engine combining 21 dimensional lexical metrics and a 400-dimensional character N-gram NLP vector.
4. **Data Synchronization & Logging:** Metadata is stored inside a relational SQLite database structure.
5. **Analytics UI:** A modern React + Tailwind CSS dashboard handles 3-second continuous polling to draw real-time risk ratios and detection metrics using Recharts.

---

## Project Directory Layout

```text
PhishGuard/
├── dashboard/                  # React Frontend (Vite + Tailwind CSS v4 + Recharts)
│   ├── src/
│   │   ├── App.jsx             # Core UI Logic & Polling Framework
│   │   └── index.css           # Global CSS with Tailwind Directives
│   ├── vite.config.js          # Vite Build Configuration
│   └── package.json            # Frontend Dependencies
├── extension/                  # Chrome Extension Root
│   ├── manifest.json           # Interception Rules & Permissions
│   ├── popup.html              # Clean Interceptor Status View
│   └── popup.js                # Extension Core Execution Logic
├── app.py                      # FastAPI Backend Server & Security Orchestrator
├── train.py                    # XGBoost ML Training Pipeline
├── malicious_phish.csv         # Raw Phishing/Benign URL Dataset (~45 MB)
├── phishguard_baseline.pkl     # Pre-trained Model Binary & NLP Vectorizer
├── phishguard.db               # Relational Database Logs (Auto-generated at runtime)
├── PhishGuard_Report.pdf       # Project Architecture & Methodology Documentation
└── README.md                   # This file
```

---

## Getting Started (Local Setup)

Follow these steps **in order** to get PhishGuard running on your machine.

### Prerequisites

Make sure the following are installed on your system before proceeding:

| Tool       | Minimum Version | Download Link                                        |
|------------|-----------------|------------------------------------------------------|
| **Python** | 3.10+           | [python.org/downloads](https://www.python.org/downloads/) |
| **Node.js**| v18+            | [nodejs.org](https://nodejs.org/)                    |
| **Git**    | Any             | [git-scm.com](https://git-scm.com/)                 |

> **Note (Windows users):** If `xgboost` fails to install via pip, you may need to install the [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) first. Select the "Desktop development with C++" workload during installation.

---

### Step 1: Clone the Repository

```bash
git clone https://github.com/<your-username>/PhishGuard.git
cd PhishGuard
```

---

### Step 2: Set Up the Python Backend

#### 2a. Create a virtual environment

```bash
python -m venv .venv
```

#### 2b. Activate the virtual environment

**Windows (PowerShell):**
```powershell
.\.venv\Scripts\Activate.ps1
```

**Windows (Command Prompt):**
```cmd
.\.venv\Scripts\activate.bat
```

**macOS / Linux:**
```bash
source .venv/bin/activate
```

> You should see `(.venv)` appear at the beginning of your terminal prompt.

#### 2c. Install Python dependencies

```bash
pip install fastapi uvicorn pandas xgboost scikit-learn dnspython python-whois scipy joblib
```

---

### Step 3: Train the ML Model (Optional)

A pre-trained model (`phishguard_baseline.pkl`) is already included in the repository. **You can skip this step** unless you want to retrain the model from scratch.

To retrain:
```bash
python train.py
```

This parses `malicious_phish.csv`, constructs feature vectors, trains the XGBoost classifier, and outputs a new `phishguard_baseline.pkl`.

Expected output:
```
Final Model Accuracy: 98.57%
SUCCESS: Hybrid model saved to phishguard_baseline.pkl
```

---

### Step 4: Start the Backend API Server

With the virtual environment still activated, run:

```bash
python -m uvicorn app:app --reload --host 127.0.0.1 --port 8000
```

**Verify it works:** Open your browser and navigate to:
```
http://127.0.0.1:8000/health
```

You should see:
```json
{ "status": "online", "model_integrity": true }
```

> ⚠️ **Keep this terminal open.** The backend must remain running for the dashboard and extension to work.

---

### Step 5: Set Up and Launch the React Dashboard

Open a **new terminal window** (keep the backend running in the first one).

#### 5a. Navigate to the dashboard folder

```bash
cd dashboard
```

#### 5b. Install Node.js dependencies

```bash
npm install
```

> If you encounter peer dependency conflicts, run with the legacy flag:
> ```bash
> npm install --legacy-peer-deps
> ```

#### 5c. Start the development server

```bash
npm start
```

The dashboard will launch at:
```
http://localhost:3000
```

> If port 3000 is already in use, Vite will automatically assign the next available port (e.g., `3001`). Check the terminal output for the actual URL.

---

### Step 6: Install the Chrome Extension (Optional)

The Chrome Extension intercepts URLs in real-time as you browse and sends them to the backend for analysis.

1. Open Google Chrome and go to `chrome://extensions/`.
2. Toggle **Developer mode** ON (top-right corner).
3. Click **Load unpacked** (top-left).
4. Select the `extension/` folder from the cloned repository.
5. The PhishGuard icon will appear in your browser toolbar.

Once installed, every URL you visit will be automatically scanned. Results appear in:
- The **browser extension popup** (click the PhishGuard icon)
- The **FastAPI terminal** (live server logs)
- The **SOC Dashboard** (real-time charts and interception feed)

---

## Quick Start Summary

For those who want the fastest path to a running system, here are all the commands in sequence:

```bash
# 1. Clone and enter the project
git clone https://github.com/<your-username>/PhishGuard.git
cd PhishGuard

# 2. Set up Python backend
python -m venv .venv
# Windows PowerShell:   .\.venv\Scripts\Activate.ps1
# macOS/Linux:          source .venv/bin/activate
pip install fastapi uvicorn pandas xgboost scikit-learn dnspython python-whois scipy joblib

# 3. Start the backend (keep this terminal open)
python -m uvicorn app:app --reload --host 127.0.0.1 --port 8000

# --- Open a NEW terminal for the next steps ---

# 4. Set up and start the dashboard
cd dashboard
npm install
npm start
```

---

## SOC Dashboard Features

- **Dynamic Polling Layer:** Pulls raw SQLite row states every 3000ms natively without manual UI context reloads.
- **Threat Confidence Timeline:** Live chart plotting risk confidence scores over time using Recharts.
- **Data Validation & CSV Export:** Generates clean, structurally formatted log reports directly to disk with structural columns.
- **Dataset Feedback Injection Loop:** Clicking **Inject to DB** appends flagged zero-day target sequences back into the training matrix raw data files (`.csv`) for future pipeline recalculations.

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `No module named uvicorn` | Make sure you activated the virtual environment before installing packages. Run `pip install uvicorn` inside the venv. |
| `phishguard_baseline.pkl not found` | Run `python train.py` to generate the model file. |
| Backend health check fails | Ensure nothing else is using port 8000. Try `netstat -ano \| findstr :8000` (Windows) or `lsof -i :8000` (Mac/Linux). |
| Dashboard shows all zeros | The database is empty. Use the Chrome Extension to scan some URLs, or test the API directly via the Swagger docs at `http://127.0.0.1:8000/docs`. |
| `npm install` fails with peer dependency errors | Run `npm install --legacy-peer-deps` instead. |
| Port 3000 is already in use | Vite will auto-assign the next port. Check the terminal output for the actual URL. |
| `xgboost` installation fails on Windows | Install [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the "Desktop development with C++" workload. |

---

## API Endpoints Reference

| Method | Endpoint             | Description                              |
|--------|----------------------|------------------------------------------|
| `POST` | `/predict`           | Analyze a URL through the security cascade |
| `GET`  | `/api/logs`          | Retrieve scan history from the database  |
| `POST` | `/api/dataset/add`   | Inject a URL into the training dataset   |
| `GET`  | `/health`            | Check if the API server is online        |
| `GET`  | `/docs`              | Interactive Swagger API documentation    |

**Example — Scan a URL via cURL:**
```bash
curl -X POST http://127.0.0.1:8000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://login.paypal-secure.xyz"}'
```

---

## Creators & Project Authors

- **Dhiraj Adhikary**
- **Samyak Anil Gaikwad**
