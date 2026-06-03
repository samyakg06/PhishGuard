# PhishGuard — Technical Demo Script

This script provides a straightforward workflow for recording the PhishGuard project from start to finish.

---

### Step 1: Model Training
**Caption on screen:** `1. Training the Hybrid XGBoost Model`

**Actions to record:**
1. Open terminal in the `PhishGuard-main` folder.
2. Run `python train.py`.
3. Highlight the final output: `Final Model Accuracy: 98.57%`.

---

### Step 2: Backend API Launch
**Caption on screen:** `2. Launching FastAPI Core Engine`

**Actions to record:**
1. In the terminal, run `python -m uvicorn app:app --reload --host 127.0.0.1 --port 8000`.
2. Open Chrome and visit `http://127.0.0.1:8000/health`.
3. Show the JSON response confirming the API is active.

---

### Step 3: URL Interception (Chrome Extension)
**Caption on screen:** `3. Client-Side Interception (Extension)`

**Actions to record:**
*Arrange Chrome on the left and the FastAPI terminal on the right so logs are visible.*
1. Open the PhishGuard Chrome extension popup to show it is enabled.
2. Visit a safe URL (e.g., `github.com`). Show it loads normally and logs as `SAFE` in the terminal.
3. Visit a typosquatting URL (e.g., `http://login.paypal-secure.xyz`). Show the terminal log it as `MALICIOUS` (typosquatting).
4. Visit an IP-based suspicious URL (e.g., `http://192.168.1.50/update`). Show the terminal log it as `MALICIOUS` (XGBoost fallback).

---

### Step 4: SOC Dashboard
**Caption on screen:** `4. Real-time SOC Dashboard`

**Actions to record:**
1. Open the React dashboard at `http://localhost:3000` (or `3001` if Vite picked another port).
2. Show the top statistics metrics (Total Scans, Malicious, Safe).
3. Hover over the Threat Confidence Timeline chart to show the data points.
4. Scroll down to the Recent Interceptions feed showing the URLs you just tested.

---

### Step 5: Analyst Workflow (Database Injection & CSV Export)
**Caption on screen:** `5. Dataset Feedback Loop & Export`

**Actions to record:**
1. In the Recent Interceptions list, click the **"Inject to DB"** button next to a URL.
2. Click OK on the browser alert popup.
3. Click the **"Export CSV"** button at the top right of the dashboard.
4. Open the downloaded `phishguard_export.csv` file to show the structured log data.

---

### Step 6: Code Structure
**Caption on screen:** `6. Code Architecture`

**Actions to record:**
1. Briefly open `app.py` in your code editor to show the 4-tier pipeline logic.
2. Open `train.py` to show the feature extraction code.
3. Open `dashboard/src/App.jsx` to show the React UI polling logic.
