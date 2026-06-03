document.addEventListener('DOMContentLoaded', async () => {
    const urlText = document.getElementById('url-text');
    const statusBox = document.getElementById('status-box');
    const confidenceText = document.getElementById('confidence-text');
    const threatText = document.getElementById('threat-text');

    // 1. Fetch active browser tab URL
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
        if (!tabs || tabs.length === 0) {
            urlText.textContent = "Unable to read active tab.";
            statusBox.className = "result-box malicious";
            statusBox.textContent = "SCAN ERROR";
            return;
        }

        const currentUrl = tabs[0].url;
        urlText.textContent = currentUrl;

        // Bypass scanning blank system pages
        if (currentUrl.startsWith('chrome://') || currentUrl.startsWith('edge://') || currentUrl.startsWith('about:')) {
            statusBox.className = "result-box safe";
            statusBox.textContent = "SYSTEM PAGE";
            confidenceText.textContent = "100%";
            threatText.textContent = "NONE";
            return;
        }

        try {
            // 2. Hit the running FastAPI Endpoint
            const response = await fetch('http://127.0.0.1:8000/predict', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ url: currentUrl })
            });

            if (!response.ok) {
                throw new Error("API backend failed to respond.");
            }

            const data = await response.json();

            // 3. Render API output to the UI dashboard variables
            confidenceText.textContent = (data.confidence * 100).toFixed(2) + "%";
            threatText.textContent = data.threat_level.toUpperCase();

            if (data.status === "malicious") {
                statusBox.className = "result-box malicious";
                statusBox.textContent = "MALICIOUS";
            } else {
                statusBox.className = "result-box safe";
                statusBox.textContent = "SAFE";
            }

        } catch (error) {
            console.error(error);
            statusBox.className = "result-box malicious";
            statusBox.textContent = "SERVER OFFLINE";
            confidenceText.textContent = "N/A";
            threatText.textContent = "ERR";
        }
    });
});