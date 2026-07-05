# URL Shield: Multi-Engine Safety Checker

A minimalist, high-performance dark-mode web application that scans URLs for threat intelligence indicators before you click them. Powered by a FastAPI backend and a dual-engine lookup framework.

## 🚀 Features
* **Dual-Engine Threat Intelligence:** Queries both **VirusTotal v3** (live sandbox execution & antivirus scanner aggregation) and **Google Safe Browsing API v5** simultaneously.
* **Smart Heuristics:** Automatically flags high-risk zero-day domain extensions (like `.site` and `.xyz`) if threat databases haven't cached them yet.
* **Secure Architecture:** Built with a decoupled Python backend to ensure private API credentials are never exposed to the client-side browser layout.

## 🛠️ Tech Stack
* **Frontend:** Vanilla HTML5, CSS3 (Custom Dark Theme), JavaScript (Async/Fetch API)
* **Backend:** Python 3.8+, FastAPI, Uvicorn, Requests, Python-Dotenv

## 📦 Local Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/url-safety-checker.git](https://github.com/YOUR_USERNAME/url-safety-checker.git)
   cd url-safety-checker
Set up a Virtual Environment:
Bash

python3 -m venv venv
source venv/bin/activate  # On Windows use: venv\Scripts\activate

Install Dependencies:
Bash

pip install fastapi uvicorn requests python-dotenv

Configure Environment Variables:
Create a .env file in the root directory:
code//

VT_API_KEY=your_virustotal_api_key_here

GOOGLE_API_KEY=your_google_safe_browsing_api_key_here

Run the Application:
Start the FastAPI development server:
Bash

    uvicorn main:app --reload

    Open index.html directly in your browser to start scanning links!

🔒 Security Notice

The .env configuration file containing private deployment credentials is explicitly ignored via .gitignore to prevent credential leakage in public repositories.
