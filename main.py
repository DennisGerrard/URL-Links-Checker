import time 
import os
import base64
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

app = FastAPI()

# Enable CORS so your separate frontend files can communicate with the backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # For production, specify your exact local or hosting domain
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

VT_API_KEY = os.getenv("VT_API_KEY")

# Define data structure for incoming frontend payloads
class URLRequest(BaseModel):
    urlToCheck: str

@app.post("/api/check-url")
def check_url(payload: URLRequest):
    url_to_check = payload.urlToCheck
    
    if not url_to_check:
        raise HTTPException(status_code=400, detail="URL is required")
        
    # Track security flags across multiple systems
    is_dangerous = False
    combined_details = {
        "virus_total": {"malicious": 0, "suspicious": 0},
        "google_safe_browsing": "Clean"
    }

    # =======================================================
    # ENGINE 1: VIRUSTOTAL LIVE SCAN
    # =======================================================
    try:
        vt_headers = {"accept": "application/json", "x-apikey": VT_API_KEY}
        scan_payload = {"url": url_to_check}
        scan_response = requests.post("https://www.virustotal.com/api/v3/urls", data=scan_payload, headers=vt_headers)
        
        if scan_response.status_code == 200:
            analysis_id = scan_response.json()["data"]["id"]
            
            # Poll brief 2 times for live scanning execution results
            for _ in range(2):
                time.sleep(2)
                report_response = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers=vt_headers)
                if report_response.status_code == 200:
                    report_data = report_response.json()
                    stats = report_data["data"]["attributes"]["stats"]
                    combined_details["virus_total"] = stats
                    if stats.get("malicious", 0) > 0 or stats.get("suspicious", 0) > 0:
                        is_dangerous = True
                    if report_data["data"]["attributes"]["status"] == "completed":
                        break
    except Exception as e:
        print(f"VirusTotal engine tracking down error: {e}")

    # =======================================================
    # ENGINE 2: GOOGLE SAFE BROWSING (v5 Search Endpoint)
    # =======================================================
    try:
        google_url = f"https://safebrowsing.googleapis.com/v5/urls:search?key={os.getenv('GOOGLE_API_KEY')}"
        google_payload = {"url": url_to_check}
        google_headers = {"Content-Type": "application/json"}
        
        google_response = requests.post(google_url, json=google_payload, headers=google_headers)
        
        if google_response.status_code == 200:
            google_data = google_response.json()
            # If Google has matching records, the matches list dictionary won't be empty
            if "matches" in google_data or google_data:
                combined_details["google_safe_browsing"] = "Flagged Unsafe"
                is_dangerous = True
    except Exception as e:
        print(f"Google Safe Browsing tracking down error: {e}")

    # =======================================================
    # HEURISTICS & VERDICT OUTPUT GENERATION
    # =======================================================
    from urllib.parse import urlparse
    domain = urlparse(url_to_check).netloc

    # Catch zero-day unindexed domain schemes on known spam TLDs
    if (".site" in domain or ".xyz" in domain) and not is_dangerous:
        is_dangerous = True
        combined_details["heuristic_override"] = "Suspicious domain extension signature checked."

    safety_status = "Dangerous" if is_dangerous else "Safe"
    
    return {
        "url": url_to_check,
        "safetyStatus": safety_status,
        "details": combined_details
    }