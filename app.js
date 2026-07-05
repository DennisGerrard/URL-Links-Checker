async function checkURL() {
    const urlInput = document.getElementById('urlInput').value;
    const resultBox = document.getElementById('resultBox');
    
    if (!urlInput) {
        return alert("Please paste a URL first!");
    }
    
    // Reset and show status box
    resultBox.style.display = 'block';
    resultBox.className = 'result';
    resultBox.innerText = "Analyzing...";

    try {
        // Targets your local FastAPI application endpoint
        const response = await fetch('http://127.0.0.1:8000/api/check-url', {
            method: 'POST',
            headers: { 
                'Content-Type': 'application/json' 
            },
            body: JSON.stringify({ urlToCheck: urlInput })
        });
        
        const data = await response.json();

        if (!response.ok) {
            resultBox.innerText = data.detail || "Error analyzing URL.";
            return;
        }

        // Dynamically alter the layout styling based on API response metrics
        if (data.safetyStatus === 'Dangerous') {
            resultBox.className = 'result dangerous';
            resultBox.innerHTML = `⚠️ DANGEROUS!<br>Flags: Malicious (${data.details.malicious}), Suspicious (${data.details.suspicious})`;
        } else {
            resultBox.className = 'result safe';
            resultBox.innerHTML = `✅ Link Appears Safe<br>Clean scan from available engines.`;
        }
        
    } catch (err) {
        resultBox.innerText = "Error connecting to Python backend.";
        console.error("Fetch error: ", err);
    }
}