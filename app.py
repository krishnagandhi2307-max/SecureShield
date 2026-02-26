from flask import Flask, render_template, request
import requests
import socket
import time
from urllib.parse import urlparse

app = Flask(__name__)

# -----------------------------
# Helper: Extract hostname safely
# -----------------------------
def extract_host(url):
    parsed_url = urlparse(url)
    return parsed_url.netloc

# -----------------------------
# Port Scanner
# -----------------------------
def check_port(host, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((host, port))
        sock.close()
        return "Open ✅" if result == 0 else "Closed ❌"
    except:
        return "Error"

# -----------------------------
# Main Scanner Function
# -----------------------------
def scan_website(url):
    report = {}
    risk_score = 0

    try:
        start_time = time.time()
        response = requests.get(url, timeout=5)
        end_time = time.time()

        response_time = round((end_time - start_time), 3)
        report["Response Time (seconds)"] = response_time

        # HTTPS Check
        if url.startswith("https"):
            report["HTTPS Status"] = "Secure (HTTPS Enabled) ✅"
        else:
            report["HTTPS Status"] = "Not Secure (HTTP) ❌"
            risk_score += 2

        headers = response.headers

        # Security Headers Check
        security_headers = [
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-XSS-Protection",
            "Strict-Transport-Security"
        ]

        for header in security_headers:
            if header in headers:
                report[header] = "Present ✅"
            else:
                report[header] = "Missing ❌"
                risk_score += 1

        # Extract Host for Port Scanning
        host = extract_host(url)

        # Common Ports
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443]

        report["--- Port Scan Results ---"] = ""

        for port in common_ports:
            port_status = check_port(host, port)
            report[f"Port {port}"] = port_status

        # Risk Level Calculation
        if risk_score <= 2:
            report["Risk Level"] = "Low"
        elif risk_score <= 5:
            report["Risk Level"] = "Medium"
        else:
            report["Risk Level"] = "High"

    except Exception as e:
        report["Error"] = f"Scan failed: {str(e)}"

    return report

# -----------------------------
# Route
# -----------------------------
@app.route("/", methods=["GET", "POST"])
def index():
    report = None

    if request.method == "POST":
        url = request.form["url"]

        # Auto add https if user forgets
        if not url.startswith("http"):
            url = "https://" + url

        report = scan_website(url)

    return render_template("index.html", report=report)

# -----------------------------
# Run App
# -----------------------------
if __name__ == "__main__":
    app.run(debug=True)
