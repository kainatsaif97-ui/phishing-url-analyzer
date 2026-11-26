import re
import pickle
import numpy as np
from urllib.parse import urlparse
from flask import Flask, render_template, request

app = Flask(__name__)

with open('phishing_model.pkl', 'rb') as f:
    model = pickle.load(f)

def analyze_url_details(url):
    original_url = url.strip()
    if not original_url.startswith(('http://', 'https://')):
        check_url = 'http://' + original_url
    else:
        check_url = original_url

    try:
        parsed = urlparse(check_url)
        domain = parsed.netloc
    except ValueError:
        domain = check_url.split('//', 1)[-1].split('/', 1)[0]
        parsed = None

    url_length = len(check_url)
    has_ip = 1 if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', domain) else 0
    count_at = check_url.count('@')
    count_hyphen = domain.count('-')
    count_dots = domain.count('.')
    is_https = 1 if (parsed and parsed.scheme == 'https') or check_url.lower().startswith('https://') else 0
    suspicious_words = ['login', 'verify', 'update', 'secure', 'account', 'banking', 'free', 'bonus', 'paypal', 'signin']
    found_words = [w for w in suspicious_words if w in check_url.lower()]
    has_suspicious_word = 1 if len(found_words) > 0 else 0

    features = np.array([[url_length, has_ip, count_at, count_hyphen, count_dots, is_https, has_suspicious_word]])

    prediction = model.predict(features)[0]
    probabilities = model.predict_proba(features)[0]
    confidence = round(max(probabilities) * 100, 2)

    reasons = []
    if parsed is None:
        reasons.append("Malformed or unusual URL/IPv6 syntax detected (often used to bypass basic filters).")

    if is_https == 0:
        reasons.append("Unsecured HTTP connection (No SSL/HTTPS detected).")
    else:
        reasons.append("Encrypted HTTPS protocol is active.")

    if has_ip == 1:
        reasons.append("Uses raw IP address instead of a standard domain name (High Risk).")
    if count_at > 0:
        reasons.append("Contains '@' symbol, often used to obscure the real destination.")
    if count_hyphen >= 2:
        reasons.append(f"Multiple hyphens ({count_hyphen}) in domain name, common in spoofed links.")
    if count_dots > 3:
        reasons.append(f"Excessive subdomains ({count_dots} dots), mimicking legitimate sites.")
    if url_length > 65:
        reasons.append(f"Unusually long URL ({url_length} characters) to hide malicious parameters.")
    if found_words:
        reasons.append(f"Contains sensitive trigger keywords: {', '.join(found_words)}.")

    if not reasons:
        reasons.append("Domain structure and length appear clean and normal.")

    return {
        "url": original_url,
        "is_phishing": bool(prediction == 1),
        "confidence": confidence,
        "reasons": reasons,
        "metrics": {
            "Length": f"{url_length} chars",
            "Protocol": "HTTPS" if is_https else "HTTP (Unsafe)",
            "Subdomains": count_dots,
            "Hyphens": count_hyphen
        }
    }

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    if request.method == 'POST':
        url_input = request.form.get('url', '')
        if url_input.strip():
            result = analyze_url_details(url_input)
    return render_template('index.html', result=result)

if __name__ == '__main__':
    app.run(debug=True)