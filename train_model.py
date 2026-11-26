import re
import pickle
import numpy as np
from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier

def extract_features(url):
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    parsed = urlparse(url)
    domain = parsed.netloc
    path = parsed.path

    # 1. URL Length
    url_length = len(url)
    # 2. Has IP Address in Domain (e.g., http://192.168.1.1/login)
    has_ip = 1 if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', domain) else 0
    # 3. Count of '@' symbol (redirects user)
    count_at = url.count('@')
    # 4. Count of hyphens '-' in domain (phishing domains use many hyphens)
    count_hyphen = domain.count('-')
    # 5. Count of subdomains (dots in domain)
    count_dots = domain.count('.')
    # 6. Uses HTTPS (1 = Safe, 0 = Unsecured HTTP)
    is_https = 1 if parsed.scheme == 'https' else 0
    # 7. Suspicious keywords in URL
    suspicious_words = ['login', 'verify', 'update', 'secure', 'account', 'banking', 'free', 'bonus', 'paypal', 'signin']
    has_suspicious_word = 1 if any(word in url.lower() for word in suspicious_words) else 0

    return [url_length, has_ip, count_at, count_hyphen, count_dots, is_https, has_suspicious_word]

# Training Dataset (Legitimate = 0, Phishing = 1)
safe_urls = [
    "https://www.google.com", "https://www.github.com/login", "https://www.microsoft.com/en-us",
    "https://www.wikipedia.org/wiki/Cybersecurity", "https://www.amazon.com/gp/css/homepage.html",
    "https://www.linkedin.com/feed/", "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.bbc.com/news", "https://www.stackoverflow.com/questions",
    "https://www.coursera.org/browse", "https://www.daad.de/en/", "https://www.ox.ac.uk/admissions",
    "https://www.apple.com/iphone/", "https://www.netflix.com/browse", "https://www.reddit.com/r/python/"
]

phishing_urls = [
    "http://192.168.1.45/paypal-login-verify/update.html", "http://secure-login-apple-id.com@verify-account.net",
    "http://update-your-banking-info-now.com/signin", "http://free-bonus-claim-paypal-account.xyz/login",
    "http://www.google.com.security-check-update.info/verify", "http://login-microsoft-online-secure-portal.com",
    "http://104.21.44.12/admin/bank-verify.php", "http://account-suspended-verify-immediately.net/login",
    "https://paypal-secure-update-account-info.com/signin", "http://amazon-prime-free-gift-claim-now.org/bonus",
    "http://verify-your-netflix-payment-details.com/update", "http://signin.ebay.com.account-security-alert.tk/",
    "http://secure-bankofamerica-login-portal.ga/verify", "http://free-iphone-winner-claim@malicious-site.ru",
    "http://webmail-login-verify-password-reset.cf/auth"
]

X = []
y = []

for u in safe_urls:
    X.append(extract_features(u))
    y.append(0)

for u in phishing_urls:
    X.append(extract_features(u))
    y.append(1)

X = np.array(X)
y = np.array(y)

# Train Random Forest Model
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X, y)

# Save Model
with open('phishing_model.pkl', 'wb') as f:
    pickle.dump(model, f)

print("Success! Model trained and saved as phishing_model.pkl")