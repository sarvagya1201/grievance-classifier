# model.py
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.naive_bayes import MultinomialNB
import re

# ---- Very small demo dataset (replace later with real data) ----
texts = [
    "I have not received my salary this month",
    "My accommodation is not maintained properly",
    "I want to transfer to another location",
    "I received a suspicious email asking to verify my password",
    "There was a fight and I need help",
    "Request for pension details"
]
labels = ["Salary Issue", "Accommodation", "Transfer", "Security", "Harassment", "Pension"]

# Train a tiny model for demo
vectorizer = CountVectorizer()
X = vectorizer.fit_transform(texts)
model = MultinomialNB()
model.fit(X, labels)

# Enhanced phishing heuristic
SHORT_URL_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"
]

def contains_url(text: str) -> bool:
    # simple url regex to detect http(s) links or domain-like patterns
    url_pattern = r"(https?://[^\s]+)|([a-zA-Z0-9.-]+\.[a-zA-Z]{2,6}/[^\s]*)"
    return re.search(url_pattern, text) is not None

def contains_short_url(text: str) -> bool:
    t = text.lower()
    for d in SHORT_URL_DOMAINS:
        if d in t:
            return True
    return False

def is_phishing(text: str) -> bool:
    t = text.lower()

    # 1) direct http/https links (very suspicious)
    if "http://" in t or "https://" in t or contains_url(t):
        return True

    # 2) common suspicious phrases
    suspicious_phrases = [
        "click here", "verify account", "verify your account", "password",
        "bank account", "login now", "enable macros", "double-click",
        "invoice", "attached", "otp", "one-time password", "urgent payment",
        "transfer immediately", "suspend", "account suspended", "provide credentials",
        "confirm your details", "security alert", "verify identity"
    ]
    for ph in suspicious_phrases:
        if ph in t:
            return True

    # 3) shortened/obscure URLs
    if contains_short_url(t):
        return True

    # 4) attachments / file instructions often used to deliver malware
    attachment_indicators = [".exe", ".zip", ".scr", ".bat", ".xlsm", "enable macros", "attachment", "open the attachment"]
    for a in attachment_indicators:
        if a in t:
            return True

    # 5) asking to share OTPs / codes
    if "send otp" in t or "share the otp" in t or re.search(r"\botp\b", t):
        return True

    # default: not flagged
    return False

def predict_category(text: str) -> str:
    X_test = vectorizer.transform([text])
    return model.predict(X_test)[0]

def analyze(text: str) -> dict:
    return {
        "category": predict_category(text),
        "potential_phishing": is_phishing(text)
    }
