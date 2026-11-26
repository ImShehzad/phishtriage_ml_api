from fastapi import FastAPI, Body
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from typing import List
import joblib
import re
from urllib.parse import urlparse
import ipaddress
from pathlib import Path


app = FastAPI(
    title="PhishTriage API",
    description="Email phishing detection and URL analysis API",
    version="1.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://localhost:3000",
        "http://localhost:3000",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)

# ============================================================
# MODEL LOADING
# ============================================================

MODEL_DIR = Path(__file__).resolve().parent.parent / "models" / "phase2_ml_baselines"
MODEL_PATH = MODEL_DIR / "linear_svm.joblib"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.joblib"

model = joblib.load(MODEL_PATH)
vectorizer = joblib.load(VECTORIZER_PATH)


# ============================================================
# REQUEST SCHEMA
# ============================================================

class EmailRequest(BaseModel):
    subject: str = ""
    body: str = ""


# ============================================================
# URL EXTRACTION
# ============================================================

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"]+|"
    r"www\.[^\s<>\"]+",
    re.IGNORECASE
)


def extract_urls(text: str) -> List[str]:
    """
    Extract URLs from email subject/body.
    Handles multiline email text.
    """

    if not text:
        return []

    urls = URL_PATTERN.findall(text)

    # Remove duplicate URLs while preserving order
    unique_urls = list(dict.fromkeys(urls))

    return unique_urls


# ============================================================
# URL ANALYSIS
# ============================================================

def analyze_url(url: str) -> dict:

    original_url = url

    # Add scheme for parsing www.example.com
    parsed_url = url

    if url.lower().startswith("www."):
        parsed_url = "http://" + url

    try:
        parsed = urlparse(parsed_url)

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""

    except Exception:
        return {
            "url": original_url,
            "risk": "HIGH",
            "score": 100,
            "reasons": ["Invalid or malformed URL"]
        }

    reasons = []
    score = 0

    # --------------------------------------------------------
    # HTTPS
    # --------------------------------------------------------

    if scheme == "http":
        score += 10
        reasons.append("Uses HTTP instead of HTTPS")

    # --------------------------------------------------------
    # IP ADDRESS
    # --------------------------------------------------------

    try:
        ipaddress.ip_address(hostname)
        score += 35
        reasons.append("URL uses an IP address instead of a domain")
    except ValueError:
        pass

    # --------------------------------------------------------
    # URL LENGTH
    # --------------------------------------------------------

    if len(original_url) > 150:
        score += 15
        reasons.append("Unusually long URL")

    # --------------------------------------------------------
    # @ SYMBOL
    # --------------------------------------------------------

    if "@" in original_url:
        score += 25
        reasons.append("URL contains @ symbol")

    # --------------------------------------------------------
    # MANY SUBDOMAINS
    # --------------------------------------------------------

    if hostname.count(".") >= 4:
        score += 15
        reasons.append("Large number of subdomains")

    # --------------------------------------------------------
    # SUSPICIOUS TLDs
    # --------------------------------------------------------

    suspicious_tlds = {
        ".xyz",
        ".top",
        ".click",
        ".buzz",
        ".work",
        ".zip",
        ".review",
        ".country",
        ".tk",
        ".ml",
        ".ga",
        ".cf"
    }

    if any(hostname.lower().endswith(tld) for tld in suspicious_tlds):
        score += 20
        reasons.append("Suspicious or frequently abused TLD")

    # --------------------------------------------------------
    # URL SHORTENERS
    # --------------------------------------------------------

    shorteners = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly"
    }

    if hostname.lower() in shorteners:
        score += 25
        reasons.append("URL shortening service detected")

    # --------------------------------------------------------
    # SUSPICIOUS CHARACTERS / ENCODING
    # --------------------------------------------------------

    if "%" in original_url:
        score += 10
        reasons.append("URL contains encoded characters")

    # --------------------------------------------------------
    # MANY HYPHENS
    # --------------------------------------------------------

    if hostname.count("-") >= 3:
        score += 10
        reasons.append("Domain contains multiple hyphens")

    # --------------------------------------------------------
    # SUSPICIOUS KEYWORDS
    # --------------------------------------------------------

    suspicious_keywords = [
        "login",
        "verify",
        "verification",
        "secure",
        "account",
        "update",
        "password",
        "signin",
        "bank",
        "payment",
        "wallet",
        "confirm"
    ]

    url_lower = original_url.lower()

    found_keywords = [
        keyword
        for keyword in suspicious_keywords
        if keyword in url_lower
    ]

    if found_keywords:
        score += 10
        reasons.append(
            "Contains suspicious keyword(s): "
            + ", ".join(found_keywords)
        )

    # --------------------------------------------------------
    # QUERY PARAMETERS
    # --------------------------------------------------------

    if len(query) > 100:
        score += 10
        reasons.append("Large number of URL query parameters")

    # --------------------------------------------------------
    # CAP SCORE
    # --------------------------------------------------------

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH"
    elif score >= 30:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {
        "url": original_url,
        "domain": hostname,
        "risk": risk,
        "score": score,
        "reasons": reasons
    }


# ============================================================
# COMBINED URL ANALYSIS
# ============================================================

def analyze_urls(text: str) -> dict:

    urls = extract_urls(text)

    analyzed_urls = [
        analyze_url(url)
        for url in urls
    ]

    if not analyzed_urls:
        return {
            "url_count": 0,
            "overall_risk": "NONE",
            "urls": []
        }

    scores = [
        item["score"]
        for item in analyzed_urls
    ]

    highest_score = max(scores)

    if highest_score >= 60:
        overall_risk = "HIGH"
    elif highest_score >= 30:
        overall_risk = "MEDIUM"
    else:
        overall_risk = "LOW"

    return {
        "url_count": len(analyzed_urls),
        "overall_risk": overall_risk,
        "urls": analyzed_urls
    }


# ============================================================
# EMAIL ML
# ============================================================

def predict_email(subject: str, body: str):

    combined_text = f"{subject}\n{body}"

    X = vectorizer.transform([combined_text])

    prediction = model.predict(X)[0]
    decision_score = float(model.decision_function(X)[0])

    if prediction == 1:
        label = "PHISHING"
    else:
        label = "BENIGN"

    return label, decision_score


# ============================================================
# HEALTH
# ============================================================

@app.get("/")
def root():

    return {
        "message": "PhishTriage API is running",
        "version": "1.1.0",
        "model": "TF-IDF + Linear SVM"
    }


@app.get("/health")
def health():

    return {
        "status": "healthy",
        "model_loaded": True
    }


# ============================================================
# PREDICT
# ============================================================

@app.post("/predict")
def predict_email_endpoint(request: EmailRequest):

    prediction, decision_score = predict_email(
        request.subject,
        request.body
    )

    # Analyze URLs in subject + body
    complete_email = f"{request.subject}\n{request.body}"

    url_analysis = analyze_urls(complete_email)

    # --------------------------------------------------------
    # Temporary V1 risk logic
    # --------------------------------------------------------

    if prediction == "PHISHING":

        if url_analysis["overall_risk"] == "HIGH":
            risk_level = "HIGH"

        elif decision_score >= 2:
            risk_level = "HIGH"

        else:
            risk_level = "MEDIUM"

    else:

        if url_analysis["overall_risk"] == "HIGH":
            risk_level = "MEDIUM"

        elif decision_score > -1:
            risk_level = "MEDIUM"

        else:
            risk_level = "LOW"

    return {
        "prediction": prediction,
        "risk_level": risk_level,
        "decision_score": round(decision_score, 4),
        "url_analysis": url_analysis,
        "model": "TF-IDF + Linear SVM"
    }


# ============================================================
# MULTILINE TEXT ENDPOINT
# ============================================================

@app.post("/predict-text")
def predict_plain_text(
    text: str = Body(..., media_type="text/plain")
):

    prediction, decision_score = predict_email(
        "",
        text
    )

    url_analysis = analyze_urls(text)

    if prediction == "PHISHING":

        if url_analysis["overall_risk"] == "HIGH":
            risk_level = "HIGH"
        elif decision_score >= 2:
            risk_level = "HIGH"
        else:
            risk_level = "MEDIUM"

    else:

        if url_analysis["overall_risk"] == "HIGH":
            risk_level = "MEDIUM"
        elif decision_score > -1:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

    return {
        "prediction": prediction,
        "risk_level": risk_level,
        "decision_score": round(decision_score, 4),
        "url_analysis": url_analysis,
        "model": "TF-IDF + Linear SVM"
    }