import joblib
import pandas as pd
import re
import os

# Base directory for models
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Load models
email_model      = joblib.load(os.path.join(BASE_DIR, "models", "email_model.pkl"))
email_vectorizer = joblib.load(os.path.join(BASE_DIR, "models", "email_vectorizer.pkl"))
url_model        = joblib.load(os.path.join(BASE_DIR, "models", "url_model.pkl"))
url_feature_cols = joblib.load(os.path.join(BASE_DIR, "models", "url_feature_cols.pkl"))

PHISHING_KEYWORDS = [
    "verify", "account", "suspended", "urgent", "security", "login", "password",
    "unauthorized", "confirm", "action required", "billing", "invoice", "payment"
]

def extract_url_features(url):
    from urllib.parse import urlparse
    parsed = urlparse(url)

    # Build features dictionary matching your trained model
    features = {
        'having_IPhaving_IP_Address': -1 if re.match(r'\d+\.\d+\.\d+\.\d+', parsed.netloc) else 1,
        'URLURL_Length':              -1 if len(url) > 75 else (0 if len(url) > 54 else 1),
        'Shortining_Service':         -1 if any(s in url for s in ['bit.ly','tinyurl','goo.gl','t.co']) else 1,
        'having_At_Symbol':           -1 if '@' in url else 1,
        'double_slash_redirecting':   -1 if url.count('//') > 1 else 1,
        'Prefix_Suffix':              -1 if '-' in parsed.netloc else 1,
        'having_Sub_Domain':          -1 if parsed.netloc.count('.') > 2 else (0 if parsed.netloc.count('.') == 2 else 1),
        'SSLfinal_State':             1 if parsed.scheme == 'https' else -1,
        'Domain_registeration_length': 1,
        'Favicon':                    1,
        'port':                       -1 if parsed.port else 1,
        'HTTPS_token':                -1 if 'https' in parsed.netloc else 1,
        'Request_URL':                1,
        'URL_of_Anchor':              -1,
        'Links_in_tags':              1,
        'SFH':                        -1,
        'Submitting_to_email':        -1 if 'mailto' in url else 1,
        'Abnormal_URL':               -1 if parsed.netloc not in url else 1,
        'Redirect':                   1,
        'on_mouseover':               1,
        'RightClick':                 1,
        'popUpWidnow':                1,
        'Iframe':                     1,
        'age_of_domain':              -1,
        'DNSRecord':                  -1 if any(x in parsed.netloc for x in ['xyz','tk','ml','ga','cf']) else 1,
        'web_traffic':                -1,
        'Page_Rank':                  -1,
        'Google_Index':               1,
        'Links_pointing_to_page':     -1,
        'Statistical_report':         -1 if any(x in parsed.netloc for x in ['xyz','tk','ml','ga','cf']) else 1,
    }
    return features

def predict_email(parsed):
    full_text = parsed["subject"] + " " + parsed["body"]
    reasons = []

    # 1. Email Content Analysis
    text_vector = email_vectorizer.transform([full_text])
    email_score = float(email_model.predict_proba(text_vector)[0][1])

    # Check for phishing keywords
    found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in full_text.lower()]
    if found_keywords:
        reasons.append(f"Contains urgent/suspicious keywords: {', '.join(found_keywords[:3])}")
    
    if email_score > 0.7:
        reasons.append("Email content structure matches known phishing patterns.")

    # 2. URL Analysis
    url_score = 0.0
    urls = parsed.get("urls", [])
    if not urls:
        urls = re.findall(r'https?://[^\s<>"]+', parsed["body"])

    if urls:
        url_probs = []
        for url in urls:
            try:
                feats = extract_url_features(url)
                df = pd.DataFrame([feats])[url_feature_cols]
                prob = float(url_model.predict_proba(df)[0][1])
                url_probs.append(prob)
                
                # Explainability triggers
                if len(url) > 75:
                    reasons.append(f"Suspiciously long URL detected: {url[:30]}...")
                if feats['having_IPhaving_IP_Address'] == -1:
                    reasons.append("URL contains raw IP address instead of domain.")
                if feats['Shortining_Service'] == -1:
                    reasons.append("Use of URL shortening service identified.")
            except:
                pass
        if url_probs:
            url_score = max(url_probs)

    # 3. Combined Logic
    combined_score = (0.6 * email_score) + (0.4 * url_score)
    
    # Final cleanup of reasons (deduplicate and limit)
    reasons = list(set(reasons))
    if not reasons and combined_score > 0.5:
        reasons.append("Complex behavioral patterns identified by AI.")
    elif not reasons:
        reasons.append("No immediate threats identified.")

    return {
        "email_score": round(email_score, 4),
        "url_score": round(url_score, 4),
        "combined_score": round(combined_score, 4),
        "reasons": reasons[:4] # Limit to top 4 reasons
    }