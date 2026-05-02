import imaplib
import email
import time
import re
import os
import json
from datetime import datetime
from bs4 import BeautifulSoup
import predict  # Import our enhanced prediction module

import os
import json
from dotenv import load_dotenv

# =============================================
# Paths
# =============================================
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HISTORY_FILE = os.path.join(BASE_DIR, "app", "history.json")
CONFIG_FILE = os.path.join(BASE_DIR, "app", "config.json")
ENV_FILE = os.path.join(BASE_DIR, ".env")
LOG_FILE = os.path.join(BASE_DIR, "app", "watcher.log")

def log_event(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    formatted = f"[{timestamp}] {message}\n"
    print(formatted.strip())
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(formatted)
            f.flush()
    except Exception as e:
        print(f"Logging failed: {e}")

# Load environment variables
load_dotenv(ENV_FILE)

current_error = None

def load_config():
    # Start with defaults
    config = {
        "email": "",
        "password": "",
        "interval": 30,
        "phishing_threshold": 0.70,
        "suspicious_threshold": 0.50
    }

    # 1. Load config.json (Highest Priority)
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, 'r') as f:
                json_config = json.load(f)
                for key in config:
                    if json_config.get(key):
                        val = json_config[key]
                        if key == 'interval':
                            config[key] = int(val)
                        elif key in ['phishing_threshold', 'suspicious_threshold']:
                            config[key] = float(val)
                        elif isinstance(val, str):
                            config[key] = val.strip()
                        else:
                            config[key] = val
    except:
        pass

    # 2. Fallback to .env (Only if still empty)
    if not config["email"]: config["email"] = os.getenv("GMAIL_USER", "").strip()
    if not config["password"]: config["password"] = os.getenv("GMAIL_PASSWORD", "").strip()
        
    return config

def save_to_history(entry):
    try:
        history = []
        if os.path.exists(HISTORY_FILE):
            with open(HISTORY_FILE, 'r') as f:
                history = json.load(f)
        
        history.append(entry)
        if len(history) > 500:
            history = history[-500:]
            
        with open(HISTORY_FILE, 'w') as f:
            json.dump(history, f, indent=2)
    except Exception as e:
        print(f"❌ Error saving to history: {e}")

# =============================================
# Main Watcher Functions
# =============================================
def parse_email(raw_bytes):
    msg = email.message_from_bytes(raw_bytes)
    subject = msg.get("Subject", "No Subject")
    sender = msg.get("From", "Unknown")

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body = part.get_payload(decode=True).decode(errors="ignore")
                break
            elif part.get_content_type() == "text/html":
                html = part.get_payload(decode=True).decode(errors="ignore")
                body = BeautifulSoup(html, "html.parser").get_text()
                break
    else:
        body = msg.get_payload(decode=True).decode(errors="ignore")

    urls = re.findall(r'https?://[^\s<>"]+', body)
    return {"subject": subject, "sender": sender, "body": body, "urls": urls}

def check_new_emails(mail, config):
    try:
        mail.select("inbox")
        _, data = mail.search(None, "UNSEEN")
        email_ids = data[0].split()
    except Exception as e:
        log_event(f"⚠️ Search/Select failed: {e}")
        raise e

    if not email_ids:
        return 0

    count = 0
    for uid in email_ids:
        try:
            log_event(f"🔍 Analyzing email UID: {uid.decode()}")
            _, msg_data = mail.fetch(uid, "(RFC822)")
            raw_bytes = msg_data[0][1]
            parsed = parse_email(raw_bytes)
            
            # Use our enhanced predict module
            results = predict.predict_email(parsed)
            combined_score = results["combined_score"]
            
            if combined_score > config['phishing_threshold']:
                result = "PHISHING"
            elif combined_score > config['suspicious_threshold']:
                result = "SUSPICIOUS"
            else:
                result = "SAFE"

            entry = {
                "sender": parsed['sender'],
                "subject": parsed['subject'],
                "result": result,
                "email_score": results["email_score"],
                "url_score": results["url_score"],
                "combined_score": combined_score,
                "reasons": results["reasons"],
                "urls": parsed['urls'],
                "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            
            save_to_history(entry)
            count += 1
            log_event(f"📧 Processed: {parsed['sender']} -> {result}")
        except Exception as e:
            log_event(f"❌ Error processing email {uid}: {e}")

    return count

def start_watching(stop_event=None):
    global current_error
    log_event("👀 Watcher process starting...")
    current_error = None
    config = load_config()
    
    if not config['email'] or not config['password']:
        current_error = "Credentials missing"
        log_event("❌ Email credentials not configured")
        return

    try:
        log_event(f"Attempting connection for {config['email']}...")
        mail = imaplib.IMAP4_SSL("imap.gmail.com")
        mail.login(config['email'], config['password'])
        log_event("✅ Connected to Gmail successfully!")
    except Exception as e:
        current_error = str(e)
        log_event(f"❌ Failed to connect to Gmail: {e}")
        return

    while True:
        if stop_event and stop_event.is_set():
            log_event("🛑 Watcher stopping due to signal.")
            break
            
        try:
            count = check_new_emails(mail, config)
            if count > 0:
                log_event(f"Found and processed {count} new emails.")
            time.sleep(config.get('interval', 30))
        except Exception as e:
            current_error = f"Loop error: {e}"
            log_event(f"❌ Watcher loop error: {e}")
            try:
                mail = imaplib.IMAP4_SSL("imap.gmail.com")
                mail.login(config['email'], config['password'])
                log_event("🔄 Reconnected after error.")
            except:
                time.sleep(60)

if __name__ == "__main__":
    start_watching()