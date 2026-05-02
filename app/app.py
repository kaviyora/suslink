from flask import Flask, render_template, jsonify, request, redirect, url_for
import json
import os
import threading
import sys
import re
from dotenv import load_dotenv
from datetime import datetime

# Add src to path
sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))
import watcher
import predict

app = Flask(__name__)

# ── Configuration ────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HISTORY_FILE = os.path.join(BASE_DIR, "app", "history.json")
CONFIG_FILE  = os.path.join(BASE_DIR, "app", "config.json")
ENV_FILE     = os.path.join(BASE_DIR, ".env")

# Load environment variables
load_dotenv(ENV_FILE)

# ── State Management ─────────────────────────────
watcher_thread = None
stop_event = threading.Event()
watcher_error = None

def start_watcher():
    global watcher_thread, stop_event
    if watcher_thread and watcher_thread.is_alive():
        return False
    stop_event.clear()
    watcher_thread = threading.Thread(target=watcher.start_watching, args=(stop_event,), daemon=True)
    watcher_thread.start()
    return True

def stop_watcher():
    global watcher_thread, stop_event
    if watcher_thread and watcher_thread.is_alive():
        stop_event.set()
        return True
    return False

# ── Persistence Helpers ──────────────────────────
def get_config():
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

def get_data(file_path, default):
    try:
        if os.path.exists(file_path):
            with open(file_path, 'r') as f:
                return json.load(f)
    except:
        pass
    return default

def save_history(entry):
    try:
        history = get_data(HISTORY_FILE, [])
        history.append(entry)
        if len(history) > 500:
            history = history[-500:]
        with open(HISTORY_FILE, 'w') as f:
            json.dump(history, f, indent=2)
        return True
    except:
        return False

# ── Routes ───────────────────────────────────────

@app.route('/')
def index():
    history = get_data(HISTORY_FILE, [])
    total = len(history)
    phishing = len([h for h in history if h['result'] == 'PHISHING'])
    suspicious = len([h for h in history if h['result'] == 'SUSPICIOUS'])
    safe = total - phishing - suspicious
    
    return render_template('dashboard.html', 
                         history=history, 
                         total=total, 
                         phishing=phishing, 
                         suspicious=suspicious, 
                         safe=safe,
                         is_watching=(watcher_thread and watcher_thread.is_alive()))

@app.route('/scanner')
def scanner():
    return render_template('scanner.html', is_watching=(watcher_thread and watcher_thread.is_alive()))

@app.route('/history')
def history():
    return render_template('history.html', history=get_data(HISTORY_FILE, []))

@app.route('/settings')
def settings():
    return render_template('settings.html', config=get_config(), saved=request.args.get('saved'))

@app.route('/logs')
def view_logs():
    LOG_FILE = os.path.join(BASE_DIR, "app", "watcher.log")
    try:
        if os.path.exists(LOG_FILE):
            with open(LOG_FILE, 'r') as f:
                content = f.read()
            return f"<pre style='background:#0b0f1a;color:#7c3aed;padding:20px;font-family:monospace;'>{content}</pre>"
        return "No logs found yet. Start the watcher first."
    except:
        return "Error reading logs."

@app.route('/save-settings', methods=['POST'])
def save_settings():
    config = {
        "email": request.form.get('email', '').strip(),
        "password": request.form.get('password', '').strip(),
        "interval": int(request.form.get('interval', 30)),
        "phishing_threshold": float(request.form.get('phishing_threshold', 0.70)),
        "suspicious_threshold": float(request.form.get('suspicious_threshold', 0.50))
    }
    
    with open(CONFIG_FILE, 'w') as f:
        json.dump(config, f, indent=2)
    
    # Restart or start watcher with new config
    if watcher_thread and watcher_thread.is_alive():
        stop_watcher()
    
    if config.get('email') and config.get('password'):
        start_watcher()
        
    return redirect(url_for('settings', saved=True))

# ── API Endpoints ────────────────────────────────

@app.route('/api/stats')
def api_stats():
    history = get_data(HISTORY_FILE, [])
    total = len(history)
    phishing = len([h for h in history if h['result'] == 'PHISHING'])
    suspicious = len([h for h in history if h['result'] == 'SUSPICIOUS'])
    return jsonify({
        "total": total,
        "phishing": phishing,
        "suspicious": suspicious,
        "safe": total - phishing - suspicious,
        "is_watching": (watcher_thread and watcher_thread.is_alive()),
        "watcher_error": watcher.current_error
    })

@app.route('/api/history')
def api_history():
    return jsonify(get_data(HISTORY_FILE, []))

@app.route('/api/watcher/<action>')
def control_watcher(action):
    if action == 'start':
        success = start_watcher()
    elif action == 'stop':
        success = stop_watcher()
    else:
        return jsonify({"error": "Invalid action"}), 400
    return jsonify({"success": success, "is_watching": (watcher_thread and watcher_thread.is_alive())})

@app.route('/scan', methods=['POST'])
def scan_manual():
    data = request.json
    parsed = {
        "subject": data.get('subject', ''),
        "body": data.get('body', ''),
        "sender": "Manual Probe",
        "urls": re.findall(r'https?://[^\s<>"]+', data.get('body', ''))
    }
    
    results = predict.predict_email(parsed)
    config = get_config()
    
    if results["combined_score"] > config.get('phishing_threshold', 0.7):
        result = "PHISHING"
    elif results["combined_score"] > config.get('suspicious_threshold', 0.5):
        result = "SUSPICIOUS"
    else:
        result = "SAFE"
        
    entry = {
        "sender": parsed['sender'],
        "subject": parsed['subject'],
        "result": result,
        "email_score": results["email_score"],
        "url_score": results["url_score"],
        "combined_score": results["combined_score"],
        "reasons": results["reasons"],
        "urls": parsed['urls'],
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    save_history(entry)
    
    return jsonify({
        "result": result,
        **results
    })

if __name__ == '__main__':
    # Auto-start if configured
    cfg = get_config()
    if cfg.get('email') and cfg.get('password'):
        start_watcher()
        
    app.run(debug=True, port=5000, use_reloader=False)