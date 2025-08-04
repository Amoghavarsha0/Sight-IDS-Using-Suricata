import sys
import os
import json
import requests
from flask import Flask, render_template
from collections import deque

# --- Alert deduplication buffer ---
sent_alerts = deque(maxlen=50)  # store last 50 alert hashes to avoid duplicates

# --- Import local threat scoring function ---
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from core.threat_score import calculate_threat_score

# --- Telegram Bot Setup ---
BOT_TOKEN = '8440764017:AAHHnhPGEtKkKSLg2dzb600Mg3JHyh1amCk'
CHAT_ID = '7435917650'

def send_telegram_alert(message):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    data = {"chat_id": CHAT_ID, "text": message}
    try:
        requests.post(url, data=data)
    except Exception as e:
        print("Telegram error:", e)

# --- Flask Setup ---
app = Flask(__name__)

@app.route('/')
def index():
    alerts = []
    try:
        with open('/var/log/suricata/eve.json', 'r') as f:
            for line in f:
                if '"alert"' in line:
                    alert = json.loads(line)
                    alert['threat_score'] = calculate_threat_score(alert)
                    alerts.append(alert)

                    # Telegram deduplication logic
                    if alert['threat_score'] >= 1:
                        sig = f"{alert['alert']['signature_id']}-{alert['src_ip']}"
                        if sig not in sent_alerts:
                            print(f"[+] Sending Telegram alert for {alert['alert']['signature']} from {alert['src_ip']} to {alert['dest_ip']}")
                            send_telegram_alert(
                                f"🚨 High-Risk Alert!\nSignature: {alert['alert']['signature']}\n"
                                f"From: {alert['src_ip']} ➝ To: {alert['dest_ip']}"
                            )
                            sent_alerts.append(sig)

        # Sort + limit to latest 50 alerts
        alerts = sorted(alerts, key=lambda x: x.get('timestamp', ''), reverse=True)
        alerts = alerts[:50]

    except Exception as e:
        print("Error loading eve.json:", e)

    return render_template('index.html', alerts=alerts)

if __name__ == "__main__":
    app.run(debug=True, host='0.0.0.0')
