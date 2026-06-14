import re
import requests
import json
from datetime import datetime

print("--- SOAR HOMEMADE INITILIZATION: AUTOMATED RESPONSE ORCHESTRATOR ---")

fail_history = {}
ALERT_LIMIT = 3
incidents = []

# 1.- Detection: We read the logs
print("[i]Analyzing logs in search of a threat...")

with open("server_web.log","r") as archive_log:
    for line in archive_log:
        if "LOGIN_FAILED" in line:
            patron_ip = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            result = re.search(patron_ip, line)
            if result:
                threat_ip = result.group()
                fail_history[threat_ip] = fail_history.get(threat_ip, 0) + 1

# 2.- INTELLIGENCE AND RESPONSE: We automatize the investigation of suspects 
print("[i] Processing suspects with intelligence of threats...")
print("-" * 60)

for ip, count_fails in fail_history.items():
    if count_fails >= ALERT_LIMIT:
        print(f"[!] Threat found: The IP {ip} has surpassed the limit {count_fails} times")
        print("     Consulting API of Geolocalization for {ip}")

        try:
            url = f"http://ip-api.com/json/{ip}"
            response = requests.get(url, timeout = 5)
            data_ip = response.json()

            if data_ip.get("status") == "success":
                incident = {
                    "threat_ip": ip,
                    "tries": count_fails,
                    "country": data_ip.get("country"),
                    "isp": data_ip.get("isp"),
                    "block_date": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    "action": "DROP_TRAFFIC_FIREWALL" if data_ip.get("countryCode") != "AR" else "ALERT_TEAM"
                }

                incidents.append(incident)
                print(f"     Analysis completed: Origin {incident['country']} | Action: {incident['action']}")

        except Exception as e:
            print(f"    [-] Error at consulting the  API for the IP {ip}: {e}")
        print("-" * 60)

if incidents:
    with open("report_incidents_soar.json","w") as file:
        json.dump(incidents, file, indent = 4)
        print("\n[SUCCESS] It generated 'report_incidents_soar.json' with the automatization results.")
else:
    print("\n[i] There are no incidents that surpass the limit.")