def calculate_threat_score(alert):
    score = 0
    severity = alert.get("alert", {}).get("severity", 1)
    signature = alert.get("alert", {}).get("signature", "")
    proto = alert.get("proto", "")

    if "ET" in signature:
        score += 2
    if proto == "TCP":
        score += 1
    if severity >= 3:
        score += 2

    return score
