# modules/privacy_risk.py
# Analyzes a social media profile and assigns a privacy risk score

RISK_WEIGHTS = {
    "public_account":        15,
    "phone_visible":         10,
    "email_visible":         8,
    "location_tagging":      12,
    "dob_visible":           10,
    "workplace_in_bio":      7,
    "full_name_in_bio":      5,
    "no_2fa":                10,
    "password_hint_visible": 15,
    "linked_accounts":       5,
    "frequent_location_posts": 10,
    "real_time_location":    12,
}

MAX_SCORE = sum(RISK_WEIGHTS.values())  # 119


def score_privacy(profile: dict) -> dict:
    """
    Calculates a privacy risk score for a given profile.
    Returns a dict with score, percentage, rating, and detailed findings.
    """
    score = 0
    findings = []

    # Account visibility
    if profile.get("account_type") == "public":
        score += RISK_WEIGHTS["public_account"]
        findings.append({
            "risk": "Public Account",
            "detail": "Anyone on the internet can view your posts and profile.",
            "severity": "HIGH",
            "weight": RISK_WEIGHTS["public_account"]
        })

    # Contact info exposure
    if profile.get("phone_visible"):
        score += RISK_WEIGHTS["phone_visible"]
        findings.append({
            "risk": "Phone Number Visible",
            "detail": "Visible phone numbers are harvested for spam, SIM swapping, and phishing calls.",
            "severity": "HIGH",
            "weight": RISK_WEIGHTS["phone_visible"]
        })

    if profile.get("email_visible"):
        score += RISK_WEIGHTS["email_visible"]
        findings.append({
            "risk": "Email Address Visible",
            "detail": "Exposed emails are used in credential stuffing and phishing attacks.",
            "severity": "MEDIUM",
            "weight": RISK_WEIGHTS["email_visible"]
        })

    # Location data
    if profile.get("location_tagging"):
        score += RISK_WEIGHTS["location_tagging"]
        findings.append({
            "risk": "Location Tagging Enabled",
            "detail": "Geotagged posts reveal your home, workplace, and daily routine.",
            "severity": "HIGH",
            "weight": RISK_WEIGHTS["location_tagging"]
        })

    # Count posts with location
    location_posts = [p for p in profile.get("recent_posts", []) if p.get("has_location")]
    if len(location_posts) >= 3:
        score += RISK_WEIGHTS["frequent_location_posts"]
        findings.append({
            "risk": f"Frequent Location Posts ({len(location_posts)} recent)",
            "detail": "Multiple location-tagged posts allow pattern-of-life analysis (home, gym, school, etc.).",
            "severity": "HIGH",
            "weight": RISK_WEIGHTS["frequent_location_posts"]
        })

    # Check for real-time location disclosure in captions
    realtime_keywords = ["just arrived", "heading to", "on my way", "just got back", "leaving now", "at the"]
    for post in profile.get("recent_posts", []):
        caption = post.get("caption", "").lower()
        if any(kw in caption for kw in realtime_keywords):
            score += RISK_WEIGHTS["real_time_location"]
            findings.append({
                "risk": "Real-Time Location Disclosed in Posts",
                "detail": f'Post reveals live whereabouts: "{post["caption"][:60]}..."',
                "severity": "CRITICAL",
                "weight": RISK_WEIGHTS["real_time_location"]
            })
            break  # Only flag once

    # Personal info in bio
    if profile.get("dob_visible"):
        score += RISK_WEIGHTS["dob_visible"]
        findings.append({
            "risk": "Date of Birth Visible",
            "detail": "DOB combined with name and location is enough for identity theft.",
            "severity": "HIGH",
            "weight": RISK_WEIGHTS["dob_visible"]
        })

    bio = profile.get("bio", "").lower()
    if profile.get("workplace") and profile["workplace"].lower() in bio:
        score += RISK_WEIGHTS["workplace_in_bio"]
        findings.append({
            "risk": "Workplace Mentioned in Bio",
            "detail": "Attackers use employer info for spear-phishing and targeted social engineering.",
            "severity": "MEDIUM",
            "weight": RISK_WEIGHTS["workplace_in_bio"]
        })

    full_name = profile.get("full_name", "").lower()
    if full_name and full_name in bio:
        score += RISK_WEIGHTS["full_name_in_bio"]
        findings.append({
            "risk": "Full Real Name in Bio",
            "detail": "Real name makes you easier to cross-reference across platforms (OSINT).",
            "severity": "LOW",
            "weight": RISK_WEIGHTS["full_name_in_bio"]
        })

    # Security settings
    if not profile.get("two_factor_auth"):
        score += RISK_WEIGHTS["no_2fa"]
        findings.append({
            "risk": "Two-Factor Authentication Disabled",
            "detail": "Without 2FA, a stolen password alone is enough for account takeover.",
            "severity": "HIGH",
            "weight": RISK_WEIGHTS["no_2fa"]
        })

    if profile.get("password_hint_visible"):
        score += RISK_WEIGHTS["password_hint_visible"]
        findings.append({
            "risk": "Password Hint Visible in Posts",
            "detail": "Public password hints drastically reduce account security.",
            "severity": "CRITICAL",
            "weight": RISK_WEIGHTS["password_hint_visible"]
        })

    # Linked accounts
    linked = profile.get("linked_accounts", [])
    if len(linked) >= 2:
        score += RISK_WEIGHTS["linked_accounts"]
        findings.append({
            "risk": f"Multiple Linked Accounts ({', '.join(linked)})",
            "detail": "Cross-platform linking means compromising one account can expose all others.",
            "severity": "MEDIUM",
            "weight": RISK_WEIGHTS["linked_accounts"]
        })

    # Calculate percentage and rating
    percentage = round((score / MAX_SCORE) * 100)
    if percentage >= 70:
        rating = "CRITICAL"
    elif percentage >= 50:
        rating = "HIGH"
    elif percentage >= 30:
        rating = "MEDIUM"
    else:
        rating = "LOW"

    return {
        "score": score,
        "max_score": MAX_SCORE,
        "percentage": percentage,
        "rating": rating,
        "findings": sorted(findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW"].index(x["severity"]))
    }
