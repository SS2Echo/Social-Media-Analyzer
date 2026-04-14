# modules/phishing_detector.py
# Detects social engineering and phishing patterns in profiles and posts

import re

# ── Pattern libraries ──────────────────────────────────────────────────────────

CRYPTO_SCAM_PATTERNS = [
    r"send .{0,10}(btc|bitcoin|eth|crypto)",
    r"(double|2x|multiply).{0,20}(bitcoin|crypto|btc|eth)",
    r"dm.{0,15}(invest|profit|earn|tips)",
    r"(giveaway|giving away).{0,20}(bitcoin|crypto|\$)",
    r"made .{0,10}\$([\d,k]+).{0,15}(year|month|week)",
    r"(limited time|only today).{0,20}(offer|deal)",
]

IMPERSONATION_PATTERNS = [
    r"(official|verified|real|authentic).{0,10}(account|page|profile)",
    r"(customer support|help desk|admin).{0,10}(dm|message|contact)",
    r"(click|tap).{0,20}(link in bio|linktree|url)",
]

OVERSHARING_PATTERNS = [
    (r"(leaving|gone|away|vacation|travel).{0,30}(week|days|night)", "Announcing absence from home"),
    (r"(back door|front door|window|unlocked|spare key)", "Physical security disclosure"),
    (r"(password|pin|code).{0,20}(is |= |hint|reminder)", "Password/PIN exposure"),
    (r"(bank|atm|pension|paycheck|savings).{0,30}(today|going|heading|picking up)", "Financial routine disclosure"),
    (r"(just arrived|heading to|on my way to|leaving for).{0,40}", "Real-time location broadcast"),
    (r"(kids?|children|son|daughter).{0,30}(school|bus|pickup|drop)", "Children's routine disclosure"),
    (r"(home alone|nobody home|house empty)", "Home vacancy disclosure"),
]

URGENCY_MANIPULATION_PATTERNS = [
    r"(hurry|act now|expires|limited|only \d+ left|last chance)",
    r"(you (have |'ve )?(been |)(selected|chosen|won|qualified))",
    r"(free|win|winner|prize|reward).{0,20}(click|dm|message|contact)",
]


def _check_patterns(text: str, patterns) -> list:
    """Returns list of matched pattern strings from text."""
    matches = []
    text_lower = text.lower()
    for pattern in patterns:
        if re.search(pattern, text_lower):
            matches.append(pattern)
    return matches


def analyze_phishing(profile: dict) -> dict:
    """
    Scans a profile for phishing indicators and social engineering patterns.
    Returns a findings dict.
    """
    findings = []
    threat_score = 0

    bio = profile.get("bio", "")
    all_captions = " ".join(p.get("caption", "") for p in profile.get("recent_posts", []))
    full_text = bio + " " + all_captions

    # ── 1. Crypto scam detection ───────────────────────────────────────────────
    crypto_hits = _check_patterns(full_text, CRYPTO_SCAM_PATTERNS)
    if crypto_hits:
        threat_score += 40
        findings.append({
            "threat": "Crypto Scam / Investment Fraud Indicators",
            "severity": "CRITICAL",
            "detail": (
                "Profile contains language commonly used in cryptocurrency scams: "
                "fake giveaways, 'send crypto to get more back', or unverified investment claims."
            ),
            "matched_count": len(crypto_hits),
            "recommendation": "Do NOT send any money or cryptocurrency. Report this account immediately."
        })

    # ── 2. Impersonation patterns ──────────────────────────────────────────────
    impersonation_hits = _check_patterns(full_text, IMPERSONATION_PATTERNS)
    if impersonation_hits:
        threat_score += 25
        findings.append({
            "threat": "Possible Impersonation / Fake Account",
            "severity": "HIGH",
            "detail": (
                "Profile uses language associated with impersonating official accounts or "
                "fake customer support pages designed to steal credentials."
            ),
            "matched_count": len(impersonation_hits),
            "recommendation": "Verify through official channels before engaging. Do not click links."
        })

    # ── 3. Oversharing (makes user a social engineering target) ────────────────
    overshare_hits = []
    for post in profile.get("recent_posts", []):
        caption = post.get("caption", "")
        for pattern, label in OVERSHARING_PATTERNS:
            if re.search(pattern, caption.lower()):
                overshare_hits.append({
                    "label": label,
                    "post_snippet": caption[:80]
                })

    if overshare_hits:
        threat_score += min(30, len(overshare_hits) * 8)
        findings.append({
            "threat": "Oversharing — Social Engineering Target",
            "severity": "HIGH",
            "detail": (
                "Posts reveal sensitive personal patterns that attackers use to craft "
                "convincing spear-phishing messages or plan physical intrusions."
            ),
            "examples": overshare_hits[:3],
            "recommendation": "Avoid posting real-time locations, schedules, financial activity, or home security details."
        })

    # ── 4. Urgency manipulation in posts ──────────────────────────────────────
    urgency_hits = _check_patterns(all_captions, URGENCY_MANIPULATION_PATTERNS)
    if urgency_hits:
        threat_score += 20
        findings.append({
            "threat": "Urgency / Manipulation Language Detected",
            "severity": "MEDIUM",
            "detail": (
                "Posts use urgency triggers ('act now', 'limited time', 'you've won') "
                "which are hallmarks of phishing and scam content."
            ),
            "matched_count": len(urgency_hits),
            "recommendation": "Treat any urgent offer or prize claim with extreme skepticism."
        })

    # ── 5. Suspicious follower/following ratio ─────────────────────────────────
    followers = profile.get("followers", 0)
    following = profile.get("following", 1)
    ratio = followers / following if following > 0 else 0
    if ratio > 20 and followers > 1000:
        threat_score += 15
        findings.append({
            "threat": "Suspicious Follower Ratio",
            "severity": "MEDIUM",
            "detail": (
                f"Follower-to-following ratio of {ratio:.0f}:1 with {followers} followers "
                "is common in scam or bot accounts inflating social proof."
            ),
            "matched_count": 1,
            "recommendation": "Check if followers are real. Look for engagement vs follower count mismatch."
        })

    # ── Determine overall threat level ────────────────────────────────────────
    if threat_score >= 50:
        threat_level = "CRITICAL"
    elif threat_score >= 30:
        threat_level = "HIGH"
    elif threat_score >= 15:
        threat_level = "MEDIUM"
    elif threat_score > 0:
        threat_level = "LOW"
    else:
        threat_level = "NONE"

    return {
        "threat_score": min(threat_score, 100),
        "threat_level": threat_level,
        "findings": findings
    }
