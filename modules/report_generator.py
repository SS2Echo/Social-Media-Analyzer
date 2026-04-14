# modules/report_generator.py
# Generates clean text reports from analysis results

from datetime import datetime

SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
    "NONE":     "✅"
}

RATING_BARS = {
    "CRITICAL": "██████████ CRITICAL",
    "HIGH":     "████████░░ HIGH",
    "MEDIUM":   "█████░░░░░ MEDIUM",
    "LOW":      "███░░░░░░░ LOW",
}


def _divider(char="─", width=60):
    return char * width


def _section(title):
    return f"\n{'═' * 60}\n  {title}\n{'═' * 60}"


def generate_report(profile: dict, privacy_result: dict, phishing_result: dict) -> str:
    lines = []
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ── Header ────────────────────────────────────────────────────────────────
    lines.append(_divider("═"))
    lines.append("  SOCIAL MEDIA SECURITY & PRIVACY ANALYSIS REPORT")
    lines.append(f"  Generated: {now}")
    lines.append(_divider("═"))

    # ── Profile Summary ───────────────────────────────────────────────────────
    lines.append(_section("👤 PROFILE SUMMARY"))
    lines.append(f"  Name       : {profile.get('full_name', 'N/A')}")
    lines.append(f"  Username   : @{profile.get('username', 'N/A')}")
    lines.append(f"  Platform   : {profile.get('platform', 'N/A')}")
    lines.append(f"  Account    : {profile.get('account_type', 'N/A').upper()}")
    lines.append(f"  Followers  : {profile.get('followers', 0):,}")
    lines.append(f"  Posts      : {profile.get('posts', 0)}")

    # ── Risk Dashboard ────────────────────────────────────────────────────────
    lines.append(_section("📊 RISK DASHBOARD"))

    p_icon = SEVERITY_ICONS.get(privacy_result["rating"], "❓")
    t_icon = SEVERITY_ICONS.get(phishing_result["threat_level"], "❓")

    lines.append(f"  Privacy Risk Score  : {privacy_result['score']}/{privacy_result['max_score']} "
                 f"({privacy_result['percentage']}%)  {p_icon} {privacy_result['rating']}")
    lines.append(f"  {RATING_BARS.get(privacy_result['rating'], '')}")
    lines.append("")
    lines.append(f"  Phishing Threat Score : {phishing_result['threat_score']}/100  "
                 f"{t_icon} {phishing_result['threat_level']}")
    lines.append(f"  {RATING_BARS.get(phishing_result['threat_level'], '░░░░░░░░░░ NONE')}")

    # ── Privacy Findings ──────────────────────────────────────────────────────
    lines.append(_section("🔒 PRIVACY VULNERABILITY FINDINGS"))
    if not privacy_result["findings"]:
        lines.append("  ✅ No significant privacy issues detected.")
    else:
        for i, f in enumerate(privacy_result["findings"], 1):
            icon = SEVERITY_ICONS.get(f["severity"], "❓")
            lines.append(f"\n  [{i}] {icon} {f['severity']}  —  {f['risk']}")
            lines.append(f"      {_divider('·', 55)}")
            lines.append(f"      WHY IT MATTERS: {f['detail']}")

    # ── Phishing / Social Engineering Findings ────────────────────────────────
    lines.append(_section("🎣 PHISHING & SOCIAL ENGINEERING FINDINGS"))
    if not phishing_result["findings"]:
        lines.append("  ✅ No phishing or social engineering indicators detected.")
    else:
        for i, f in enumerate(phishing_result["findings"], 1):
            icon = SEVERITY_ICONS.get(f["severity"], "❓")
            lines.append(f"\n  [{i}] {icon} {f['severity']}  —  {f['threat']}")
            lines.append(f"      {_divider('·', 55)}")
            lines.append(f"      DETAIL: {f['detail']}")
            if "examples" in f:
                lines.append("      EXAMPLES FROM POSTS:")
                for ex in f["examples"]:
                    lines.append(f"        • [{ex['label']}] \"{ex['post_snippet']}\"")
            lines.append(f"      ⚡ ACTION: {f['recommendation']}")

    # ── Recommendations ───────────────────────────────────────────────────────
    lines.append(_section("✅ TOP RECOMMENDATIONS"))
    recs = _build_recommendations(privacy_result, phishing_result)
    for i, rec in enumerate(recs, 1):
        lines.append(f"  {i}. {rec}")

    lines.append(f"\n{'═' * 60}")
    lines.append("  END OF REPORT")
    lines.append(_divider("═"))

    return "\n".join(lines)


def _build_recommendations(privacy_result, phishing_result):
    recs = []
    finding_names = [f["risk"] for f in privacy_result["findings"]]
    threat_names = [f["threat"] for f in phishing_result["findings"]]

    if "Public Account" in finding_names:
        recs.append("Switch to a private account to control who sees your posts.")
    if "Two-Factor Authentication Disabled" in finding_names:
        recs.append("Enable Two-Factor Authentication (2FA) immediately.")
    if "Password Hint Visible in Posts" in finding_names:
        recs.append("Delete any posts containing password hints or security answers.")
    if "Phone Number Visible" in finding_names:
        recs.append("Remove your phone number from your public profile.")
    if "Real-Time Location Disclosed in Posts" in finding_names or "Location Tagging Enabled" in finding_names:
        recs.append("Disable location tagging and avoid posting real-time whereabouts.")
    if "Date of Birth Visible" in finding_names:
        recs.append("Hide your date of birth — it's a key identity theft data point.")
    if any("Crypto Scam" in t for t in threat_names):
        recs.append("Remove all crypto investment solicitation content to avoid being flagged/reported.")
    if any("Oversharing" in t for t in threat_names):
        recs.append("Audit recent posts and delete anything revealing your schedule or home security.")
    if not recs:
        recs.append("Maintain current privacy settings — your profile looks reasonably secure.")
    return recs[:6]
