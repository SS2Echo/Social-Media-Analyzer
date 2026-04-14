#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║     Social Media Security & Privacy Vulnerability Analyzer   ║
║     Cybersecurity & Privacy Project              
            ║
║                                                              ║                
╚══════════════════════════════════════════════════════════════╝

Usage:
    python analyzer.py                    # Analyze all profiles
    python analyzer.py --id user_001      # Analyze a specific profile
    python analyzer.py --save             # Save reports to /reports folder
"""

import json
import os
import sys
import argparse
from datetime import datetime

# Add project root to path
sys.path.insert(0, os.path.dirname(__file__))

from modules.privacy_risk import score_privacy
from modules.phishing_detector import analyze_phishing
from modules.report_generator import generate_report

DATA_FILE = os.path.join(os.path.dirname(__file__), "data", "profiles.json")
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")


def load_profiles(path: str) -> list:
    """Load synthetic profiles from JSON file."""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def print_summary_table(results: list):
    """Print a quick summary table of all profiles."""
    print("\n" + "═" * 75)
    print("  ANALYSIS SUMMARY — ALL PROFILES")
    print("═" * 75)
    print(f"  {'#':<4} {'Username':<25} {'Platform':<12} {'Privacy':<12} {'Threat'}")
    print("  " + "─" * 70)
    for i, r in enumerate(results, 1):
        p = r["profile"]
        priv = r["privacy"]
        threat = r["phishing"]
        priv_label = f"{priv['percentage']}% {priv['rating']}"
        threat_label = f"{threat['threat_score']}/100 {threat['threat_level']}"
        print(f"  {i:<4} @{p['username']:<24} {p['platform']:<12} {priv_label:<12} {threat_label}")
    print("═" * 75)


def save_report(profile: dict, report_text: str):
    """Save a report to the reports directory."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    filename = f"report_{profile['id']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    path = os.path.join(REPORTS_DIR, filename)
    with open(path, "w") as f:
        f.write(report_text)
    print(f"  💾 Report saved → {path}")


def analyze_profile(profile: dict, save: bool = False) -> dict:
    """Run full analysis on a single profile."""
    privacy_result = score_privacy(profile)
    phishing_result = analyze_phishing(profile)
    report = generate_report(profile, privacy_result, phishing_result)

    print(report)

    if save:
        save_report(profile, report)

    return {
        "profile": profile,
        "privacy": privacy_result,
        "phishing": phishing_result,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Social Media Security & Privacy Analyzer (Synthetic Data)"
    )
    parser.add_argument(
        "--id",
        type=str,
        help="Analyze a specific profile by ID (e.g. user_001)",
        default=None
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="Save reports as .txt files in /reports folder"
    )
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="Print only the summary table, no full reports"
    )
    args = parser.parse_args()

    print("\n🔍 Loading synthetic profile data...")
    profiles = load_profiles(DATA_FILE)
    print(f"   Found {len(profiles)} profile(s).\n")

    results = []

    if args.id:
        # Single profile mode
        match = [p for p in profiles if p["id"] == args.id]
        if not match:
            print(f"❌ Profile '{args.id}' not found. Available IDs:")
            for p in profiles:
                print(f"   • {p['id']} (@{p['username']})")
            sys.exit(1)
        results.append(analyze_profile(match[0], save=args.save))

    else:
        # All profiles mode
        if args.summary_only:
            # Quick analyze without printing full reports
            for profile in profiles:
                privacy_result = score_privacy(profile)
                phishing_result = analyze_phishing(profile)
                results.append({
                    "profile": profile,
                    "privacy": privacy_result,
                    "phishing": phishing_result,
                })
        else:
            for profile in profiles:
                result = analyze_profile(profile, save=args.save)
                results.append(result)
                input("\n  ⏎  Press ENTER to continue to next profile...\n")

    # Always show summary table
    print_summary_table(results)
    print(f"\n  ✅ Analysis complete. {len(results)} profile(s) analyzed.")
    if args.save:
        print(f"  📁 Reports saved to: {REPORTS_DIR}")
    print()


if __name__ == "__main__":
    main()
