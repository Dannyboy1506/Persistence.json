#!/usr/bin/env python3
"""
persistence.json search tool
Query the indicator database from the command line.

Usage:
    python3 tools/search.py --platform windows
    python3 tools/search.py --technique T1547
    python3 tools/search.py --tag fileless
    python3 tools/search.py --severity critical
    python3 tools/search.py --actor "APT29"
    python3 tools/search.py --keyword "registry"
    python3 tools/search.py --id PJSON-0001
    python3 tools/search.py --list
    python3 tools/search.py --json --platform linux   # output as JSON
"""

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT      = Path(__file__).parent.parent
INDICATORS_DIR = REPO_ROOT / "indicators"

BOLD   = "\033[1m"
CYAN   = "\033[96m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
DIM    = "\033[2m"
RESET  = "\033[0m"

SEV_COLOR = {
    "critical": RED,
    "high":     YELLOW,
    "medium":   CYAN,
    "low":      DIM,
}


def load_all() -> list[dict]:
    indicators = []
    for path in sorted(INDICATORS_DIR.rglob("*.json")):
        try:
            with open(path) as f:
                data = json.load(f)
                data["_path"] = str(path.relative_to(REPO_ROOT))
                indicators.append(data)
        except Exception:
            pass
    return indicators


def matches(indicator: dict, args) -> bool:
    if args.id:
        return indicator.get("id", "").upper() == args.id.upper()

    if args.platform:
        if args.platform.lower() not in [p.lower() for p in indicator.get("platform", [])]:
            return False

    if args.technique:
        tid = indicator.get("technique_id", "")
        if not tid.upper().startswith(args.technique.upper()):
            return False

    if args.tag:
        tags = [t.lower() for t in indicator.get("tags", [])]
        if args.tag.lower() not in tags:
            return False

    if args.severity:
        if indicator.get("severity", "").lower() != args.severity.lower():
            return False

    if args.actor:
        actors = [a.lower() for a in indicator.get("threat_actors", [])]
        if args.actor.lower() not in actors:
            return False

    if args.keyword:
        kw = args.keyword.lower()
        searchable = " ".join([
            indicator.get("name", ""),
            indicator.get("description", ""),
            " ".join(indicator.get("tags", [])),
            " ".join(indicator.get("malware_families", [])),
        ]).lower()
        if kw not in searchable:
            return False

    return True


def print_indicator(ind: dict, verbose: bool = False):
    sev   = ind.get("severity", "unknown")
    color = SEV_COLOR.get(sev, RESET)
    plats = ", ".join(ind.get("platform", []))
    tags  = " ".join(f"#{t}" for t in ind.get("tags", []))

    print(f"\n{BOLD}{ind.get('id')}{RESET}  {ind.get('name')}")
    print(f"  {DIM}{ind.get('technique_id')}  ·  {ind.get('technique_name')}{RESET}")
    print(f"  Severity: {color}{sev.upper()}{RESET}  |  Platform: {plats}  |  Prevalence: {ind.get('prevalence', 'unknown')}")
    print(f"  {DIM}{tags}{RESET}")

    if verbose:
        print()
        print(f"  {BOLD}Description:{RESET}")
        # Word-wrap at ~76 chars
        words = ind.get("description", "").split()
        line  = "    "
        for word in words:
            if len(line) + len(word) > 78:
                print(line)
                line = "    " + word + " "
            else:
                line += word + " "
        if line.strip():
            print(line)

        actors = ind.get("threat_actors", [])
        if actors:
            print(f"\n  {BOLD}Threat Actors:{RESET} {', '.join(actors)}")

        malware = ind.get("malware_families", [])
        if malware:
            print(f"  {BOLD}Malware Families:{RESET} {', '.join(malware)}")

        fp = ind.get("false_positive_notes")
        if fp:
            print(f"\n  {BOLD}False Positive Notes:{RESET} {fp}")

        refs = ind.get("references", [])
        if refs:
            print(f"\n  {BOLD}References:{RESET}")
            for r in refs:
                print(f"    {DIM}· {r['title']}{RESET}")
                print(f"      {r['url']}")

    print(f"  {DIM}File: {ind.get('_path')}{RESET}")


def print_list(indicators: list[dict]):
    """Print a compact table of all indicators."""
    print(f"\n{'ID':<12} {'Severity':<10} {'Platform':<20} {'Technique':<12} Name")
    print("─" * 90)
    for ind in indicators:
        sev   = ind.get("severity", "?")
        color = SEV_COLOR.get(sev, RESET)
        plat  = ",".join(ind.get("platform", []))
        print(
            f"{ind.get('id','?'):<12} "
            f"{color}{sev:<10}{RESET} "
            f"{plat:<20} "
            f"{ind.get('technique_id','?'):<12} "
            f"{ind.get('name','?')}"
        )
    print(f"\n{DIM}{len(indicators)} indicator(s){RESET}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Query the persistence.json indicator database",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--id",        help="Filter by indicator ID (e.g. PJSON-0001)")
    parser.add_argument("--platform",  help="Filter by platform: windows, linux, macos, cross-platform")
    parser.add_argument("--technique", help="Filter by MITRE technique ID prefix (e.g. T1547)")
    parser.add_argument("--tag",       help="Filter by tag")
    parser.add_argument("--severity",  help="Filter by severity: critical, high, medium, low")
    parser.add_argument("--actor",     help="Filter by threat actor name")
    parser.add_argument("--keyword",   help="Full-text search across name, description, and tags")
    parser.add_argument("--list",      action="store_true", help="Show compact table of all indicators")
    parser.add_argument("--verbose",   action="store_true", help="Show full indicator details")
    parser.add_argument("--json",      action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    indicators = load_all()

    if not indicators:
        print(f"{YELLOW}No indicator files found in {INDICATORS_DIR}{RESET}")
        sys.exit(1)

    if args.list and not any([args.id, args.platform, args.technique, args.tag,
                               args.severity, args.actor, args.keyword]):
        print_list(indicators)
        return

    results = [i for i in indicators if matches(i, args)]

    if not results:
        print(f"\n{YELLOW}No indicators matched your query.{RESET}\n")
        sys.exit(0)

    if args.json:
        # Strip internal path key before output
        clean = [{k: v for k, v in i.items() if k != "_path"} for i in results]
        print(json.dumps(clean, indent=2))
        return

    if args.list:
        print_list(results)
    else:
        for ind in results:
            print_indicator(ind, verbose=args.verbose)
        print(f"\n{DIM}{len(results)} result(s){RESET}\n")


if __name__ == "__main__":
    main()
