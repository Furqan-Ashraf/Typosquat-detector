#!/usr/bin/env python3
"""
====================================================================
 TYPOSQUAT & PHISHING DOMAIN DETECTOR
====================================================================
This tool checks a list of domains and flags the ones that look like
they might be fake/phishing copies of a real brand.

It checks two things for every domain:
  1. How recently was it registered? (new domains are more suspicious)
  2. How close is its name to a brand you're watching? (e.g. "paypa1.com"
     looks a lot like "paypal.com")

A domain only gets flagged as HIGH RISK if BOTH are true.

--------------------------------------------------------------------
HOW TO USE THIS (read this part first)
--------------------------------------------------------------------
1. Scroll down to the section titled "STEP 1: YOUR SETTINGS" below.
2. Fill in your API key and the domains you want to check.
3. Save the file.
4. Run it:  python typosquat_detector.py
5. Check the results.csv file that gets created.

That's it. You do not need to type any extra commands or options.
Everything is controlled from the settings section below.

Full setup instructions are in README.md.
====================================================================
"""

import csv
import os
import sys
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import List, Optional

try:
    import requests
except ImportError:
    sys.exit(
        "\nThe 'requests' library is not installed.\n"
        "Run this command first, then try again:\n\n"
        "    pip install requests\n"
    )


# ====================================================================
# STEP 1: YOUR SETTINGS  (edit everything in this section)
# ====================================================================

# Your WhoisFreaks API key. Get one free at https://whoisfreaks.com
# Paste it between the quotes below.
API_KEY = "PASTE_YOUR_WHOISFREAKS_API_KEY_HERE"

# The domains you want to check, one per line, inside the brackets below.
# Keep the quotes and commas exactly as shown.
DOMAINS_TO_CHECK = [
    "example-domain-1.com",
    "example-domain-2.com",
]

# Your own brand domain(s) and/or any well-known brands you want to
# protect (customers, partners, etc). The tool compares every domain
# above against this list to look for lookalikes.
WATCHLIST = [
    "yourbrand.com",
]

# How many days old counts as "new"? Domains younger than this are
# treated as suspicious. 30 is a reasonable default.
AGE_THRESHOLD_DAYS = 30

# How different can a domain be from your watchlist and still count as
# a "lookalike"? Lower = stricter (fewer matches). 2 is a good default.
LOOKALIKE_THRESHOLD = 2

# Name of the file the results will be saved to.
OUTPUT_FILE = "results.csv"

# ====================================================================
# You do not need to edit anything below this line.
# ====================================================================


WHOISFREAKS_ENDPOINT = "https://api.whoisfreaks.com/v1.0/whois"
REQUEST_TIMEOUT = 15
REQUEST_DELAY_SECONDS = 0.3  # small pause between requests, keeps things polite


@dataclass
class DomainResult:
    domain: str
    registered: Optional[bool] = None
    create_date: Optional[str] = None
    age_days: Optional[int] = None
    registrar: Optional[str] = None
    registrant_country: Optional[str] = None
    is_new: bool = False
    closest_watch_domain: Optional[str] = None
    lookalike_distance: Optional[int] = None
    is_lookalike: bool = False
    risk_flag: bool = False
    error: Optional[str] = None


def levenshtein(a: str, b: str) -> int:
    """Counts how many single-character edits it takes to turn one
    string into another. Lower number = more similar strings."""
    if a == b:
        return 0
    if len(a) == 0:
        return len(b)
    if len(b) == 0:
        return len(a)

    previous_row = list(range(len(b) + 1))
    for i, char_a in enumerate(a):
        current_row = [i + 1]
        for j, char_b in enumerate(b):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (char_a != char_b)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def strip_tld(domain: str) -> str:
    """Removes the .com/.net/etc part so we compare just the name.
    'paypa1.com' becomes 'paypa1'."""
    return domain.split(".")[0].lower()


def closest_watch_match(domain: str, watch_domains: List[str]):
    """Finds the closest match on the watchlist for a given domain.

    Checks the full name, and also checks a sliding window the same
    length as the watched brand name, so domains with extra text added
    (like 'paypa1-secure.com') still get caught against 'paypal.com'.
    """
    base = strip_tld(domain)
    best_domain, best_distance = None, None
    for watch in watch_domains:
        watch_base = strip_tld(watch)
        full_dist = levenshtein(base, watch_base)

        window_dist = full_dist
        w = len(watch_base)
        if len(base) > w:
            window_dist = min(
                levenshtein(base[i:i + w], watch_base)
                for i in range(len(base) - w + 1)
            )

        dist = min(full_dist, window_dist)
        if best_distance is None or dist < best_distance:
            best_domain, best_distance = watch, dist
    return best_domain, best_distance


def query_whoisfreaks(domain: str, api_key: str) -> dict:
    """Asks the WhoisFreaks API for registration info on one domain."""
    params = {
        "apiKey": api_key,
        "whois": "live",
        "domainName": domain,
    }
    response = requests.get(WHOISFREAKS_ENDPOINT, params=params, timeout=REQUEST_TIMEOUT)
    response.raise_for_status()
    return response.json()


def parse_age_days(create_date_str: Optional[str]) -> Optional[int]:
    """Turns a creation date like '2024-01-15' into 'how many days ago'."""
    if not create_date_str:
        return None
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
        try:
            created = datetime.strptime(create_date_str, fmt).replace(tzinfo=timezone.utc)
            delta = datetime.now(timezone.utc) - created
            return delta.days
        except ValueError:
            continue
    return None


def evaluate_domain(
    domain: str,
    api_key: str,
    watch_domains: List[str],
    age_threshold_days: int,
    lookalike_threshold: int,
) -> DomainResult:
    result = DomainResult(domain=domain)

    # Check 1: is it a close lookalike of anything on the watchlist?
    if watch_domains:
        closest, distance = closest_watch_match(domain, watch_domains)
        result.closest_watch_domain = closest
        result.lookalike_distance = distance
        # A distance of 0 means the brand name appears unchanged: either the
        # same name on another TLD ("yourbrand.net") or inside a longer name
        # ("yourbrand-support.com"). Both count as lookalikes. Only a domain
        # that is itself on the watchlist is skipped.
        result.is_lookalike = (
            distance is not None
            and distance <= lookalike_threshold
            and domain not in watch_domains
        )

    # Check 2: how old is the domain?
    try:
        data = query_whoisfreaks(domain, api_key)
        create_date = data.get("create_date")
        registrar_info = data.get("domain_registrar") or {}
        registrant_info = data.get("registrant_contact") or {}

        result.registered = (data.get("domain_registered") or "").lower() == "yes"
        result.create_date = create_date
        result.age_days = parse_age_days(create_date)
        result.registrar = registrar_info.get("registrar_name")
        result.registrant_country = registrant_info.get("country_name") or registrant_info.get("country_code")
        if result.age_days is not None:
            result.is_new = result.age_days <= age_threshold_days
    except requests.exceptions.HTTPError as e:
        result.error = f"HTTP error: {e}"
    except requests.exceptions.RequestException as e:
        result.error = f"Could not connect: {e}"
    except (KeyError, ValueError) as e:
        result.error = f"Unexpected response format: {e}"

    # A domain is only HIGH RISK if it's both new AND a lookalike
    result.risk_flag = result.is_new and result.is_lookalike

    return result


def write_csv(results: List[DomainResult], path: str) -> None:
    fieldnames = list(asdict(results[0]).keys()) if results else []
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow(asdict(r))


def check_settings():
    """Friendly checks so people get a clear message instead of a crash
    if they forgot to fill something in."""
    problems = []
    if not API_KEY or API_KEY.strip() == "PASTE_YOUR_WHOISFREAKS_API_KEY_HERE":
        problems.append(
            "You haven't added your API key yet.\n"
            "   Open this file, find API_KEY near the top, and paste your key between the quotes.\n"
            "   Get a free key at https://whoisfreaks.com"
        )
    if not DOMAINS_TO_CHECK or DOMAINS_TO_CHECK == ["example-domain-1.com", "example-domain-2.com"]:
        problems.append(
            "You haven't added any real domains to check yet.\n"
            "   Open this file, find DOMAINS_TO_CHECK near the top, and replace the example domains with real ones."
        )
    if problems:
        print("\nBefore this will work, a couple of things need to be filled in:\n")
        for i, p in enumerate(problems, start=1):
            print(f"{i}. {p}\n")
        sys.exit("Fix the above, save the file, and run it again.")


def main():
    check_settings()

    domains = [d.strip().lower() for d in DOMAINS_TO_CHECK if d.strip()]
    watch_domains = [d.strip().lower() for d in WATCHLIST if d.strip()]

    print(f"Checking {len(domains)} domain(s)...")
    if watch_domains:
        print(f"Comparing against watchlist: {', '.join(watch_domains)}")
    print()

    results: List[DomainResult] = []
    for i, domain in enumerate(domains, start=1):
        print(f"[{i}/{len(domains)}] Checking {domain} ...")
        result = evaluate_domain(
            domain=domain,
            api_key=API_KEY,
            watch_domains=watch_domains,
            age_threshold_days=AGE_THRESHOLD_DAYS,
            lookalike_threshold=LOOKALIKE_THRESHOLD,
        )
        results.append(result)
        if result.risk_flag:
            print(f"    >>> HIGH RISK: registered {result.age_days} days ago, looks like {result.closest_watch_domain}")
        elif result.error:
            print(f"    Could not check this domain: {result.error}")
        else:
            print(f"    Looks OK (registered {result.age_days} days ago)")
        time.sleep(REQUEST_DELAY_SECONDS)

    write_csv(results, OUTPUT_FILE)

    flagged = [r for r in results if r.risk_flag]
    print()
    print("=" * 50)
    print(f"Done. {len(flagged)} of {len(domains)} domain(s) flagged as high risk.")
    print(f"Full results saved to: {OUTPUT_FILE}")
    print("Open that file in Excel or Google Sheets to review everything.")
    print("=" * 50)


if __name__ == "__main__":
    main()
