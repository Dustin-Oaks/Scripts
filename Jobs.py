#!/usr/bin/env python3
"""
job_matcher.py — Cloud Security Engineer job aggregator + resume matcher

WHAT THIS DOES
  - Pulls open listings from legitimate, ToS-compliant sources:
      * Adzuna Job Search API   (free, requires signup)      -> location-radius search
      * USAJobs API             (free, requires signup)      -> federal/cleared roles
      * Remotive API            (free, no key needed)        -> remote-only listings
  - Filters to: remote OR within DRIVE_TIME_LIMIT_MIN of a home location
  - Filters to: posted within FRESHNESS_DAYS_LIMIT days (ghost-job mitigation —
    see the conversation this script came from: postings-vs-hires gap is well
    documented in 2026 JOLTS/industry data, and freshness is one of the better
    signals that a req is real)
  - Flags application deadlines and "capped applicant pool" postings (common on
    USAJobs — "this announcement may close early once we receive N applications")
    so those get surfaced as urgent rather than buried
  - Scores every listing against your resume's skill/keyword profile
  - Writes a ranked CSV + a browsable HTML report with direct "Apply" links

WHAT THIS DELIBERATELY DOES NOT DO
  - It does not log into LinkedIn/Indeed/company ATS portals and submit applications.
  - It does not auto-fill or auto-upload your resume into third-party web forms.
  Most job boards' Terms of Service explicitly prohibit automated account
  activity/scraping, and ATS resume fields vary too much per-platform for a
  "universal auto-uploader" to be reliable. This script gets you a high-quality,
  ranked shortlist with one-click apply links — you (or a browser-automation
  agent you're logged in as, like Claude in Chrome) do the final submit.

SETUP
  pip install requests
  export ADZUNA_APP_ID=xxxx        # https://developer.adzuna.com/
  export ADZUNA_APP_KEY=xxxx
  export USAJOBS_API_KEY=xxxx      # https://developer.usajobs.gov/
  export USAJOBS_EMAIL=you@example.com

RUN
  python job_matcher.py
"""

import os
import csv
import re
import time
import html
import math
import requests
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Optional

# --------------------------------------------------------------------------
# CONFIG — edit these for your situation
# --------------------------------------------------------------------------

HOME_LOCATION_NAME = "McKinney, TX"
HOME_LAT = 33.1972
HOME_LON = -96.6398

DRIVE_TIME_LIMIT_MIN = 45
APPROX_DRIVE_SPEED_MPH = 45
RADIUS_MILES = int(APPROX_DRIVE_SPEED_MPH * (DRIVE_TIME_LIMIT_MIN / 60) / 1.4)  # padded

# Ghost-job mitigation: drop listings older than this unless we genuinely
# don't know the posting date (some sources omit it — we keep those but
# flag them as "date unknown" rather than silently dropping real leads).
FRESHNESS_DAYS_LIMIT = 14
DEADLINE_SOON_DAYS = 5   # flag "apply soon" if deadline is this close

# Modify JOB_TITLES and RESUME_KEYWORDS to match your own resume/skill profile. The
# script will score each listing against your keywords and rank them accordingly.

JOB_TITLES = [
    "Cloud Security Engineer",
    "Security Engineer",
    "Cloud Security Architect",
    "DevSecOps Engineer",
    "Information Security Engineer",
]

RESUME_KEYWORDS = {
    "azure": 5, "gcp": 5, "google cloud": 5, "aws": 3,
    "cloud security": 5, "cloud migration": 3, "hybrid cloud": 3,
    "top secret": 8, "ts/sci": 8, "sci eligib": 8, "security clearance": 6,
    "cleared": 4, "dod": 4,
    "vulnerability assessment": 4, "insider threat": 5, "ueba": 5,
    "risk management": 3, "nist": 4, "compliance": 2, "audit": 2,
    "penetration testing": 3, "burp suite": 2, "wireshark": 2, "metasploit": 2,
    "siem": 3, "threat intelligence": 4, "osint": 2,
    "docker": 3, "containeriz": 3, "ci/cd": 3, "github actions": 3,
    "kubernetes": 3, "terraform": 3, "devsecops": 5,
    "python": 3, "fastapi": 2, "postgresql": 1, "api": 1,
    "rag": 1, "llm": 1, "langgraph": 1,
}

# Phrases that signal a capped/limited applicant pool (common on USAJobs and
# some corporate ATS postings). These are urgency signals, not disqualifiers —
# they usually mean the req is real and moving fast, not fake.
APPLICANT_CAP_PATTERNS = [
    r"first\s+(\d{2,4})\s+applicants",
    r"limited to\s+(\d{2,4})\s+applicants",
    r"may close (?:this announcement )?(?:early|sooner)",
    r"once\s+(?:we|the agency)\s+(?:receive|has received)\s+(\d{2,4})\s+applications",
    r"this announcement may be closed",
    r"early cut[- ]?off",
]

OUTPUT_DIR = "output"
os.makedirs(OUTPUT_DIR, exist_ok=True)
NOW = datetime.now(timezone.utc)


# --------------------------------------------------------------------------
# DATA MODEL
# --------------------------------------------------------------------------

@dataclass
class Listing:
    source: str
    title: str
    company: str
    location: str
    is_remote: bool
    url: str
    description: str = ""
    posted_raw: Optional[str] = None
    deadline_raw: Optional[str] = None
    distance_miles: Optional[float] = None
    score: int = field(default=0)
    matched_keywords: list = field(default_factory=list)
    days_since_posted: Optional[int] = None
    days_until_deadline: Optional[int] = None
    applicant_cap_flag: bool = False
    applicant_cap_detail: Optional[str] = None
    urgency: str = ""  # human-readable urgency label

    def key(self):
        return re.sub(r"\W+", "", (self.title + self.company).lower())


# --------------------------------------------------------------------------
# HELPERS
# --------------------------------------------------------------------------

def haversine_miles(lat1, lon1, lat2, lon2):
    R = 3958.8
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlambda / 2) ** 2
    return 2 * R * math.asin(math.sqrt(a))


def parse_date(date_str: Optional[str]) -> Optional[datetime]:
    if not date_str:
        return None
    date_str = date_str.strip()
    fmts = ["%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S.%f%z"]
    for fmt in fmts:
        try:
            dt = datetime.strptime(date_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    # last resort: grab first YYYY-MM-DD substring
    m = re.search(r"\d{4}-\d{2}-\d{2}", date_str)
    if m:
        try:
            return datetime.strptime(m.group(0), "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def detect_applicant_cap(text: str) -> tuple[bool, Optional[str]]:
    text_l = text.lower()
    for pattern in APPLICANT_CAP_PATTERNS:
        m = re.search(pattern, text_l)
        if m:
            snippet_start = max(0, m.start() - 30)
            snippet = text[snippet_start:m.end() + 30].strip()
            return True, snippet
    return False, None


def enrich_listing(listing: Listing) -> Listing:
    posted_dt = parse_date(listing.posted_raw)
    if posted_dt:
        listing.days_since_posted = (NOW - posted_dt).days

    deadline_dt = parse_date(listing.deadline_raw)
    if deadline_dt:
        listing.days_until_deadline = (deadline_dt - NOW).days

    has_cap, detail = detect_applicant_cap(listing.description or "")
    listing.applicant_cap_flag = has_cap
    listing.applicant_cap_detail = detail

    # urgency label
    tags = []
    if listing.applicant_cap_flag:
        tags.append("CAPPED POOL — apply fast")
    if listing.days_until_deadline is not None:
        if listing.days_until_deadline < 0:
            tags.append("deadline passed")
        elif listing.days_until_deadline <= DEADLINE_SOON_DAYS:
            tags.append(f"deadline in {listing.days_until_deadline}d")
    if listing.days_since_posted is not None and listing.days_since_posted <= 2:
        tags.append("just posted")
    listing.urgency = ", ".join(tags)
    return listing


def passes_freshness_filter(listing: Listing) -> bool:
    """Keep if posted within window, OR we genuinely don't know the date
    (better to surface an unknown-date lead than silently drop it)."""
    if listing.days_since_posted is None:
        return True
    return listing.days_since_posted <= FRESHNESS_DAYS_LIMIT


def passes_deadline_filter(listing: Listing) -> bool:
    """Drop only if we KNOW the deadline has passed."""
    if listing.days_until_deadline is None:
        return True
    return listing.days_until_deadline >= 0


# --------------------------------------------------------------------------
# SOURCE 1: Adzuna
# --------------------------------------------------------------------------

def fetch_adzuna(title_query: str) -> list[Listing]:
    app_id = os.getenv("ADZUNA_APP_ID")
    app_key = os.getenv("ADZUNA_APP_KEY")
    if not app_id or not app_key:
        print("  [Adzuna] Skipped — set ADZUNA_APP_ID / ADZUNA_APP_KEY to enable.")
        return []

    results = []
    url = "https://api.adzuna.com/v1/api/jobs/us/search/1"
    params = {
        "app_id": app_id,
        "app_key": app_key,
        "results_per_page": 50,
        "what": title_query,
        "where": HOME_LOCATION_NAME,
        "distance": RADIUS_MILES,
        "sort_by": "date",  # newest first — helps freshness filtering
        "content-type": "application/json",
    }
    try:
        resp = requests.get(url, params=params, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        for job in data.get("results", []):
            lat = job.get("latitude")
            lon = job.get("longitude")
            dist = haversine_miles(HOME_LAT, HOME_LON, lat, lon) if lat and lon else None
            results.append(Listing(
                source="Adzuna",
                title=job.get("title", ""),
                company=(job.get("company") or {}).get("display_name", "Unknown"),
                location=(job.get("location") or {}).get("display_name", ""),
                is_remote="remote" in (job.get("title", "") + job.get("description", "")).lower(),
                url=job.get("redirect_url", ""),
                description=job.get("description", ""),
                posted_raw=job.get("created"),
                distance_miles=round(dist, 1) if dist is not None else None,
            ))
    except requests.RequestException as e:
        print(f"  [Adzuna] Error: {e}")
    return results


# --------------------------------------------------------------------------
# SOURCE 2: USAJobs — deadlines and applicant caps matter most here
# --------------------------------------------------------------------------

def fetch_usajobs(title_query: str) -> list[Listing]:
    api_key = os.getenv("USAJOBS_API_KEY")
    email = os.getenv("USAJOBS_EMAIL")
    if not api_key or not email:
        print("  [USAJobs] Skipped — set USAJOBS_API_KEY / USAJOBS_EMAIL to enable.")
        return []

    results = []
    url = "https://data.usajobs.gov/api/search"
    headers = {
        "Host": "data.usajobs.gov",
        "User-Agent": email,
        "Authorization-Key": api_key,
    }
    params = {
        "Keyword": title_query,
        "LocationName": "Dallas, Texas",
        "Radius": RADIUS_MILES,
        "ResultsPerPage": 50,
        "SortField": "OpenDate",
        "SortDirection": "Descending",
    }
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        for item in data.get("SearchResult", {}).get("SearchResultItems", []):
            j = item.get("MatchedObjectDescriptor", {})
            locs = j.get("PositionLocation", [{}])
            loc_name = locs[0].get("LocationName", "") if locs else ""
            details = j.get("UserArea", {}).get("Details", {})
            # USAJobs often puts "may close early" / applicant-cap language in
            # HowToApply or JobSummary rather than a structured field.
            summary_blob = " ".join(filter(None, [
                details.get("JobSummary", ""),
                details.get("HowToApply", ""),
                details.get("WhoMayApply", {}).get("Name", "") if isinstance(details.get("WhoMayApply"), dict) else "",
            ]))
            results.append(Listing(
                source="USAJobs",
                title=j.get("PositionTitle", ""),
                company=j.get("OrganizationName", "Federal Government"),
                location=loc_name,
                is_remote="remote" in loc_name.lower(),
                url=j.get("PositionURI", ""),
                description=summary_blob,
                posted_raw=j.get("PublicationStartDate"),
                # PositionEndDate is USAJobs' field for the application close date
                deadline_raw=j.get("ApplicationCloseDate") or j.get("PositionEndDate"),
            ))
    except requests.RequestException as e:
        print(f"  [USAJobs] Error: {e}")
    return results


# --------------------------------------------------------------------------
# SOURCE 3: Remotive
# --------------------------------------------------------------------------

def fetch_remotive(title_query: str) -> list[Listing]:
    results = []
    url = "https://remotive.com/api/remote-jobs"
    params = {"search": title_query}
    try:
        resp = requests.get(url, params=params, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        for job in data.get("jobs", []):
            results.append(Listing(
                source="Remotive",
                title=job.get("title", ""),
                company=job.get("company_name", "Unknown"),
                location=job.get("candidate_required_location", "Remote"),
                is_remote=True,
                url=job.get("url", ""),
                description=job.get("description", ""),
                posted_raw=job.get("publication_date"),
            ))
    except requests.RequestException as e:
        print(f"  [Remotive] Error: {e}")
    return results


# --------------------------------------------------------------------------
# SCORING
# --------------------------------------------------------------------------

def score_listing(listing: Listing) -> Listing:
    text = f"{listing.title} {listing.description}".lower()
    score = 0
    matched = []
    for kw, weight in RESUME_KEYWORDS.items():
        if kw in text:
            score += weight
            matched.append(kw)
    listing.score = score
    listing.matched_keywords = matched
    return listing


# --------------------------------------------------------------------------
# MAIN
# --------------------------------------------------------------------------

def main():
    print(f"Searching near {HOME_LOCATION_NAME} (~{RADIUS_MILES}mi / {DRIVE_TIME_LIMIT_MIN}min proxy) or remote, "
          f"posted within {FRESHNESS_DAYS_LIMIT} days...\n")

    all_listings: dict[str, Listing] = {}
    dropped_stale = 0
    dropped_location = 0
    dropped_expired = 0

    for title in JOB_TITLES:
        print(f"Query: '{title}'")
        for fetcher in (fetch_adzuna, fetch_usajobs, fetch_remotive):
            for listing in fetcher(title):
                listing = enrich_listing(listing)

                loc_ok = listing.is_remote or listing.distance_miles is None or listing.distance_miles <= RADIUS_MILES
                if not loc_ok:
                    dropped_location += 1
                    continue
                if not passes_freshness_filter(listing):
                    dropped_stale += 1
                    continue
                if not passes_deadline_filter(listing):
                    dropped_expired += 1
                    continue

                scored = score_listing(listing)
                # small bonus for urgency signals so real, moving reqs float up
                if scored.applicant_cap_flag:
                    scored.score += 2
                if scored.days_since_posted is not None and scored.days_since_posted <= 2:
                    scored.score += 1

                k = scored.key()
                if k not in all_listings or scored.score > all_listings[k].score:
                    all_listings[k] = scored
        time.sleep(0.5)

    ranked = sorted(all_listings.values(), key=lambda x: x.score, reverse=True)

    print(f"\nFiltered out: {dropped_stale} stale (>{FRESHNESS_DAYS_LIMIT}d old), "
          f"{dropped_location} out of range, {dropped_expired} past deadline")

    if not ranked:
        print("\nNo results — did you set API keys? See the SETUP section at the top of this file.")
        return

    # CSV
    csv_path = os.path.join(OUTPUT_DIR, "job_shortlist.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Score", "Urgency", "Title", "Company", "Location", "Remote",
                          "Distance (mi)", "Days Since Posted", "Days Until Deadline",
                          "Matched Keywords", "Source", "Apply URL"])
        for l in ranked:
            writer.writerow([l.score, l.urgency, l.title, l.company, l.location, l.is_remote,
                              l.distance_miles, l.days_since_posted, l.days_until_deadline,
                              "; ".join(l.matched_keywords), l.source, l.url])
    print(f"Wrote {len(ranked)} listings to {csv_path}")

    # HTML report
    html_path = os.path.join(OUTPUT_DIR, "job_shortlist.html")
    rows = ""
    for l in ranked:
        badge = "Remote" if l.is_remote else (f"{l.distance_miles} mi" if l.distance_miles is not None else "Location TBD")
        fresh = f"{l.days_since_posted}d ago" if l.days_since_posted is not None else "date unknown"
        deadline = f"{l.days_until_deadline}d left" if l.days_until_deadline is not None else "—"
        urgency_html = f'<span class="urgent">{html.escape(l.urgency)}</span>' if l.urgency else ""
        rows += f"""
        <tr>
          <td class="score">{l.score}</td>
          <td>{urgency_html}</td>
          <td>{html.escape(l.title)}</td>
          <td>{html.escape(l.company)}</td>
          <td>{html.escape(l.location)} <span class="badge">{badge}</span></td>
          <td>{fresh}</td>
          <td>{deadline}</td>
          <td>{html.escape(", ".join(l.matched_keywords[:6]))}</td>
          <td>{html.escape(l.source)}</td>
          <td><a href="{html.escape(l.url)}" target="_blank">Apply →</a></td>
        </tr>"""

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Job Shortlist</title>
<style>
  body {{ font-family: -apple-system, Arial, sans-serif; margin: 2rem; background:#fafafa; }}
  h1 {{ font-size: 1.4rem; }}
  table {{ border-collapse: collapse; width: 100%; background: white; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #eee; text-align: left; font-size: 0.85rem; }}
  th {{ background: #f0f0f0; }}
  .score {{ font-weight: bold; color: #b45309; }}
  .badge {{ font-size: 0.75rem; background:#eef; padding:2px 6px; border-radius:4px; margin-left:6px; }}
  .urgent {{ font-size: 0.75rem; background:#fee2e2; color:#991b1b; padding:2px 6px; border-radius:4px; }}
  tr:hover {{ background: #fff8ec; }}
</style></head>
<body>
<h1>Cloud Security Engineer — Job Shortlist</h1>
<p>Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} — {len(ranked)} listings, remote or within ~{RADIUS_MILES}mi
of {HOME_LOCATION_NAME}, posted within {FRESHNESS_DAYS_LIMIT} days
({dropped_stale} stale, {dropped_location} out of range, {dropped_expired} expired were filtered out)</p>
<table>
<tr><th>Score</th><th>Urgency</th><th>Title</th><th>Company</th><th>Location</th><th>Posted</th><th>Deadline</th><th>Matched Skills</th><th>Source</th><th></th></tr>
{rows}
</table>
</body></html>""")
    print(f"Wrote HTML report to {html_path}")
    print("\nTop 5:")
    for l in ranked[:5]:
        urgency_str = f" [{l.urgency}]" if l.urgency else ""
        print(f"  [{l.score:>2}] {l.title} — {l.company} ({l.location}){urgency_str}")


if __name__ == "__main__":
    main()
