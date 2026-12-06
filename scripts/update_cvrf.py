#!/usr/bin/env python3
import os
import re
import sys
import glob
import json
import datetime
import time
import requests
import xml.etree.ElementTree as ET
import xmltodict

FEED_URL = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
SLEEP_SECONDS = 30  # Sleep between CVRF requests to avoid rate limiting


def has_products(data):
    """Raises if data is not a CVRF document."""
    vuln = data["cvrf:cvrfdoc"]["Vulnerability"]
    status = (vuln.get("ProductStatuses") or {}).get("Status") or {}
    return bool(status.get("ProductID"))


def as_list(value):
    return value if isinstance(value, list) else [value]


def release_branch(product_id):
    """Both "FortiOS-7.0.14" and the whole-branch form "FortiOS-FortiOS 7.0" give "FortiOS-7.0"."""
    m = re.match(r"(.+?)-(?:\1 )?(\d+\.\d+)", product_id)
    return f"{m[1]}-{m[2]}" if m else product_id


def keep_dropped_branches(new, stored):
    """Carry over stored versions from release branches that new no longer lists.

    Fortinet drops branches from advisories without marking them unaffected.
    """
    new, stored = new["cvrf:cvrfdoc"], stored["cvrf:cvrfdoc"]
    status = new["Vulnerability"]["ProductStatuses"]["Status"]
    new_ids = as_list(status["ProductID"])
    # Exact versions are more precise, so a whole-branch entry doesn't count as listing the branch
    listed = {release_branch(i) for i in new_ids if i.startswith(release_branch(i))}
    kept = [
        i
        for i in as_list(stored["Vulnerability"]["ProductStatuses"]["Status"]["ProductID"])
        if i not in new_ids and release_branch(i) not in listed
    ]
    if not kept:
        return
    status["ProductID"] = new_ids + kept

    vendor = new["ProductTree"]["Branch"]
    vendor["Branch"] = as_list(vendor["Branch"])
    products = {p["@Name"]: p for p in vendor["Branch"]}
    for product in as_list(stored["ProductTree"]["Branch"]["Branch"]):
        versions = [
            v for v in as_list(product["Branch"]) if v["FullProductName"]["@ProductID"] in kept
        ]
        if not versions:
            continue
        if product["@Name"] in products:
            match = products[product["@Name"]]
            match["Branch"] = as_list(match["Branch"]) + versions
        else:
            vendor["Branch"].append({**product, "Branch": versions})


def main(refresh=False):
    try:
        resp = requests.get(FEED_URL, headers={"User-Agent": USER_AGENT}, timeout=30)
        resp.raise_for_status()
        root = ET.fromstring(resp.content)
    except requests.exceptions.Timeout:
        print(f"Error: RSS feed request timed out after 30 seconds")
        import sys

        sys.exit(1)
    except requests.exceptions.ConnectionError as e:
        print(f"Error: Failed to connect to RSS feed: Connection error")
        import sys

        sys.exit(1)
    except requests.exceptions.HTTPError as e:
        print(f"Error: RSS feed request failed with HTTP {e.response.status_code}")
        import sys

        sys.exit(1)
    except requests.exceptions.RequestException as e:
        print(f"Error: Failed to fetch RSS feed: {type(e).__name__}")
        import sys

        sys.exit(1)
    except ET.ParseError as e:
        print(f"Error: Failed to parse RSS feed XML: {e}")
        import sys

        sys.exit(1)

    failed_advisories = []
    for item in root.findall(".//item"):
        link = item.findtext("link")
        pub_date = item.findtext("pubDate")
        if not link or not pub_date:
            continue
        try:
            year = datetime.datetime.strptime(pub_date, "%a, %d %b %Y %H:%M:%S %z").year
        except ValueError:
            year = "unknown"
        vuln_id = link.rstrip("/").split("/")[-1]
        out_dir = os.path.join("cvrf", "fortinet", str(year))
        out_path = os.path.join(out_dir, f"{vuln_id}.json")
        # An advisory may already be stored under a different year
        existing = glob.glob(os.path.join("cvrf", "fortinet", "*", f"{vuln_id}.json"))
        if existing:
            out_path = existing[0]
        if existing and not refresh:
            print(f"Skipping {vuln_id}, already exists")
            continue

        cvrf_url = f"https://fortiguard.fortinet.com/psirt/cvrf/{vuln_id}"
        try:
            cvrf_resp = requests.get(
                cvrf_url,
                headers={"Accept": "application/xml", "User-Agent": USER_AGENT},
                timeout=30,
            )
            if cvrf_resp.status_code != 200:
                print(f"Error: Failed to fetch {vuln_id}: HTTP {cvrf_resp.status_code}")
                failed_advisories.append((vuln_id, f"HTTP {cvrf_resp.status_code}"))
                time.sleep(SLEEP_SECONDS)
                continue
        except requests.exceptions.Timeout:
            print(f"Error: Request timed out for {vuln_id}")
            failed_advisories.append((vuln_id, "Request timeout"))
            time.sleep(SLEEP_SECONDS)
            continue
        except requests.exceptions.ConnectionError:
            print(f"Error: Connection failed for {vuln_id}")
            failed_advisories.append((vuln_id, "Connection error"))
            time.sleep(SLEEP_SECONDS)
            continue
        except requests.exceptions.RequestException as e:
            print(f"Error: Failed to fetch {vuln_id}: {type(e).__name__}")
            failed_advisories.append((vuln_id, type(e).__name__))
            time.sleep(SLEEP_SECONDS)
            continue
        try:
            data = xmltodict.parse(cvrf_resp.text)
            new_has_products = has_products(data)
            if existing:
                with open(out_path, encoding="utf-8") as f:
                    stored = json.load(f)
                if has_products(stored):
                    if not new_has_products:
                        print(f"Keeping {out_path}, new version has no product list")
                        time.sleep(SLEEP_SECONDS)
                        continue
                    keep_dropped_branches(data, stored)
        except ET.ParseError as e:
            print(f"Error: XML parse error for {vuln_id}: Malformed XML")
            failed_advisories.append((vuln_id, "XML parse error"))
            time.sleep(SLEEP_SECONDS)
            continue
        except Exception as e:
            print(f"Error: Failed to parse {vuln_id}: {type(e).__name__}")
            failed_advisories.append((vuln_id, f"Parse error: {type(e).__name__}"))
            time.sleep(SLEEP_SECONDS)
            continue
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        try:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False, sort_keys=True)
        except OSError as e:
            print(f"Failed to write {out_path}: {e}")
            continue
        print(f"Saved {out_path}")
        time.sleep(SLEEP_SECONDS)  # Rate limiting: sleep after CVRF request

    if failed_advisories:
        print(f"\nFailed to process {len(failed_advisories)} advisory(ies):")
        for vuln_id, reason in failed_advisories:
            print(f"::error::Failed to process {vuln_id}: {reason}")
        print(
            f"\nNote: {len(failed_advisories)} advisory(ies) failed but workflow will continue"
        )


if __name__ == "__main__":
    main(refresh="--refresh" in sys.argv[1:])
