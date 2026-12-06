import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import update_cvrf

ID = "FG-IR-24-111"
FEED = f"""<rss><channel><item>
<link>https://fortiguard.fortinet.com/psirt/{ID}</link>
<pubDate>Tue, 08 Apr 2025 00:00:00 +0000</pubDate>
</item></channel></rss>"""


def cvrf_xml(title, products):
    ids = "".join(f"<ProductID>{p}</ProductID>" for p in products)
    statuses = f"<ProductStatuses><Status>{ids}</Status></ProductStatuses>" if ids else ""
    names = dict.fromkeys(p.split("-")[0] for p in products)
    branches = "".join(
        f'<Branch Name="{n}">'
        + "".join(
            f'<Branch><FullProductName ProductID="{p}"/></Branch>'
            for p in products
            if p.split("-")[0] == n
        )
        + "</Branch>"
        for n in names
    )
    tree = f'<ProductTree><Branch Name="Fortinet">{branches}</Branch></ProductTree>' if ids else ""
    return (
        f'<cvrf:cvrfdoc xmlns:cvrf="x"><Vulnerability><Title>{title}</Title>'
        f"{statuses}</Vulnerability>{tree}</cvrf:cvrfdoc>"
    )


def as_list(value):
    return value if isinstance(value, list) else [value]


def run_update(stored, served, refresh):
    """Run the updater on stored {year: xml} and return the resulting {year: cvrfdoc}."""
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        for year, xml in stored.items():
            os.makedirs(f"cvrf/fortinet/{year}")
            with open(f"cvrf/fortinet/{year}/{ID}.json", "w") as f:
                json.dump(update_cvrf.xmltodict.parse(xml), f)

        def get(url, **_):
            body = FEED if url == update_cvrf.FEED_URL else served
            return mock.Mock(status_code=200, text=body, content=body.encode())

        with (
            mock.patch.object(update_cvrf.requests, "get", get),
            mock.patch.object(update_cvrf.time, "sleep"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            update_cvrf.main(refresh=refresh)

        docs = {}
        for year in os.listdir("cvrf/fortinet"):
            with open(f"cvrf/fortinet/{year}/{ID}.json") as f:
                docs[year] = json.load(f)["cvrf:cvrfdoc"]
        return docs


OLD = cvrf_xml("old", ["FortiOS-7.0.14"])
NEW = cvrf_xml("new", ["FortiOS-7.0.14", "FortiOS-7.0.18"])
NEW_EMPTY = cvrf_xml("new", [])
NEW_EMPTY_STATUS = NEW_EMPTY.replace(
    "</Vulnerability>",
    '<ProductStatuses><Status Type="Known Affected"/></ProductStatuses></Vulnerability>',
)


class UpdateTest(unittest.TestCase):
    def test_update(self):
        # (name, stored {year: xml}, served xml, refresh, want {year: title})
        tests = [
            ("new advisory is saved by publication year", {}, NEW, False, {"2025": "new"}),
            ("copy in another year is not saved again", {"2024": OLD}, NEW, False, {"2024": "old"}),
            ("refresh updates the copy in place", {"2024": OLD}, NEW, True, {"2024": "new"}),
            ("refresh keeps a product list over none", {"2024": OLD}, NEW_EMPTY, True, {"2024": "old"}),
            ("refresh keeps a product list over an empty status", {"2024": OLD}, NEW_EMPTY_STATUS, True, {"2024": "old"}),
            ("refresh updates when neither has products", {"2024": cvrf_xml("old", [])}, NEW_EMPTY, True, {"2024": "new"}),
            ("refresh ignores a non-CVRF response", {"2024": cvrf_xml("old", [])}, "<html/>", True, {"2024": "old"}),
        ]
        for name, stored, served, refresh, want in tests:
            with self.subTest(name):
                docs = run_update(stored, served, refresh)
                got = {year: doc["Vulnerability"]["Title"] for year, doc in docs.items()}
                self.assertEqual(got, want)

    def test_refresh_products(self):
        # (name, stored products, served products, want products)
        tests = [
            ("dropped branch is kept", ["FortiOS-7.0.14", "FortiOS-7.2.1"], ["FortiOS-7.2.1", "FortiOS-7.2.2"], ["FortiOS-7.0.14", "FortiOS-7.2.1", "FortiOS-7.2.2"]),
            ("dropped product is kept", ["FortiOS-7.2.1", "FortiSASE-25.1.2"], ["FortiOS-7.2.1"], ["FortiOS-7.2.1", "FortiSASE-25.1.2"]),
            ("version dropped from a listed branch is removed", ["FortiOS-7.2.1", "FortiOS-7.2.2"], ["FortiOS-7.2.1"], ["FortiOS-7.2.1"]),
            ("whole-branch entry gives way to exact versions", ["FortiOS-FortiOS 7.2"], ["FortiOS-7.2.1"], ["FortiOS-7.2.1"]),
            ("whole-branch entry does not replace exact versions", ["FortiOS-7.2.1"], ["FortiOS-FortiOS 7.2"], ["FortiOS-7.2.1", "FortiOS-FortiOS 7.2"]),
            ("unchanged whole-branch entry is not repeated", ["FortiOS-FortiOS 7.2"], ["FortiOS-FortiOS 7.2"], ["FortiOS-FortiOS 7.2"]),
        ]
        for name, stored, served, want in tests:
            with self.subTest(name):
                doc = run_update({"2024": cvrf_xml("old", stored)}, cvrf_xml("new", served), True)["2024"]
                self.assertEqual(doc["Vulnerability"]["Title"], "new")
                ids = as_list(doc["Vulnerability"]["ProductStatuses"]["Status"]["ProductID"])
                self.assertEqual(sorted(ids), want)
                # the results table lists versions from the product tree
                tree = [
                    v["FullProductName"]["@ProductID"]
                    for p in as_list(doc["ProductTree"]["Branch"]["Branch"])
                    for v in as_list(p["Branch"])
                ]
                self.assertEqual(sorted(tree), want)


if __name__ == "__main__":
    unittest.main()
