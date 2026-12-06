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
    return (
        f'<cvrf:cvrfdoc xmlns:cvrf="x"><Vulnerability><Title>{title}</Title>'
        f"{statuses}</Vulnerability></cvrf:cvrfdoc>"
    )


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
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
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

                got = {}
                for year in os.listdir("cvrf/fortinet"):
                    with open(f"cvrf/fortinet/{year}/{ID}.json") as f:
                        got[year] = json.load(f)["cvrf:cvrfdoc"]["Vulnerability"]["Title"]
                self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
