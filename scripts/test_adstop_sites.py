import json
import unittest
from collections import Counter
from datetime import date
from pathlib import Path
from unittest.mock import patch

import adstop_sites as sites
import build_adstop as builder


ROOT = Path(__file__).resolve().parents[1]
CUSTOM = (ROOT / "custom/adstop.add.sgmodule").read_text(encoding="utf-8")
TODAY = date(2027, 1, 8)
CG = "one.cgmirror.cc"
MR = "two.mrmirror.cc"
AC = "abc.acmirror.work"


def page(canonical, marker):
    return (f'<link rel="canonical" href="https://{canonical}/">'
            f'<script id="{marker}"></script>/usr/themes/Mirages/ /archives/ data-event="ad_click"')


class SiteTests(unittest.TestCase):
    def setUp(self):
        self.pages = {
            "cg51.com": f'<a data-entry-key="latest" href="https://{CG}"></a>'
                        '<a href="https://ads.adserver.cc/"></a>',
            CG: page("51cg1.com", "home-pop-ads-data"),
            "mrds117.com": '<a id="x"href="https://www.directory.cc/"></a>location.replace',
            "www.directory.cc": f'<link rel="canonical" href="https://mrdsk.com/"><a href="https://{MR}/">',
            MR: page("www.mrds66.com", "home-ad-data"),
            "9.acfan.si": ("", "https://hub.acmirror.work/"),
            "hub.acmirror.work": "ACFAN /_app.config.js /assets/index.12345678.js",
            "hub.acmirror.work/assets/index.12345678.js": "./index.aaaaaaaa.js",
            "hub.acmirror.work/assets/index.aaaaaaaa.js": f'/new/address/api/list/ "https://{AC}"',
            AC: "<title>Ac_fan</title> /_app.config.js /manifest.webmanifest",
            AC + "/manifest.webmanifest": json.dumps({"name": "Ac_fan", "short_name": "si_ri_acfun"}),
        }
        self.requests = set()

    def get(self, host, path="/"):
        self.requests.add(host)
        data = self.pages.get(host + path.rstrip("/"))
        return (data, "") if isinstance(data, str) else data

    def expand(self, previous=None):
        return sites.expand(CUSTOM, previous or {}, lambda h: "blocked" in h, TODAY, self.get)[:2]

    def test_module(self):
        text, state = self.expand()
        self.assertNotIn("ads.adserver.cc", self.requests)
        src = builder.Source(builder.CUSTOM, {"name": "custom"}, Counter())
        src.parse(text)
        rules = builder.merge([src])
        hosts, dead = builder.choose_mitm([src], rules, builder.Filters({}, None))
        self.assertFalse(dead or src.dropped)
        for site, host, url, count in [
            ("51cg1", CG, "/archives/123/", 4), ("MRDS", MR, "/archives/456/", 4),
            ("Ac_fan", AC, "/api/web-ad-sdk/config", 1),
        ]:
            self.assertEqual(state[site], {host: TODAY.isoformat()})
            self.assertIn(host, hosts)
            self.assertNotIn("*." + host.split(".", 1)[1], hosts)
            for target, n in [(host, count), ("x." + host, 0), (host + ".invalid", 0)]:
                self.assertEqual(sum(bool(r.rx.search("https://" + target + url)) for r in rules), n)
        self.assertIn("storage", text)
        self.assertIn("ecom.map.baidu.com", hosts)

    def test_rejection(self):
        self.pages[CG] = self.pages[MR]
        self.pages[MR] = '<link rel="canonical" href="https://www.mrds66.com/">'
        self.pages[AC + "/manifest.webmanifest"] = "{}"
        self.pages["cgicg32.com"] = ("", "https://bad.blocked.cc/")
        self.pages["cgicg33.com"] = ("", "https://evil.invalid@one.cgmirror.cc/")
        self.assertEqual(self.expand({"51cg1": {CG: "2027-01-07"}})[0], CUSTOM)
        self.assertNotIn("bad.blocked.cc", self.requests)

    def test_expiration(self):
        self.pages.clear()
        _, cache = self.expand({"MRDS": {MR: "2027-01-02", "old.expired.cc": "2027-01-01",
                                          "*.invalid.cc": "2027-01-06", "bad.blocked.cc": "2027-01-06"}})
        self.assertEqual(cache["MRDS"], {MR: "2027-01-02"})

    @patch("adstop_sites.subprocess.check_output")
    @patch("adstop_sites.socket.getaddrinfo")
    def test_private_address(self, resolve, run):
        for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.31.1", "198.18.0.1"):
            resolve.return_value = [(None, None, None, None, (ip, 443))]
            self.assertIsNone(sites.fetch(CG))
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
