"""从已知入口读取公开的站点标记，只扩展现有规则的精确主机名。"""
import ipaddress
import json
import os
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from html.parser import HTMLParser
from pathlib import Path


SEEDS = {
    "51cg1": ("cg51.com", "cgicg32.com", "cgicg33.com", "chigua.com"),
    "MRDS": ("mrdsk.com", "mrds117.com", "beside.zfgkvyhnl.cc", "acid.csovtjtsy.cc", "acid.cxwerrdq.cc"),
    "Ac_fan": ("9.acfan.si", "13.acfan.si", "9jhfb13kj.fzce44pz.work"),
}
# 在自定义规则中定位原有的主机表达式，保留路径、动作和手写的 MITM 范围。
PREFIX = {"51cg1": r"(?:51cg1\.com|", "MRDS": r"(?:mrds\.com|", "Ac_fan": r"9jhfb13kj\.fzce44pz\.work"}
CANONICAL = {"51cg1": "51cg1.com", "MRDS": "www.mrds66.com"}
HOST = re.compile(r"[a-z0-9]{1,32}\.[a-z0-9]{6,24}\.(?:cc|work)")
MAX_HOSTS = 64


def allowed(site, host):
    return bool(HOST.fullmatch(host)) and host.endswith(".work" if site == "Ac_fan" else ".cc")


def fetch(host, path="/"):
    # 仅访问公开 HTTPS 地址。固定已检查的 IP，不跟随重定向，不使用凭据。
    try:
        records = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        ip = ipaddress.ip_address(records[0][4][0])
        if not ip.is_global or ip.is_multicast:
            return None
        data = subprocess.check_output([
            "curl", "-q", "-s", "--proto", "=https", "--noproxy", "*",
            "--resolve", f"{host}:443:{ip}", "--max-time", "10", "--max-filesize", "2000000",
            "-w", "\n%{http_code}\n%{redirect_url}", f"https://{host}{path}",
        ], timeout=12)
        body, code, target = data.rsplit(b"\n", 2)
        if code in (b"301", b"302", b"303", b"307", b"308"):
            return "", target.decode("ascii")
        if code == b"200":
            return body.decode("utf-8", "replace"), ""
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        pass
    return None


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.canonical = ""
        self.links = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        href = fields.get("href") or ""
        if tag == "link" and fields.get("rel") == "canonical":
            self.canonical = href.rstrip("/")
        if tag == "a" and fields.get("data-event") != "ad_click":
            self.links.append((fields.get("data-entry-key"), href))


def site_match(site, host, page, html, get):
    if site == "Ac_fan":
        if not all(s in html for s in ("<title>Ac_fan</title>", "/_app.config.js", "/manifest.webmanifest")):
            return False
        result = get(host, "/manifest.webmanifest")
        if not result:
            return None
        manifest = json.loads(result[0])
        return isinstance(manifest, dict) and manifest.get("name") == "Ac_fan" and manifest.get("short_name") == "si_ri_acfun"
    marker = 'id="home-pop-ads-data"' if site == "51cg1" else 'id="home-ad-data"'
    return page.canonical == "https://" + CANONICAL[site] and all(
        s in html for s in (marker, "/usr/themes/Mirages/", 'data-event="ad_click"', "/archives/")
    )


def ac_links(host, html, get):
    # 地址发布页的 H5 入口有时只写在静态资源中。只读文本，不执行 JS。
    for entry in re.findall(r'/assets/index\.[a-f0-9]{8}\.js', html)[:1]:
        main, _ = get(host, entry) or ("", "")
        for chunk in sorted(set(re.findall(r'index\.[a-f0-9]{8}\.js', main)))[:3]:
            text, _ = get(host, "/assets/" + chunk) or ("", "")
            if "/new/address/api/list/" in text:
                yield from re.findall(r'https?://[a-z0-9]+\.[a-z0-9]+\.work(?=["\x27/])', text)


def inspect(site, host, get):
    response = get(host)
    if not response:
        return None, []
    html, redirect = response
    if redirect:
        return None, [redirect]
    try:
        page = Page(html)
        match = site_match(site, host, page, html, get)
        if match or match is None:
            return match, []
        if site == "51cg1" and host == "cg51.com":
            return False, [u for key, u in page.links if key in ("backup", "latest")]
        if site == "MRDS" and page.canonical == "https://mrdsk.com":
            return False, [u for _, u in page.links]
        if site == "Ac_fan" and "ACFAN" in html and "/_app.config.js" in html:
            return False, [u for _, u in page.links] + list(ac_links(host, html, get))
        if host in SEEDS[site] and len(html) < 1024 and "location.replace" in html and len(page.links) == 1:
            return False, [page.links[0][1]]
    except (ValueError, AssertionError, RecursionError):
        return None, []
    return False, []


def discover(site, get, blocked):
    found, rejected, seen = set(), set(), set()
    pending = set(SEEDS[site])
    for _ in range(4):
        batch = sorted(pending - seen)[:16]
        if not batch:
            break
        seen.update(batch)
        pending = set()
        with ThreadPoolExecutor(5) as pool:
            results = pool.map(lambda h: inspect(site, h, get), batch)
            for host, (match, links) in zip(batch, results):
                if match:
                    found.add(host)
                elif match is False:
                    rejected.add(host)
                for link in links:
                    m = re.fullmatch(r"https?://([a-z0-9.]+)/?(?:\?[^#\s]*)?", link)
                    if m and allowed(site, m[1]) and not blocked(m[1]):
                        pending.add(m[1])
    return found, rejected


def expand(text, previous, blocked, today, get=fetch):
    state = {}
    summary = []
    for site, prefix in PREFIX.items():
        start = "^https://" + prefix
        anchor = next(line for line in text.splitlines() if line.startswith(start))
        pattern = anchor.split("/", 3)[2]
        found, rejected = discover(site, get, blocked)
        keep = {}
        for host, stamp in previous.get(site, {}).items():
            if allowed(site, host) and host not in rejected and not blocked(host) and 0 <= (today - date.fromisoformat(stamp)).days < 7:
                keep[host] = stamp
        keep.update({h: today.isoformat() for h in found if allowed(site, h) and not blocked(h)})
        names = [h for h in keep if not re.fullmatch(pattern, h)]
        names = sorted(names, key=lambda h: (keep[h], h), reverse=True)[:MAX_HOSTS]
        state[site] = {h: keep[h] for h in sorted(names)}
        if names:
            extra = "|".join(re.escape(h) for h in sorted(names))
            text = text.replace("^https://" + pattern + "/", f"^https://(?:{pattern}|{extra})/")
            text += "\n[MITM]\nhostname = %APPEND% " + ", ".join(sorted(names)) + "\n"
        summary.append(f"- {site} 验证通过 {len(found)} 个，自动收录 {len(names)} 个，"
                       f"其中 {len(set(names) - found)} 个沿用旧记录")
        added = sorted(set(names) - set(previous.get(site, {})))
        if added:
            summary.append("  - 新增 " + "、".join(added))
        if not found:
            summary.append(f"  - {site} 未验证到可用入口，仅保留有效期内的记录")
    return text, state, summary


def prepare(text, cache, output, filters):
    previous = json.loads(cache.read_text(encoding="utf-8"))

    def blocked(host):
        return filters.custom(host) or filters.hosts.search(host)

    text, state, summary = expand(text, previous, blocked, date.today())
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    report = "\n".join(["### 站点入口检测", *summary, ""])
    print(report)
    for line in summary:
        if "未验证到" in line:
            print("::warning::" + line[4:])
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as f:
            f.write(report + "\n")
    return text
