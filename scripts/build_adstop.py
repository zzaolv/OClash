#!/usr/bin/env python3
"""把多个上游的去广告模块合并成 AdStop 能直接订阅的一个模块。

做法:
- AdStop 逐行识别 Surge / Loon / Quantumult X 语法, 所以规则原样保留, 不做有损转换
- 来源按 sources.json 里的顺序排优先级; 同一个接口只留优先级最高的来源的处理,
  避免两位作者的脚本先后改同一份内容
- 不收: 伪造会员的脚本、会连第三方服务器的脚本、混淆过看不出内容的脚本、银行支付政务类域名、
  没有限定域名的规则
- AdStop 的正则和 jq 不支持的写法, 能等价改写的改写, 不能的丢弃并计数
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import itertools
import json
import re
import re._constants as sre_c
import re._parser as sre_p
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


class SourceFetchError(RuntimeError):
    pass


def _fetch_once(url: str, timeout: int, user_agent: str) -> bytes:
    req = Request(url, headers={"User-Agent": user_agent})
    with urlopen(req, timeout=timeout) as resp:  # nosec B310
        return resp.read()


def _derive_mirror_urls(url: str) -> List[str]:
    mirrors: List[str] = []

    m = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$", url)
    if m:
        owner, repo, ref, path = m.groups()
        mirrors.append(f"https://github.com/{owner}/{repo}/raw/{ref}/{path}")
        return mirrors

    m = re.match(r"^https://github\.com/([^/]+)/([^/]+)/raw/refs/heads/([^/]+)/(.+)$", url)
    if m:
        owner, repo, ref, path = m.groups()
        mirrors.append(f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}")
        mirrors.append(f"https://github.com/{owner}/{repo}/raw/{ref}/{path}")
        return mirrors

    m = re.match(r"^https://github\.com/([^/]+)/([^/]+)/raw/([^/]+)/(.+)$", url)
    if m:
        owner, repo, ref, path = m.groups()
        mirrors.append(f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}")
        return mirrors

    return mirrors


def _expand_urls(source_conf: Dict) -> List[str]:
    configured = source_conf.get("urls")
    if configured is not None:
        base_urls = [u for u in configured if isinstance(u, str) and u]
    else:
        url = source_conf.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError("source must define url or urls")
        base_urls = [url]

    out: List[str] = []
    seen: Set[str] = set()
    for url in base_urls:
        for candidate in [url, *_derive_mirror_urls(url)]:
            if candidate and candidate not in seen:
                seen.add(candidate)
                out.append(candidate)
    return out


def fetch_bytes(
    source_conf: Dict,
    timeout: int,
    user_agent: str,
    retries: int,
    retry_backoff: float,
) -> Tuple[bytes, str]:
    urls = _expand_urls(source_conf)
    last_error: Optional[Exception] = None

    for url in urls:
        for attempt in range(1, retries + 1):
            try:
                return _fetch_once(url, timeout=timeout, user_agent=user_agent), url
            except HTTPError as exc:
                last_error = exc
                print(
                    f"[WARN] fetch failed: {url} (attempt {attempt}/{retries}): {exc}",
                    file=sys.stderr,
                )
                if exc.code == 404:
                    break
                if attempt < retries and retry_backoff > 0:
                    time.sleep(retry_backoff * attempt)
            except (URLError, TimeoutError, OSError) as exc:
                last_error = exc
                print(
                    f"[WARN] fetch failed: {url} (attempt {attempt}/{retries}): {exc}",
                    file=sys.stderr,
                )
                if attempt < retries and retry_backoff > 0:
                    time.sleep(retry_backoff * attempt)

    raise SourceFetchError(
        f"all fetch attempts failed for {', '.join(urls)}; last error: {last_error}"
    )


def fetch_text(
    source_conf: Dict,
    timeout: int,
    user_agent: str,
    retries: int,
    retry_backoff: float,
) -> Tuple[str, str]:
    data, used_url = fetch_bytes(
        source_conf,
        timeout=timeout,
        user_agent=user_agent,
        retries=retries,
        retry_backoff=retry_backoff,
    )
    return data.decode("utf-8", errors="replace"), used_url


def tokenize_line(line: str) -> List[str]:
    """Matches adstop/src/rule/parser.rs `tokenize_line` exactly."""
    tokens: List[str] = []
    current: List[str] = []
    in_quotes = False
    quoted = False
    chars = list(line)
    i = 0
    n = len(chars)

    while i < n:
        ch = chars[i]
        if ch == '"':
            in_quotes = not in_quotes
            quoted = True
        elif ch in (" ", "\t") and not in_quotes:
            if current or quoted:
                tokens.append("".join(current))
                current = []
                quoted = False
        elif ch == "\\":
            if i + 1 < n and chars[i + 1] in ('"', "\\"):
                current.append(chars[i + 1])
                i += 1
            else:
                current.append("\\")
        elif (
            not in_quotes
            and ch in ("#", ";")
            and (i == 0 or chars[i - 1] in (" ", "\t"))
        ):
            break
        elif (
            not in_quotes
            and ch == "/"
            and i + 1 < n
            and chars[i + 1] == "/"
            and (i == 0 or chars[i - 1] in (" ", "\t"))
        ):
            break
        else:
            current.append(ch)
        i += 1

    if current or quoted:
        tokens.append("".join(current))

    return tokens


def split_params(s: str) -> List[Tuple[str, str]]:
    """Matches adstop/src/rule/parser.rs `split_params`."""
    segments: List[str] = []
    current: List[str] = []
    in_quotes = False
    for ch in s:
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
        elif ch == "," and not in_quotes:
            segments.append("".join(current))
            current = []
        else:
            current.append(ch)
    segments.append("".join(current))

    out: List[Tuple[str, str]] = []
    for seg in segments:
        stripped = seg.lstrip()
        kv = None
        if "=" in stripped:
            k, v = stripped.split("=", 1)
            k_clean = k.strip()
            if k_clean and all(c.isalnum() or c in ("-", "_") for c in k_clean):
                kv = (k_clean.lower(), v)
        if kv is not None:
            out.append(kv)
        elif out:
            prev_k, prev_v = out[-1]
            out[-1] = (prev_k, f"{prev_v},{seg}")
    return out


def param_value(params: List[Tuple[str, str]], key: str) -> Optional[str]:
    for k, v in params:
        if k == key:
            v = v.strip()
            # strip inline comments if unquoted
            if not (v.startswith('"') and v.endswith('"')):
                for comment_sep in (" #", " ;", " //", "\t#", "\t;", "\t//"):
                    idx = v.find(comment_sep)
                    if idx != -1:
                        v = v[:idx].strip()
            if len(v) >= 2 and v.startswith('"') and v.endswith('"'):
                v = v[1:-1]
            return v
    return None


# ---------------------------------------------------------------- 兼容性改写

UNSUPPORTED_REGEX = re.compile(r"\(\?<?[=!]|\(\?>|(?<!\\)\\[1-9]")


def fix_regex(pattern: str) -> Optional[str]:
    """改写成 Rust regex 能编译的写法; 做不到返回 None"""
    p = pattern.replace("(?>", "(?:")  # 原子组只影响回溯, 换成普通分组匹配范围不会变小
    p = re.sub(r"\.\\cn\b", r"\\.cn", p)  # 上游笔误 `.\cn`
    p = re.sub(r"\(\?=(?:\$\|&|&\|\$)\)", "(?:&|$)", p)
    p = re.sub(r"\(\?=\\\?\)", r"\\?", p)
    if UNSUPPORTED_REGEX.search(p):
        return None
    try:
        re.compile(p)
    except re.error:
        return None
    return p


def _balanced(text: str, start: int) -> int:
    """text[start] 是左括号, 返回配对右括号的位置 (忽略字符串里的括号), 找不到返回 -1"""
    depth, quoted, i = 0, False, start
    while i < len(text):
        c = text[i]
        if c == "\\" and quoted:
            i += 1
        elif c == '"':
            quoted = not quoted
        elif not quoted and c in "([{":
            depth += 1
        elif not quoted and c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _jq_path(path: list) -> str:
    return "." + "".join(f"[{json.dumps(k, ensure_ascii=False)}]" for k in path)


def fix_jq(expr: str) -> Optional[str]:
    """AdStop 的 jq 没有 setpath / delpaths, 固定路径时改写成赋值和 del"""
    for name in ("delpaths", "setpath"):
        while (at := expr.find(name + "(")) != -1:
            end = _balanced(expr, at + len(name))
            if end == -1:
                return None
            inner = expr[at + len(name) + 1 : end]
            try:
                if name == "delpaths":
                    new = "del(" + ", ".join(_jq_path(p) for p in json.loads(inner)) + ")"
                else:
                    stop = _balanced(inner, 0)
                    sep, value = inner[stop + 1 :].split(";", 1)
                    if sep.strip():
                        return None
                    new = f"({_jq_path(json.loads(inner[: stop + 1]))} = {value.strip()})"
            except (ValueError, TypeError):
                return None
            expr = expr[:at] + new + expr[end + 1 :]
    return expr


# ---------------------------------------------------------------- 由正则生成样例网址

_CATEGORY = {sre_c.CATEGORY_DIGIT: "1", sre_c.CATEGORY_WORD: "a", sre_c.CATEGORY_SPACE: " ",
             sre_c.CATEGORY_NOT_DIGIT: "a", sre_c.CATEGORY_NOT_WORD: "-", sre_c.CATEGORY_NOT_SPACE: "a"}
MAX_SAMPLES = 48


def _pick(items) -> str:
    if items and items[0][0] is sre_c.NEGATE:
        banned = {v for op, v in items[1:] if op is sre_c.LITERAL}
        ranges = [v for op, v in items[1:] if op is sre_c.RANGE]
        for c in "abcxyz019-_%":
            if ord(c) not in banned and not any(lo <= ord(c) <= hi for lo, hi in ranges):
                return c
        return "~"
    for op, v in items:
        if op is sre_c.LITERAL:
            return chr(v)
        if op is sre_c.RANGE:
            return chr(v[0])
        if op is sre_c.CATEGORY:
            return _CATEGORY.get(v, "a")
    return "a"


def _expand(tree, repeated: bool = False) -> List[str]:
    out = [""]
    for op, v in tree:
        if op is sre_c.LITERAL:
            parts = [chr(v)]
        elif op is sre_c.NOT_LITERAL:
            parts = ["a" if v != ord("a") else "b"]
        elif op is sre_c.ANY:  # 单独一个点多半是域名里忘了转义, 样例里按真正的点处理
            parts = ["a" if repeated else "."]
        elif op is sre_c.IN:
            parts = [_pick(v)]
        elif op is sre_c.BRANCH:
            parts = list(itertools.chain.from_iterable(_expand(b) for b in v[1]))
        elif op is sre_c.SUBPATTERN:
            parts = _expand(v[3])
        elif op in (sre_c.MAX_REPEAT, sre_c.MIN_REPEAT, getattr(sre_c, "POSSESSIVE_REPEAT", None)):
            lo, hi, sub = v
            one = _expand(sub, len(sub) == 1)
            if lo == 0:
                parts = [""] + (one if hi else [])
            else:
                parts = [x * lo for x in one]
        else:
            parts = [""]
        seen = dict.fromkeys(a + b for a, b in itertools.product(out[:MAX_SAMPLES], parts[:MAX_SAMPLES]))
        # 组合太多时均匀抽取, 让每个分支都留有代表
        keys = list(seen)
        step = max(1, -(-len(keys) // MAX_SAMPLES))
        out = keys[::step]
    return out


def samples_of(pattern: str) -> List[str]:
    try:
        rx, cands = re.compile(pattern), _expand(sre_p.parse(pattern))
    except (re.error, RecursionError):
        return []
    out = []
    for c in cands:
        if not c.startswith("http"):
            i = c.find("http")
            c = c[i:] if i > 0 else c
        if c.startswith("http") and rx.search(c):
            out.append(c)
    return list(dict.fromkeys(out))


def host_of(url: str) -> str:
    """取主机名; AdStop 只接管 80 和 443 端口, 其他端口和不合法的写法返回空"""
    try:
        parts = urlsplit(url)
        return (parts.hostname or "").lower() if parts.port in (None, 80, 443) else ""
    except ValueError:
        return ""


def host_regex(pattern: str) -> Optional[str]:
    """取出正则里主机名 (含端口) 那一段; 斜杠在括号里时返回 None"""
    m = re.search(r":(?:\\?/){2}", pattern)
    if not m:
        return None
    i, depth, in_class = m.end(), 0, False
    start = i
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            if pattern[i + 1] == "/":
                break
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return None
        elif c == "/":
            break
        i += 1
    if depth != 0:
        return None
    return pattern[start:i].rstrip("$") or None


# ---------------------------------------------------------------- 解析

SECTIONS = {
    "rule": "rule", "filter_local": "rule",
    "url rewrite": "url", "rewrite": "loon", "rewrite_local": "qx",
    "header rewrite": "header", "body rewrite": "body",
    "map local": "map", "map_local": "map", "script": "script", "mitm": "mitm",
}
OUTPUT = [("rule", "[Rule]"), ("url", "[URL Rewrite]"), ("map", "[Map Local]"), ("header", "[Header Rewrite]"),
          ("body", "[Body Rewrite]"), ("script", "[Script]"), ("loon", "[Rewrite]"), ("qx", "[rewrite_local]")]
REJECTS = {"reject", "reject-200", "reject-dict", "reject-array", "reject-img", "reject-tinygif"}
REJECT_ALIAS = {"reject-drop": "reject", "reject-no-drop": "reject", "reject-204": "reject-200"}


@dataclass
class Rule:
    section: str
    line: str
    pattern: str
    effect: str  # dns / stop (直接给出结果) / request / response (改内容) / header
    source: int
    script: str = ""
    samples: List[str] = field(default_factory=list)
    rx: Optional[re.Pattern] = None

    def hosts(self) -> Set[str]:
        return {h for h in map(host_of, self.samples) if h}


CUSTOM = -1  # 自定义规则的来源编号


class Source:
    def __init__(self, index: int, conf: Dict, drops: Counter):
        self.index, self.conf, self.drops = index, conf, drops
        self.rules: List[Rule] = []
        self.mitm: List[str] = []
        self.dropped: List[Tuple[str, str]] = []

    def drop(self, reason: str, line: str = "") -> None:
        self.drops[reason] += 1
        self.dropped.append((reason, line))

    def _arguments(self, text: str) -> str:
        """填入模块参数的默认值, 清单里可以改 (设为 # 表示关掉对应的规则)"""
        values: Dict[str, str] = {}
        m = re.search(r"(?m)^#!arguments\s*=\s*(.+)$", text)
        if m:
            for item in re.findall(r'(?:"[^"]*"|[^,"])+', m.group(1)):
                k, _, v = item.partition(":")
                values[k.strip().strip('"')] = v.strip().strip('"')
        values.update(self.conf.get("arguments", {}))
        for k, v in values.items():
            text = text.replace("{{{" + k + "}}}", v).replace("%" + k + "%", v)
        return text

    def parse(self, text: str) -> None:
        text = self._arguments(text.replace("\ufeff", ""))
        for edit in self.conf.get("edits", []):
            if edit["find"] not in text:
                print(f"[WARN] {self.conf['name']}: 找不到要修改的内容, 上游可能改了写法: {edit['find']}", file=sys.stderr)
            text = text.replace(edit["find"], edit["replace"])
        section = "qx" if self.conf.get("type") == "quanx_conf" else ""
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line[0] in "#;!" or line.startswith("//"):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = SECTIONS.get(line[1:-1].strip().lower(), "")
                continue
            if section == "mitm" or re.match(r"(?i)hostname\s*=", line):
                self._mitm(line)
            elif section:
                getattr(self, "_" + section)(line)

    def _mitm(self, line: str) -> None:
        key, _, value = line.partition("=")
        if key.strip().lower() != "hostname":
            return
        for item in re.split(r"[,\s]+", value):
            item = item.strip().lower()
            if item and "%" not in item and "#" not in item and item.isascii():
                self.mitm.append(item)

    def _add(self, section: str, line: str, pattern: str, effect: str, script: str = "") -> None:
        fixed = fix_regex(pattern)
        if fixed is None:
            return self.drop("正则有环视等不支持的写法", line)
        if fixed != pattern:
            line = line.replace(pattern, fixed, 1)
        if section in ("header", "body"):  # 查找用的第二个正则也有同样的写法
            line = line.replace("(?>", "(?:")
        self.rules.append(Rule(section, line, fixed, effect, self.index, script, samples_of(fixed), re.compile(fixed)))

    def _rule(self, line: str) -> None:
        line = re.split(r"\s+(?://|#|;)", line)[0]
        if line.upper().startswith("URL-REGEX"):
            m = re.match(r'(?i)URL-REGEX\s*,\s*"?(.+?)"?\s*,\s*(REJECT[\w-]*)', line)
            if not m:
                return self.drop("分流等用不上的规则", line)
            act = m.group(2).lower()
            return self._add("url", f"{m.group(1)} - {REJECT_ALIAS.get(act, act)}", m.group(1), "stop")
        parts = [p.strip() for p in line.split(",")]
        kind = parts[0].upper().replace("HOST", "DOMAIN")
        if kind not in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD") or len(parts) < 3:
            return self.drop("按 IP、端口或组合条件拦截, AdStop 用不上", line)
        if not parts[2].upper().startswith("REJECT"):
            return self.drop("分流等用不上的规则", line)
        name = parts[1].lower().lstrip(".")
        if kind == "DOMAIN-KEYWORD" and re.fullmatch(r"\w[\w-]*(?:\.[\w-]+)*\.(?:com|cn|net|org|io|cc|me|so|tv|top|biz)", name):
            kind = "DOMAIN-SUFFIX"  # 写的是完整域名, 按关键词匹配会误伤别的域名
        self.rules.append(Rule("rule", f"{kind},{name},REJECT", "", "dns", self.index))

    def _simple(self, pattern: str, rest: List[str]) -> bool:
        """拦截与重定向: 三种应用写法不同但含义一致, 统一写成 Surge 的三段式"""
        act = rest[-1].lower()
        act = REJECT_ALIAS.get(act, act)
        if act in REJECTS and (len(rest) == 1 or rest[0] == "-"):
            self._add("url", f"{pattern} - {act}", pattern, "stop")
            return True
        if len(rest) == 2:
            code, target = (rest[0], rest[1]) if rest[0] in ("302", "307") else (rest[1], rest[0])
            if code.lower() in ("302", "307", "header") and re.match(r"https?://", target):
                self._add("url", f"{pattern} {target} {code.lower()}", pattern, "stop")
                return True
        return False

    def _url(self, line: str) -> None:
        tokens = tokenize_line(line)
        if len(tokens) < 2 or not self._simple(line.split()[0], tokens[1:]):
            self.drop("写法无法识别", line)

    def _map(self, line: str) -> None:
        self._add("map", line, line.split()[0], "stop")

    def _header(self, line: str) -> None:
        tokens = line.split()
        if tokens[0] in ("http-request", "http-response") and len(tokens) > 3:
            self._add("header", line, tokens[1], "header")
        else:
            self.drop("写法无法识别", line)

    def _body(self, line: str) -> None:
        tokens = line.split()
        m = re.match(r"(http-(?:request|response))(-jq)?\s+(\S+)\s+(.+)$", line)
        if not m or len(tokens) < 3:
            return self.drop("写法无法识别", line)
        effect = m.group(1)[5:]
        if m.group(2):
            expr = fix_jq(m.group(4))
            if expr is None:
                return self.drop("jq 写法不支持", line)
            line = f"{m.group(1)}-jq {m.group(3)} {expr}"
        elif len(tokenize_line(line)) % 2:
            return self.drop("写法无法识别", line)
        self._add("body", line, m.group(3), effect)

    def _script(self, line: str) -> None:
        first = line.split(None, 1)[0].lower()
        if first in ("http-request", "http-response"):  # Loon
            _, pattern, rest = line.split(None, 2)
            params, kind, section = split_params(rest), first, "script"
        elif "=" in line:
            params = split_params(line.split("=", 1)[1])
            kind, section = (param_value(params, "type") or "").lower(), "script"
            pattern = param_value(params, "pattern") or ""
        else:
            return self.drop("写法无法识别", line)
        path = param_value(params, "script-path") or ""
        if kind not in ("http-request", "http-response") or not pattern or not path:
            return self.drop("定时脚本等用不上的脚本", line)
        self._add(section, line, pattern.strip('"'), kind[5:], path)

    def _loon(self, line: str) -> None:
        tokens = tokenize_line(line)
        if len(tokens) < 2 or self._simple(line.split()[0], tokens[1:]):
            return
        act = tokens[1].lower()
        if act.startswith(("response-body", "mock-response")):
            self._add("loon", line, line.split()[0], "stop" if act.startswith("mock") else "response")
        else:
            self.drop("写法无法识别", line)

    def _qx(self, line: str) -> None:
        tokens = tokenize_line(line)
        if len(tokens) < 3 or tokens[1].lower() != "url":
            return self.drop("写法无法识别", line)
        pattern, rest = line.split()[0], tokens[2:]
        if self._simple(pattern, rest):
            return
        act = rest[0].lower()
        effects = {"script-response-body": "response", "script-request-body": "request", "response-body": "response",
                   "script-request-header": "request", "script-response-header": "response",
                   "jsonjq-response-body": "response", "script-echo-response": "stop", "echo-response": "stop"}
        if act not in effects:
            return self.drop("写法无法识别", line)
        self._add("qx", line, pattern, effects[act], rest[1] if act.startswith("script-") else "")


# ---------------------------------------------------------------- 筛选与去重


# 哪条规则的主机名部分能匹配这些不相干的网站, 就说明它没有限定域名
UNRELATED = ("zz.example.org", "www.zz-site.cn", "m.zzsite.com", "zz.zz.com.cn", "zz.cn")


class Filters:
    def __init__(self, conf: Dict, del_file: Optional[Path]):
        self.scripts = [(re.compile(r["match"], re.I), r["reason"]) for r in conf.get("drop_scripts", [])]
        self.rules = [(re.compile(r["match"], re.I), r["reason"]) for r in conf.get("drop_rules", [])]
        self.ad_domains = re.compile("|".join(conf.get("ad_domains", [])) or "", re.I)
        self.hosts = re.compile("|".join(f"(?:{h})" for h in conf.get("private_hosts", [])) or r"(?!)", re.I)
        self.plain: List[str] = []
        self.regexes: List[re.Pattern] = []
        if del_file and del_file.exists():
            for raw in del_file.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line[0] in "#!":
                    continue
                if len(line) > 2 and line[0] == line[-1] == "/":
                    self.regexes.append(re.compile(line[1:-1], re.I))
                else:
                    self.plain.append(line.lower())

    def custom(self, text: str) -> bool:
        plain = text.replace("\\", "")  # 规则里的 a\.com 也能用 a.com 匹配到
        return any(p in t.lower() for p in self.plain for t in (text, plain)) or any(r.search(t) for r in self.regexes for t in (text, plain))

    def reason(self, rule: Rule) -> Optional[str]:
        if self.custom(rule.line):
            return "自定义剔除"
        for rx, why in self.rules:
            if rx.search(rule.line):
                return why
        if rule.script:
            for rx, why in self.scripts:
                if rx.search(rule.script):
                    return why
        if rule.effect == "dns":
            # 按域名拦截对全家生效, 只留名字明确是广告的
            name = rule.line.split(",")[1]
            clear = self.ad_domains.search(name) and not self.hosts.search(name)
            return None if clear else "域名规则会影响全家, 这条不像专门的广告域名"
        hosts = rule.hosts()
        if not hosts:
            return "端口不是 80 和 443, 或网址写法无效"
        if all(self.hosts.search(h) for h in hosts) or self.hosts.search(rule.pattern.replace("\\", "")):
            return "银行、支付、证券、政务等敏感域名"
        part = host_regex(rule.pattern)
        if part and any(re.fullmatch(part, probe, re.I) for probe in UNRELATED):
            return "没有限定域名, 容易误伤"
        return None


def base(host: str) -> str:
    return host if re.fullmatch(r"[\d.]+", host) or ":" in host else ".".join(host.split(".")[-2:])


class Coverage:
    """已收下的规则, 用来判断后面来源的规则是不是重复"""

    def __init__(self) -> None:
        self.by_base: Dict[str, List[Rule]] = defaultdict(list)

    def add(self, rule: Rule) -> None:
        for b in {base(h) for h in rule.hosts()}:
            self.by_base[b].append(rule)

    def duplicate(self, rule: Rule) -> bool:
        near = {id(r): r for h in rule.hosts() for r in self.by_base.get(base(h), ())}
        near = [r for r in near.values() if r.source != rule.source]
        if not near or not rule.samples:
            return False
        stops = [r for r in near if r.effect == "stop"]
        edits = [r for r in near if r.effect in ("request", "response")]
        if all(any(r.rx.search(s) for r in stops) for s in rule.samples):
            return True
        touch = [r for r in edits if any(rule.rx.search(s) for s in r.samples) or any(r.rx.search(s) for s in rule.samples)]
        if rule.effect == "stop":
            # 前面的来源在精细处理这个接口, 整个拦掉会让它失效
            return bool(touch)
        same = [r for r in touch if r.effect == rule.effect]
        hit = sum(any(r.rx.search(s) for r in same) for s in rule.samples)
        return bool(same) and (hit * 2 >= len(rule.samples) or all(any(rule.rx.search(s) for s in r.samples) for r in same))


def merge(sources: List[Source]) -> List[Rule]:
    kept: List[Rule] = []
    seen: Set[Tuple[str, str]] = set()
    cover = Coverage()
    suffixes = {r.line.split(",")[1] for s in sources for r in s.rules if r.line.startswith("DOMAIN-SUFFIX,")}
    for src in sources:
        fresh: List[Rule] = []
        for rule in src.rules:
            key = (rule.section, rule.line)
            if key in seen:
                src.drop("重复", rule.line)
                continue
            seen.add(key)
            if rule.effect == "dns":
                kind, name, _ = rule.line.split(",")
                labels = name.split(".")
                parents = {".".join(labels[i:]) for i in range(0 if kind == "DOMAIN" else 1, len(labels))}
                if kind != "DOMAIN-KEYWORD" and parents & suffixes:
                    src.drop("重复", rule.line)
                    continue
            elif cover.duplicate(rule):
                src.drop("重复", rule.line)
                continue
            fresh.append(rule)
        for rule in fresh:
            if rule.effect != "dns":
                cover.add(rule)
        kept += fresh
    return kept


def glob_rx(pattern: str) -> re.Pattern:
    if pattern.startswith("*."):
        return re.compile(r"(?:.+\.)?" + re.escape(pattern[2:]).replace(r"\*", ".*").replace(r"\?", ".") + r"\Z")
    return re.compile(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + r"\Z")


def choose_mitm(sources: List[Source], rules: List[Rule], filters: Filters) -> Tuple[List[str], List[Rule]]:
    """只解密真正有规则要处理的域名; 同时去掉永远碰不到的 https 规则"""
    web = [r for r in rules if r.effect != "dns"]
    https = [r for r in web if any(s.startswith("https") for s in r.samples)]
    hosts = {h for r in https for h in r.hosts()}
    parts = {p for p in (host_regex(r.pattern) for r in https) if p}
    part_rx = []
    for p in parts:
        try:
            part_rx.append(re.compile(rf"(?:{p})(?::\d+)?\Z"))
        except re.error:
            pass
    keep: List[str] = []
    mine = {h for s in sources if s.index == CUSTOM for h in s.mitm}
    for item in dict.fromkeys(h for s in sources for h in s.mitm):
        if item in mine:  # 自己加的不做筛选
            keep.append(item)
            continue
        name, _, port = item.lstrip("-").partition(":")
        if port not in ("", "443"):
            continue
        if filters.custom(item) or filters.hosts.search(name):
            continue
        if item.startswith("-"):
            keep.append(item)
            continue
        rx = glob_rx(name)
        trial = [name.replace("*", c) for c in ("a", "api", "1")] if "*" in name else [name]
        if any(rx.match(h) for h in hosts) or any(p.match(t) for p in part_rx for t in trial):
            keep.append(item)
    positive = [(k, glob_rx(k.split(":")[0])) for k in keep if not k.startswith("-")]
    wide = [rx for k, rx in positive if k.startswith("*.")]
    keep = [k for k in keep if k.startswith("-") or not any(rx.match(k.split(":")[0]) and glob_rx(k.split(":")[0]) != rx for rx in wide)]
    negative = [glob_rx(k[1:]) for k in keep if k.startswith("-") and any(rx.match(k[1:]) for _, rx in positive)]
    keep = [k for k in keep if not k.startswith("-") or any(rx.match(k[1:]) for _, rx in positive)]
    dead = []
    for r in web:
        if any(not s.startswith("https") for s in r.samples):
            continue
        part = host_regex(r.pattern)
        reachable = any(rx.match(h) for h in r.hosts() for _, rx in positive)
        if not reachable and part:
            try:
                prx = re.compile(rf"(?:{part})(?::\d+)?\Z")
                reachable = any(prx.match(k) for k, _ in positive if "*" not in k)
            except re.error:
                reachable = True
        if not reachable:
            dead.append(r)
    return sorted(k for k in keep if k.startswith("-")) + sorted(k for k in keep if not k.startswith("-")), dead


# ---------------------------------------------------------------- 脚本镜像与审查


def strip_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    return re.sub(r"(?m)(^|[^:\"'\\])//.*$", r"\1", code)


def review_script(code: str, allowed: Iterable[str]) -> Optional[str]:
    """静态检查: 看不懂的、会连到清单以外服务器的都不收"""
    body = strip_comments(code)
    if re.search(r"_0x[0-9a-f]{4}|jsjiami", body):
        return "脚本混淆过, 看不出内容"
    if "new DOMParser" in body:
        return "脚本要在网页环境里运行, AdStop 没有"
    if re.search(r"\$httpClient|\$task\.fetch|\.fetch\(", body):
        hosts = set(re.findall(r"https?://([\w-]+(?:\.[\w-]+)+)", body))
        extra = sorted(h for h in hosts if not any(h == a or h.endswith("." + a) for a in allowed))
        if extra:
            return "脚本会连其他服务器: " + ", ".join(extra[:4])
    return None


RAW = re.compile(r"^https://github\.com/([^/]+/[^/]+)/raw/(?:refs/heads/)?")


def resource_urls(rule: Rule) -> List[str]:
    if rule.script:
        return [rule.script]
    return re.findall(r'data="(https?://[^"\s]+)"', rule.line) if rule.section == "map" else []


def mirror(rules: List[Rule], conf: Dict, out_dir: Path, seed: Optional[Path], fetch_conf: Dict) -> Tuple[Dict[str, str], Dict[str, str]]:
    """下载脚本等文件到自己的分支。返回 (原地址 -> 新地址, 原地址 -> 不收的原因)"""
    out_dir.mkdir(parents=True, exist_ok=True)
    urls = list(dict.fromkeys(u for r in rules for u in resource_urls(r)))
    allowed = conf.get("script_hosts", [])
    names: Dict[str, str] = {}
    for url in urls:  # 同名不同地址时加上地址的摘要, 文件名每次都一样
        name = re.sub(r"[^\w.-]", "_", url.split("?")[0].rsplit("/", 1)[-1]) or "file"
        if name.lower() in {n.lower() for n in names.values()}:
            stem, _, ext = name.rpartition(".")
            name = f"{stem}-{hashlib.sha1(url.encode()).hexdigest()[:8]}.{ext}"
        names[url] = name

    def load(url: str) -> Tuple[str, Optional[bytes], str]:
        try:
            data = fetch_bytes({"url": RAW.sub(r"https://raw.githubusercontent.com/\1/", url)}, **fetch_conf)[0]
            why = review_script(data.decode("utf-8", "replace"), allowed) if names[url].endswith(".js") else None
            if why is None:
                return url, data, ""
        except SourceFetchError:
            why = "脚本已失效 (下载不到)"
        old = seed / names[url] if seed else None
        if old and old.exists():  # 上游失效或新版本没通过检查: 继续用上一次通过检查的版本
            data = old.read_bytes()
            if not names[url].endswith(".js") or review_script(data.decode("utf-8", "replace"), allowed) is None:
                print(f"[WARN] {url}: {why}, 继续用上一版", file=sys.stderr)
                return url, data, ""
        return url, None, why

    mapping, refused = {}, {}
    with ThreadPoolExecutor(8) as pool:
        for url, data, why in pool.map(load, urls):
            if data is None:
                refused[url] = why
                continue
            (out_dir / names[url]).write_bytes(data)
            mapping[url] = f"{conf['script_mirror_base_url'].rstrip('/')}/{names[url]}"
    return mapping, refused


# ---------------------------------------------------------------- 输出


def render(rules: List[Rule], mitm: List[str], sources: List[Source], mapping: Dict[str, str]) -> str:
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    web = sum(r.effect != "dns" for r in rules)
    lines = ["#!name=去广告合集", "#!author=" + "、".join(dict.fromkeys(s.conf["name"].split()[0] for s in sources)), f"#!desc=由 {len(sources)} 个来源合并, 共 {web} 条网址规则、{len(mitm)} 个解密域名, 更新于 {now}",
             "#!homepage=https://github.com/zzaolv/OClash", ""]
    for section, title in OUTPUT:
        part = [r for r in rules if r.section == section]
        if not part:
            continue
        lines.append(title)
        for src in sources:
            mine = [r for r in part if r.source == src.index]
            if mine:
                lines.append(f"# {src.conf['name']}")
            for r in mine:
                line = r.line
                for url in resource_urls(r):
                    line = line.replace(url, mapping[url])
                lines.append(line)
        lines.append("")
    lines += ["[MITM]", "hostname = %APPEND% " + ", ".join(mitm), ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="adstop/sources.json")
    ap.add_argument("--output-dir", default="dist/adstop")
    ap.add_argument("--seed-scripts-dir", default="", help="上一次发布的脚本目录")
    ap.add_argument("--site-cache", type=Path, help="检查轮换入口并读取上次发布的域名记录")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    conf = json.loads((root / args.config).read_text(encoding="utf-8"))
    glob = conf["globals"]
    fetch_conf = {"timeout": glob.get("request_timeout", 30), "user_agent": glob.get("user_agent", "curl/8"),
                  "retries": glob.get("request_retries", 3), "retry_backoff": glob.get("request_retry_backoff_seconds", 1.5)}

    def load(item) -> Tuple[Source, Optional[str]]:
        index, sc = item
        src = Source(index, sc, Counter())
        try:
            return src, fetch_bytes(sc, **fetch_conf)[0].decode("utf-8", "replace")
        except SourceFetchError as exc:
            print(f"[WARN] {sc['name']}: {exc}", file=sys.stderr)
            return src, None

    sources: List[Source] = []
    missing = []
    with ThreadPoolExecutor(8) as pool:
        for src, text in pool.map(load, enumerate(conf["sources"])):
            if text is None:
                missing.append(src.conf)
                continue
            src.parse(text)
            sources.append(src)
    if missing:  # 少一个来源照样发布, 总数太少时由工作流拦下
        print("::warning::这些来源下载不到, 本次没有收录: " + "、".join(c["name"] for c in missing), file=sys.stderr)

    filters = Filters(conf, root / glob["del_file"])
    out = root / args.output_dir
    add = root / glob["add_file"]
    if add.exists():  # 自定义规则优先级最高
        mine = Source(CUSTOM, {"name": "自定义"}, Counter())
        text = add.read_text(encoding="utf-8")
        if args.site_cache:
            from adstop_sites import prepare
            text = prepare(text, args.site_cache, out / "sites.json", filters)
        mine.parse(text)
        if mine.rules or mine.mitm:
            sources.insert(0, mine)

    for src in sources:  # 脚本要先审查再去重, 否则被拒脚本会挡住后面来源里能用的
        for rule in list(src.rules):
            why = filters.reason(rule) if src.index != CUSTOM else None
            if why:
                src.drop(why, rule.line)
                src.rules.remove(rule)
    seed = Path(args.seed_scripts_dir) if args.seed_scripts_dir else None
    mapping, refused = mirror([r for s in sources for r in s.rules], glob, out / "scripts", seed, fetch_conf)
    for src in sources:
        for rule in list(src.rules):
            bad = [refused[u] for u in resource_urls(rule) if u in refused]
            if bad:
                src.drop(bad[0].split(":")[0], rule.line)
                src.rules.remove(rule)

    rules = merge(sources)
    mitm, dead = choose_mitm(sources, rules, filters)
    for rule in dead:
        next(s for s in sources if s.index == rule.source).drop("https 规则但上游没有给出解密域名", rule.line)
    gone = {id(r) for r in dead}
    rules = [r for r in rules if id(r) not in gone]

    used = {mapping[u].rsplit("/", 1)[-1] for r in rules for u in resource_urls(r)}
    for f in (out / "scripts").iterdir():
        if f.name not in used:
            f.unlink()
    if args.site_cache:
        sites = json.loads((out / "sites.json").read_text(encoding="utf-8"))
        for hosts in sites.values():
            for host in hosts:
                if host not in mitm or not any(re.escape(host) in r.pattern for r in rules if r.source == CUSTOM):
                    raise ValueError(f"自动域名缺少解密配置或自定义规则: {host}")
    (out / "adstop.sgmodule").write_text(render(rules, mitm, sources, mapping), encoding="utf-8", newline="\n")

    (out / "dropped.tsv").write_text(
        "".join(f"{s.conf['name']}\t{why}\t{line}\n" for s in sources for why, line in s.dropped), encoding="utf-8")

    web = [r for r in rules if r.effect != "dns"]
    stats = {
        "sources_ok": len(sources), "sources_missing": [c["name"] for c in missing],
        "web_rules": len(web), "stop_rules": sum(r.effect == "stop" for r in web),
        "edit_rules": sum(r.effect != "stop" and not r.script for r in web), "script_rules": sum(bool(r.script) for r in web),
        "domain_rules": len(rules) - len(web), "mitm_hosts": len(mitm), "files": len(used),
        "refused_scripts": refused,
        "per_source": {s.conf["name"]: {"收下": sum(r.source == s.index for r in web), "没收": dict(s.drops.most_common())} for s in sources},
    }
    (out / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(stats, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
