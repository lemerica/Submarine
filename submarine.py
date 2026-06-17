from __future__ import annotations

# --- bootstrap: компоненты подтягиваются сами -----------------------------
# До импорта сторонних библиотек проверяем их наличие и при необходимости
# доустанавливаем через pip — чтобы скрипт работал из одной строчки.
import importlib
import subprocess
import sys

_REQUIRED = {
    "aiohttp": "aiohttp>=3.9",
    "dns": "dnspython>=2.6",
    "rich": "rich>=13.0",
}


def _ensure_deps(auto: bool = True) -> None:
    missing = []
    for module, spec in _REQUIRED.items():
        try:
            importlib.import_module(module)
        except ImportError:
            missing.append(spec)
    if not missing:
        return
    if not auto:
        sys.stderr.write(
            "Не хватает зависимостей: " + ", ".join(missing) + "\n"
            "Установите: pip install " + " ".join(missing) + "\n"
        )
        raise SystemExit(3)
    sys.stderr.write(f"[bootstrap] доустанавливаю компоненты: {', '.join(missing)}\n")
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "--quiet", *missing]
        )
    except subprocess.CalledProcessError as exc:
        sys.stderr.write(
            f"[bootstrap] не удалось установить зависимости: {exc}\n"
            "Установите вручную: pip install " + " ".join(missing) + "\n"
        )
        raise SystemExit(3)
    importlib.invalidate_caches()


# Авто-bootstrap можно отключить флагом --no-bootstrap или переменной окружения.
import os

_ensure_deps(auto="--no-bootstrap" not in sys.argv and os.environ.get("SUBMARINE_NO_BOOTSTRAP") != "1")

import argparse
import asyncio
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Awaitable, Callable, Iterable

import aiohttp
import dns.asyncresolver
import dns.exception
import dns.resolver
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


def _enable_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


_enable_utf8()
console = Console()

__version__ = "1.1.0"

USER_AGENT = (
    "submarine/1.0 (subdomain takeover scanner; passive enum; "
    "inspired by projectdiscovery/subfinder)"
)
FETCH_TIMEOUT = aiohttp.ClientTimeout(total=40)
HTTP_TIMEOUT = aiohttp.ClientTimeout(total=15)
MAX_BODY = 200_000  # читаем не больше ~200 КБ тела для поиска отпечатка


# ============================================================================
# Встроенная база отпечатков (fallback). Если рядом лежит fingerprints.json —
# он подхватывается автоматически и переопределяет встроенную базу.
# Формат: service / cname (подстроки) / fingerprint (подстроки в теле HTTP) /
# nxdomain (захват по неразрешимой цели CNAME) / vulnerable (реально/пограничн.)
# ============================================================================
EMBEDDED_FINGERPRINTS: list[dict] = [
    {"service": "AWS S3 Bucket", "cname": ["s3.amazonaws.com", "s3-website", "s3.dualstack", ".s3."], "fingerprint": ["The specified bucket does not exist", "NoSuchBucket"], "nxdomain": False, "vulnerable": True},
    {"service": "AWS Elastic Beanstalk", "cname": ["elasticbeanstalk.com"], "fingerprint": [], "nxdomain": True, "vulnerable": True},
    {"service": "GitHub Pages", "cname": ["github.io", "github.map.fastly.net"], "fingerprint": ["There isn't a GitHub Pages site here.", "For root URLs (like http://example.com/) you must provide an index.html file"], "nxdomain": False, "vulnerable": True},
    {"service": "Heroku", "cname": ["herokuapp.com", "herokudns.com", "herokussl.com"], "fingerprint": ["No such app", "herokucdn.com/error-pages/no-such-app.html"], "nxdomain": False, "vulnerable": True},
    {"service": "Shopify", "cname": ["myshopify.com"], "fingerprint": ["Sorry, this shop is currently unavailable.", "Only one step left!"], "nxdomain": False, "vulnerable": False},
    {"service": "Zendesk", "cname": ["zendesk.com"], "fingerprint": ["Help Center Closed", "this help center no longer exists"], "nxdomain": False, "vulnerable": False},
    {"service": "Fastly", "cname": ["fastly.net"], "fingerprint": ["Fastly error: unknown domain", "Please check that this domain has been added to a service"], "nxdomain": False, "vulnerable": False},
    {"service": "Pantheon", "cname": ["pantheonsite.io"], "fingerprint": ["The gods are wise, but do not know of the site which you seek.", "404 error unknown site!"], "nxdomain": False, "vulnerable": True},
    {"service": "Tumblr", "cname": ["domains.tumblr.com"], "fingerprint": ["Whatever you were looking for doesn't currently exist at this address.", "There's nothing here."], "nxdomain": False, "vulnerable": False},
    {"service": "WordPress", "cname": ["wordpress.com"], "fingerprint": ["Do you want to register"], "nxdomain": False, "vulnerable": False},
    {"service": "Ghost", "cname": ["ghost.io"], "fingerprint": ["The thing you were looking for is no longer here, or never was"], "nxdomain": False, "vulnerable": False},
    {"service": "Surge.sh", "cname": ["surge.sh"], "fingerprint": ["project not found"], "nxdomain": False, "vulnerable": True},
    {"service": "Bitbucket", "cname": ["bitbucket.io"], "fingerprint": ["Repository not found"], "nxdomain": False, "vulnerable": True},
    {"service": "Help Scout", "cname": ["helpscoutdocs.com"], "fingerprint": ["No settings were found for this company:"], "nxdomain": False, "vulnerable": True},
    {"service": "Unbounce", "cname": ["unbouncepages.com"], "fingerprint": ["The requested URL was not found on this server."], "nxdomain": False, "vulnerable": False},
    {"service": "Readme.io", "cname": ["readme.io"], "fingerprint": ["Project doesnt exist... yet!"], "nxdomain": False, "vulnerable": False},
    {"service": "Tilda", "cname": ["tilda.ws"], "fingerprint": ["Please renew your subscription", "Domain has been assigned"], "nxdomain": False, "vulnerable": False},
    {"service": "Webflow", "cname": ["proxy-ssl.webflow.com", "proxy.webflow.com", "webflow.io"], "fingerprint": ["The page you are looking for doesn't exist or has been moved."], "nxdomain": False, "vulnerable": False},
    {"service": "Acquia", "cname": ["acquia-sites.com", "acquia-test.co"], "fingerprint": ["The site you are looking for could not be found.", "Web Site Not Found"], "nxdomain": False, "vulnerable": False},
    {"service": "Microsoft Azure", "cname": ["azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net", "azure-api.net", "azurehdinsight.net", "azureedge.net", "azurecontainer.io", "azurefd.net"], "fingerprint": ["404 Web Site not found"], "nxdomain": True, "vulnerable": True},
    {"service": "Netlify", "cname": ["netlify.app", "netlify.com"], "fingerprint": ["Not Found - Request ID"], "nxdomain": False, "vulnerable": False},
    {"service": "Strikingly", "cname": ["s.strikinglydns.com", "strikingly.com"], "fingerprint": ["But if you're looking to build your own website,", "you've followed a broken link"], "nxdomain": False, "vulnerable": True},
    {"service": "UserVoice", "cname": ["uservoice.com"], "fingerprint": ["This UserVoice subdomain is currently available!"], "nxdomain": False, "vulnerable": True},
    {"service": "Wishpond", "cname": ["wishpond.com"], "fingerprint": ["https://www.wishpond.com/404?campaign=true"], "nxdomain": False, "vulnerable": True},
    {"service": "AfterShip", "cname": ["aftership.com"], "fingerprint": ["Oops.</h2><p class=\"text-muted\">The page you're looking for doesn't exist."], "nxdomain": False, "vulnerable": True},
    {"service": "Help Juice", "cname": ["helpjuice.com"], "fingerprint": ["We could not find what you're looking for."], "nxdomain": False, "vulnerable": True},
    {"service": "Cargo Collective", "cname": ["cargocollective.com"], "fingerprint": ["If you're moving your domain away from Cargo you must make this configuration through your registrar's DNS control panel."], "nxdomain": False, "vulnerable": False},
]


# ============================================================================
# Фаза 1. Сбор поддоменов из открытых источников (asyncio + aiohttp).
# ============================================================================

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?$")


def clean_host(raw: str, domain: str) -> str | None:
    host = raw.strip().lower().rstrip(".")
    if not host:
        return None
    while host.startswith("*."):  # wildcard: '*.target.com' -> 'target.com'
        host = host[2:]
    host = host.lstrip(".")
    if "@" in host or " " in host or "/" in host:  # отсев email/мусора
        return None
    if host != domain and not host.endswith("." + domain):
        return None
    if any(not _LABEL_RE.match(label) for label in host.split(".")):
        return None
    return host


def clean_hosts(raw_items: Iterable[str], domain: str) -> set[str]:
    cleaned: set[str] = set()
    for item in raw_items:
        for piece in str(item).splitlines():
            host = clean_host(piece, domain)
            if host:
                cleaned.add(host)
    return cleaned


def _log(verbose: bool, msg: str) -> None:
    if verbose:
        print(msg, file=sys.stderr)


async def fetch_crtsh(session: aiohttp.ClientSession, domain: str, verbose: bool = False) -> set[str]:
    try:
        async with session.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}) as resp:
            if resp.status != 200:
                _log(verbose, f"[crtsh] HTTP {resp.status}")
                return set()
            data = await resp.json(content_type=None)
    except Exception as exc:  # noqa: BLE001
        _log(verbose, f"[crtsh] ошибка: {exc}")
        return set()
    raw: list[str] = []
    for entry in data or []:
        raw.append(entry.get("common_name", ""))
        raw.append(entry.get("name_value", ""))
    found = clean_hosts(raw, domain)
    _log(verbose, f"[crtsh] {len(found)} поддоменов")
    return found


async def fetch_alienvault(session: aiohttp.ClientSession, domain: str, verbose: bool = False) -> set[str]:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        async with session.get(url) as resp:
            if resp.status != 200:
                _log(verbose, f"[alienvault] HTTP {resp.status}")
                return set()
            data = await resp.json(content_type=None)
    except Exception as exc:  # noqa: BLE001
        _log(verbose, f"[alienvault] ошибка: {exc}")
        return set()
    raw = [rec.get("hostname", "") for rec in (data or {}).get("passive_dns", [])]
    found = clean_hosts(raw, domain)
    _log(verbose, f"[alienvault] {len(found)} поддоменов")
    return found


async def fetch_threatcrowd(session: aiohttp.ClientSession, domain: str, verbose: bool = False) -> set[str]:
    try:
        async with session.get("https://www.threatcrowd.org/searchApi/v2/domain/report/", params={"domain": domain}) as resp:
            if resp.status != 200:
                _log(verbose, f"[threatcrowd] HTTP {resp.status}")
                return set()
            data = await resp.json(content_type=None)
    except Exception as exc:  # noqa: BLE001
        _log(verbose, f"[threatcrowd] ошибка: {exc}")
        return set()
    found = clean_hosts(list((data or {}).get("subdomains", [])), domain)
    _log(verbose, f"[threatcrowd] {len(found)} поддоменов")
    return found


async def fetch_hackertarget(session: aiohttp.ClientSession, domain: str, verbose: bool = False) -> set[str]:
    try:
        async with session.get("https://api.hackertarget.com/hostsearch/", params={"q": domain}) as resp:
            text = await resp.text()
    except Exception as exc:  # noqa: BLE001
        _log(verbose, f"[hackertarget] ошибка: {exc}")
        return set()
    if "API count exceeded" in text or "error" in text.lower():
        _log(verbose, "[hackertarget] лимит/ошибка API")
        return set()
    raw = [line.split(",")[0] for line in text.splitlines() if line]
    found = clean_hosts(raw, domain)
    _log(verbose, f"[hackertarget] {len(found)} поддоменов")
    return found


async def fetch_certspotter(session: aiohttp.ClientSession, domain: str, verbose: bool = False) -> set[str]:
    params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
    try:
        async with session.get("https://api.certspotter.com/v1/issuances", params=params) as resp:
            if resp.status != 200:
                _log(verbose, f"[certspotter] HTTP {resp.status}")
                return set()
            data = await resp.json(content_type=None)
    except Exception as exc:  # noqa: BLE001
        _log(verbose, f"[certspotter] ошибка: {exc}")
        return set()
    raw: list[str] = []
    for cert in data or []:
        raw.extend(cert.get("dns_names", []))
    found = clean_hosts(raw, domain)
    _log(verbose, f"[certspotter] {len(found)} поддоменов")
    return found


SourceFn = Callable[[aiohttp.ClientSession, str, bool], Awaitable[set[str]]]

SOURCES: dict[str, SourceFn] = {
    "crtsh": fetch_crtsh,
    "alienvault": fetch_alienvault,
    "threatcrowd": fetch_threatcrowd,
    "hackertarget": fetch_hackertarget,
    "certspotter": fetch_certspotter,
}


async def gather_subdomains(domain: str, sources: Iterable[str] | None = None, verbose: bool = False) -> set[str]:
    domain = domain.strip().lower().lstrip(".")
    selected = list(sources) if sources else list(SOURCES)
    unknown = [s for s in selected if s not in SOURCES]
    if unknown:
        raise ValueError(f"Неизвестные источники: {', '.join(unknown)}")
    connector = aiohttp.TCPConnector(ssl=False, limit=0)
    async with aiohttp.ClientSession(headers={"User-Agent": USER_AGENT}, timeout=FETCH_TIMEOUT, connector=connector) as session:
        tasks = [SOURCES[name](session, domain, verbose) for name in selected]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    all_subs: set[str] = set()
    for name, result in zip(selected, results):
        if isinstance(result, BaseException):
            _log(verbose, f"[{name}] упал: {result}")
            continue
        all_subs |= result
    return all_subs


# ============================================================================
# Фаза 2. Резолв CNAME-записей (dnspython, async).
# ============================================================================

@dataclass
class CnameResult:
    host: str
    cnames: list[str] = field(default_factory=list)
    nxdomain: bool = False
    resolved: bool = False
    has_records: bool = False
    error: str | None = None

    @property
    def has_cname(self) -> bool:
        return bool(self.cnames)


def _build_resolver(nameservers: list[str] | None, timeout: float) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver(configure=True)
    if nameservers:
        resolver.nameservers = nameservers
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver


async def resolve_cname(resolver: dns.asyncresolver.Resolver, host: str) -> CnameResult:
    try:
        answer = await resolver.resolve(host, "CNAME")
        cnames = [rr.target.to_text().rstrip(".").lower() for rr in answer]
        return CnameResult(host=host, cnames=cnames, resolved=True, has_records=True)
    except dns.resolver.NoAnswer:
        return CnameResult(host=host, resolved=True, has_records=True)
    except dns.resolver.NXDOMAIN:
        return CnameResult(host=host, nxdomain=True, resolved=True)
    except dns.resolver.NoNameservers as exc:
        return CnameResult(host=host, error=f"SERVFAIL: {exc}")
    except dns.exception.Timeout:
        return CnameResult(host=host, error="timeout")
    except dns.exception.DNSException as exc:
        return CnameResult(host=host, error=str(exc) or exc.__class__.__name__)


async def target_is_nxdomain(resolver: dns.asyncresolver.Resolver, target: str) -> bool:
    try:
        await resolver.resolve(target, "A")
        return False
    except dns.resolver.NXDOMAIN:
        return True
    except dns.resolver.NoAnswer:
        return False
    except dns.exception.DNSException:
        return False


async def resolve_all(hosts: list[str], concurrency: int = 50, timeout: float = 5.0, nameservers: list[str] | None = None) -> dict[str, CnameResult]:
    resolver = _build_resolver(nameservers, timeout)
    semaphore = asyncio.Semaphore(concurrency)

    async def worker(host: str) -> CnameResult:
        async with semaphore:
            return await resolve_cname(resolver, host)

    results = await asyncio.gather(*(worker(h) for h in hosts))
    return {res.host: res for res in results}


# ============================================================================
# Фаза 3. Детект Subdomain Takeover по отпечаткам.
# ============================================================================

class Status(str, Enum):
    VULNERABLE = "VULNERABLE"
    POTENTIAL = "POTENTIAL"
    NOT_VULNERABLE = "NOT_VULNERABLE"
    ERROR = "ERROR"


@dataclass
class Fingerprint:
    service: str
    cname: list[str]
    fingerprint: list[str]
    nxdomain: bool = False
    vulnerable: bool = True

    def matches_cname(self, cname_target: str) -> bool:
        return any(pat.lower() in cname_target for pat in self.cname)


@dataclass
class TakeoverResult:
    host: str
    status: Status
    service: str | None = None
    cnames: list[str] = field(default_factory=list)
    evidence: str = ""

    @property
    def is_finding(self) -> bool:
        return self.status in (Status.VULNERABLE, Status.POTENTIAL)


def load_fingerprints(path: str | Path | None = None) -> list[Fingerprint]:
    candidate = Path(path) if path else Path(__file__).with_name("fingerprints.json")
    if candidate.exists():
        with open(candidate, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        items = data["fingerprints"] if isinstance(data, dict) else data
        source = f"{candidate.name}"
    else:
        items = EMBEDDED_FINGERPRINTS
        source = "встроенная база"
    _ = source  # доступно для отладки при желании
    return [
        Fingerprint(
            service=item["service"],
            cname=[c.lower() for c in item.get("cname", [])],
            fingerprint=item.get("fingerprint", []),
            nxdomain=item.get("nxdomain", False),
            vulnerable=item.get("vulnerable", True),
        )
        for item in items
    ]


def match_service(cnames: list[str], fingerprints: list[Fingerprint]) -> tuple[Fingerprint, str] | None:
    for cname in cnames:
        for fp in fingerprints:
            if fp.matches_cname(cname):
                return fp, cname
    return None


async def _fetch_body(session: aiohttp.ClientSession, host: str) -> str | None:
    for scheme in ("https", "http"):
        try:
            async with session.get(f"{scheme}://{host}/", allow_redirects=True, ssl=False) as resp:
                raw = await resp.content.read(MAX_BODY)
                return raw.decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001
            continue
    return None


async def analyze_host(session: aiohttp.ClientSession, resolver: dns.asyncresolver.Resolver, dns_result: CnameResult, fingerprints: list[Fingerprint]) -> TakeoverResult:
    host = dns_result.host
    if not dns_result.has_cname:
        return TakeoverResult(host, Status.NOT_VULNERABLE, cnames=dns_result.cnames)

    matched = match_service(dns_result.cnames, fingerprints)
    if matched is None:
        return TakeoverResult(host, Status.NOT_VULNERABLE, cnames=dns_result.cnames)
    fp, cname_target = matched

    # Ветка 1: takeover на NXDOMAIN-логике (Azure, Elastic Beanstalk и т.п.).
    if fp.nxdomain and await target_is_nxdomain(resolver, cname_target):
        status = Status.VULNERABLE if fp.vulnerable else Status.POTENTIAL
        return TakeoverResult(host, status, service=fp.service, cnames=dns_result.cnames, evidence=f"цель CNAME {cname_target} не резолвится (NXDOMAIN)")

    # Ветка 2: отпечаток по телу HTTP-ответа.
    body = await _fetch_body(session, host)
    if body is None:
        return TakeoverResult(host, Status.POTENTIAL, service=fp.service, cnames=dns_result.cnames, evidence="CNAME на known-сервис, HTTP недоступен — проверить вручную")
    for needle in fp.fingerprint:
        if needle in body:
            status = Status.VULNERABLE if fp.vulnerable else Status.POTENTIAL
            return TakeoverResult(host, status, service=fp.service, cnames=dns_result.cnames, evidence=f"совпал отпечаток: {needle!r}")
    return TakeoverResult(host, Status.NOT_VULNERABLE, service=fp.service, cnames=dns_result.cnames, evidence="CNAME на known-сервис, но отпечаток заглушки не найден")


async def run_takeover_scan(results_dns: dict[str, CnameResult], concurrency: int, timeout: float, nameservers: list[str] | None, fingerprints_path: str | None) -> list[TakeoverResult]:
    fingerprints = load_fingerprints(fingerprints_path)
    resolver = _build_resolver(nameservers, timeout)

    targets = [r for r in results_dns.values() if r.has_cname]
    other = [r for r in results_dns.values() if not r.has_cname]

    semaphore = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(ssl=False, limit=0)
    async with aiohttp.ClientSession(timeout=HTTP_TIMEOUT, connector=connector, headers={"User-Agent": "submarine/1.0 takeover-probe"}) as session:
        async def worker(dns_res: CnameResult) -> TakeoverResult:
            async with semaphore:
                return await analyze_host(session, resolver, dns_res, fingerprints)

        findings = await asyncio.gather(*(worker(t) for t in targets))

    results = list(findings)
    results += [TakeoverResult(r.host, Status.NOT_VULNERABLE, cnames=r.cnames) for r in other]
    return results


# ============================================================================
# Вывод (rich).
# ============================================================================

BANNER = r"""
   _____       _                          _
  / ____|     | |                        (_)
 | (___  _   _| |__  _ __ ___   __ _ _ __ _ _ __   ___
  \___ \| | | | '_ \| '_ ` _ \ / _` | '__| | '_ \ / _ \
  ____) | |_| | |_) | | | | | | (_| | |  | | | | |  __/
 |_____/ \__,_|_.__/|_| |_| |_|\__,_|_|  |_|_| |_|\___|
        passive subdomain enum + takeover scan
"""

STATUS_STYLE = {
    Status.VULNERABLE: "bold white on red",
    Status.POTENTIAL: "bold black on yellow",
    Status.NOT_VULNERABLE: "green",
    Status.ERROR: "dim",
}
STATUS_ORDER = {
    Status.VULNERABLE: 0,
    Status.POTENTIAL: 1,
    Status.ERROR: 2,
    Status.NOT_VULNERABLE: 3,
}


def build_table(results: list[TakeoverResult]) -> Table:
    table = Table(title="Subdomain Takeover — результаты", header_style="bold cyan")
    table.add_column("Поддомен", overflow="fold")
    table.add_column("Статус", no_wrap=True)
    table.add_column("Сервис")
    table.add_column("CNAME", overflow="fold")
    table.add_column("Признак", overflow="fold")
    for r in sorted(results, key=lambda r: (STATUS_ORDER.get(r.status, 9), r.host)):
        table.add_row(r.host, Text(r.status.value, style=STATUS_STYLE.get(r.status, "")), r.service or "-", ", ".join(r.cnames) or "-", r.evidence or "-")
    return table


def print_summary(results: list[TakeoverResult]) -> None:
    counts = {s: 0 for s in Status}
    for r in results:
        counts[r.status] += 1
    summary = Text()
    summary.append(f"VULNERABLE: {counts[Status.VULNERABLE]}  ", style="bold red")
    summary.append(f"POTENTIAL: {counts[Status.POTENTIAL]}  ", style="bold yellow")
    summary.append(f"OK: {counts[Status.NOT_VULNERABLE]}  ", style="green")
    summary.append(f"ERROR: {counts[Status.ERROR]}", style="dim")
    console.print(Panel(summary, title="Итог", expand=False))


def save_json(path: str, domain: str, results: list[TakeoverResult]) -> None:
    payload = {
        "domain": domain,
        "total": len(results),
        "results": [
            {"host": r.host, "status": r.status.value, "service": r.service, "cnames": r.cnames, "evidence": r.evidence}
            for r in sorted(results, key=lambda r: (STATUS_ORDER.get(r.status, 9), r.host))
        ],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)


# ============================================================================
# CLI.
# ============================================================================

# Текст справки (-h). Печатается на экран — поэтому оформлен тройными кавычками
# намеренно (это вывод, а не docstring).
_DESCRIPTION = """\
Submarine — пассивный сбор поддоменов (OSINT) + детект Subdomain Takeover,
всё в одном самодостаточном файле.

Идея и фаза перечисления — по мотивам subfinder (ProjectDiscovery).
Управление как у nuclei: одна команда, цель задаётся через -u/--url
(или просто позиционным аргументом).
"""

_EPILOG = r"""
примеры:
  submarine -u example.com                     полный скан (сбор + takeover)
  submarine example.com                        то же самое (домен позиционно)
  submarine -u example.com --no-takeover       только перечислить поддомены
  submarine -u example.com -s crtsh,certspotter   выбрать источники
  submarine -u example.com -o subs.txt --json report.json   сохранить результаты
  submarine -u example.com --resolver 1.1.1.1,8.8.8.8       свои DNS-резолверы
  submarine -u example.com -c 100 -t 3 -v      параллельность / таймаут / лог

источники поддоменов (опрашиваются параллельно, падение одного не критично):
  crtsh, alienvault, threatcrowd, hackertarget, certspotter

коды возврата:
  0    чисто — уязвимых/подозрительных поддоменов не найдено
  1    найдены VULNERABLE / POTENTIAL хосты
  2    ошибка аргументов или источников
  3    не удалось доустановить зависимости
  130  прервано пользователем (Ctrl+C)

запуск как nuclei (без 'python ...'):
  pip install .                 -> команда 'submarine' появляется в PATH (любая ОС)
  # либо на Windows без установки, из папки проекта:
  .\submarine.cmd -u example.com            (cmd)
  .\submarine.ps1 -u example.com            (PowerShell)
  # на Linux/macOS без установки:
  ./submarine -u example.com

ВНИМАНИЕ: только для авторизованного тестирования (пентест по договору,
bug bounty в рамках программы, аудит своей инфраструктуры, обучение/CTF).
HTTP-фаза реально обращается к поддоменам цели — проверяйте только то,
на что у вас есть явное разрешение.
"""


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="submarine",
        description=_DESCRIPTION,
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"submarine {__version__}")

    g_target = parser.add_argument_group("цель")
    g_target.add_argument("domain", nargs="?", metavar="DOMAIN", help="целевой домен позиционно, напр. example.com")
    g_target.add_argument("-u", "-d", "--url", "--domain", "--target", dest="target_flag", metavar="DOMAIN", help="целевой домен через флаг (как в nuclei: -u example.com)")

    g_src = parser.add_argument_group("источники")
    g_src.add_argument("-s", "--sources", metavar="LIST", help=f"источники через запятую (доступно: {', '.join(SOURCES)})")

    g_net = parser.add_argument_group("сеть и DNS")
    g_net.add_argument("-c", "--concurrency", type=int, default=50, metavar="N", help="параллельность (по умолч. 50)")
    g_net.add_argument("-t", "--timeout", type=float, default=5.0, metavar="SEC", help="таймаут DNS-запроса, сек (по умолч. 5)")
    g_net.add_argument("--resolver", metavar="IP[,IP]", help="свои DNS-сервер(ы) через запятую, напр. 1.1.1.1,8.8.8.8")

    g_out = parser.add_argument_group("вывод")
    g_out.add_argument("-o", "--output", metavar="FILE", help="сохранить найденные поддомены в текстовый файл")
    g_out.add_argument("--json", dest="json_out", metavar="FILE", help="сохранить полный отчёт в JSON")

    g_scan = parser.add_argument_group("скан takeover")
    g_scan.add_argument("--fingerprints", metavar="FILE", help="путь к своей базе отпечатков (JSON)")
    g_scan.add_argument("--no-takeover", action="store_true", help="только перечислить поддомены, без проверки на захват")

    g_misc = parser.add_argument_group("прочее")
    g_misc.add_argument("--no-bootstrap", action="store_true", help="не доустанавливать зависимости автоматически")
    g_misc.add_argument("-v", "--verbose", action="store_true", help="подробный лог по каждому источнику")

    args = parser.parse_args(argv)
    target = args.target_flag or args.domain
    if not target:
        parser.error("укажите целевой домен: submarine -u example.com  (или: submarine example.com). Подробнее: submarine -h")
    args.domain = target.strip().lower().lstrip(".")
    return args


async def _amain(args: argparse.Namespace) -> int:
    console.print(BANNER, style="bold cyan")
    domain = args.domain  # уже нормализован в _parse_args
    console.print(f"[bold]Цель:[/bold] {domain}\n")

    sources = [s.strip() for s in args.sources.split(",")] if args.sources else None
    nameservers = [s.strip() for s in args.resolver.split(",")] if args.resolver else None

    # --- Фаза 1: сбор поддоменов ---
    with console.status("[cyan]Опрашиваю открытые источники...", spinner="dots"):
        try:
            subs = await gather_subdomains(domain, sources, verbose=args.verbose)
        except ValueError as exc:
            console.print(f"[red]Ошибка:[/red] {exc}")
            return 2
    ordered_subs = sorted(subs)
    console.print(f"[green]\\[+][/green] Найдено уникальных поддоменов: [bold]{len(ordered_subs)}[/bold]")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write("\n".join(ordered_subs) + ("\n" if ordered_subs else ""))
        console.print(f"[green]\\[+][/green] Поддомены сохранены: {args.output}")

    if not ordered_subs:
        console.print("[yellow]Поддомены не найдены — нечего проверять.[/yellow]")
        return 0

    if args.no_takeover:
        for host in ordered_subs:
            console.print(host)
        return 0

    # --- Фаза 2: резолв CNAME ---
    with console.status("[cyan]Резолвлю CNAME-записи...", spinner="dots"):
        dns_results = await resolve_all(ordered_subs, concurrency=args.concurrency, timeout=args.timeout, nameservers=nameservers)
    with_cname = sum(1 for r in dns_results.values() if r.has_cname)
    console.print(f"[green]\\[+][/green] Хостов с CNAME: [bold]{with_cname}[/bold]")

    # --- Фаза 3: детект takeover ---
    with console.status("[cyan]Проверяю Subdomain Takeover...", spinner="dots"):
        results = await run_takeover_scan(dns_results, args.concurrency, args.timeout, nameservers, args.fingerprints)

    console.print()
    findings = [r for r in results if r.is_finding]
    if findings:
        console.print(build_table(findings))
    else:
        console.print("[green]Уязвимых/подозрительных поддоменов не обнаружено.[/green]")

    print_summary(results)

    if args.json_out:
        save_json(args.json_out, domain, results)
        console.print(f"[green]\\[+][/green] JSON-отчёт сохранён: {args.json_out}")

    await asyncio.sleep(0.1)  # Windows/Proactor: даём коннектору закрыться
    return 1 if findings else 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        return asyncio.run(_amain(args))
    except KeyboardInterrupt:
        console.print("\n[yellow]Прервано пользователем.[/yellow]")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
