#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║          OSINT CON ESTEROIDES — Pipeline Automatizado con IA (Gemini)       ║
║          Técnicas: Pasivas + Semi-activas (sin tráfico directo al objetivo) ║
╚══════════════════════════════════════════════════════════════════════════════╝

INSTALACIÓN:
    pip install requests colorama python-dotenv

USO:
    1. Crea un archivo .env junto a este script con:
           target_domain=tudominio.com
           GEMINI_API_KEY=tu_key_de_aistudio       # https://aistudio.google.com/api-keys
           GEMINI_MODEL=gemini-2.5-flash           # opcional
           SHODAN_KEY=...                          # opcional (sin key usa InternetDB)
           HUNTER_KEY=...                          # opcional
           VIRUSTOTAL_KEY=...                      # opcional
           GITHUB_TOKEN=...                        # opcional
    2. python busqueda_osint.py

    NUNCA subas el .env a git.

MÓDULOS:
    1. DNS Recon              — registros A, MX, TXT, NS (Google DoH)
    1b. Subdomain Recon       — crt.sh + AlienVault OTX (pasivo) + resolución DoH
    1c. Shodan Recon          — InternetDB (sin key) o API (con SHODAN_KEY)
    2. Email Harvesting       — Hunter.io API
    3. Wayback Machine        — endpoints y rutas históricas
    4. S3/GCS/Azure Check     — almacenamiento cloud expuesto
    5. GitHub Dorks           — credenciales y secretos en código
    6. VirusTotal             — reputación de dominio
    7. Gemini NER             — extracción de entidades con IA
    8. Gemini Classify        — clasificación de riesgos (1 sola llamada)
    9. Gemini Correlation     — síntesis inteligente de hallazgos
    10. Report Generation     — reporte Markdown + JSON
"""

import os
import re
import json
import time
import logging
import datetime
import ipaddress
from pathlib import Path
from typing import Optional
from collections import defaultdict

import requests
from colorama import Fore, Style, init as colorama_init

# ─── Carga de variables de entorno desde .env ────────────────────────────────
try:
    from dotenv import load_dotenv
    _env_path = Path(__file__).parent / ".env"
    if _env_path.exists():
        load_dotenv(dotenv_path=_env_path, override=True)
        print(f"[dotenv] .env cargado desde {_env_path}")
    else:
        print(f"[dotenv] Advertencia: .env no encontrado en {_env_path}")
except ImportError:
    print("[dotenv] python-dotenv no instalado — ejecuta: pip install python-dotenv")
    print("         Continuando sin .env; las keys deben estar en el entorno.")

# ─── Inicialización ──────────────────────────────────────────────────────────
colorama_init(autoreset=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("osint_run.log"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger("OSINT")

# ─── Configuración — todo se deriva de target_domain en .env ─────────────────

TWO_LEVEL_TLDS = {
    # Bolivia
    "com.bo", "edu.bo", "org.bo", "net.bo", "gob.bo", "mil.bo",
    # Perú
    "com.pe", "edu.pe", "org.pe", "net.pe", "gob.pe",
    # Argentina
    "com.ar", "edu.ar", "org.ar", "net.ar", "gob.ar",
    # Brasil
    "com.br", "edu.br", "org.br", "net.br", "gov.br",
    # Reino Unido
    "co.uk", "org.uk", "me.uk", "net.uk", "ac.uk",
    # Australia
    "com.au", "edu.au", "org.au", "net.au", "gov.au",
    # México
    "com.mx", "edu.mx", "org.mx", "net.mx", "gob.mx",
}


def _derive_targets(domain: str) -> dict:
    """Genera todos los targets derivados a partir del dominio base.
    Soporta TLDs de dos niveles: .com.bo, .edu.bo, .co.uk, etc.
    """
    domain = domain.strip().lower().removeprefix("www.")
    parts = domain.split(".")

    two_level = ".".join(parts[-2:]) if len(parts) >= 2 else ""
    if two_level in TWO_LEVEL_TLDS and len(parts) >= 3:
        tld = two_level
        name = parts[-3]
        apex = ".".join(parts[-3:])
    else:
        tld = parts[-1]
        name = parts[-2] if len(parts) >= 2 else parts[0]
        apex = ".".join(parts[-2:]) if len(parts) >= 2 else domain

    slug = name.replace("-", "").replace("_", "")
    name_nodash = name.replace("-", "")

    variants = list(dict.fromkeys([
        apex,
        f"{name_nodash}.{tld}",
        f"{name}.{tld}",
        f"www.{apex}",
    ]))

    bucket_base = [
        slug, name, name_nodash,
        f"{slug}-inc", f"{name}-inc",
        f"{slug}-docs", f"{slug}-assets",
        f"{slug}-data", f"{slug}-backup",
        f"{slug}-prod", f"{slug}-dev",
        f"{slug}-staging", f"{name}-assets",
        f"{name}-data",
    ]

    return {
        "target_domain": apex,
        "target_org": name,
        "target_slug": slug,
        "target_tld": tld,
        "target_variants": variants,
        "bucket_variants": list(dict.fromkeys(bucket_base)),
    }


_raw_domain = os.getenv("target_domain", "").strip()
if not _raw_domain:
    print("\n[ERROR] La variable 'target_domain' no está definida en .env")
    print("        Agrega esta línea en tu archivo .env y vuelve a ejecutar:")
    print("            target_domain=tudominio.com\n")
    raise SystemExit(1)

_targets = _derive_targets(_raw_domain)

CONFIG = {
    **_targets,

    # ── API Keys — todas leídas desde .env ──────────────────────────────
    "gemini_key":     os.getenv("GEMINI_API_KEY", ""),   # aistudio.google.com/api-keys
    "gemini_model":   os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
    "shodan_key":     os.getenv("SHODAN_KEY", ""),       # account.shodan.io
    "hunter_key":     os.getenv("HUNTER_KEY", ""),
    "virustotal_key": os.getenv("VIRUSTOTAL_KEY", ""),
    "github_token":   os.getenv("GITHUB_TOKEN", ""),

    # ── Timeouts y throttling ───────────────────────────────────────────
    "request_timeout": 15,
    "delay_between_requests": 1.2,

    # Máximo de subdominios a resolver por DoH (cada uno = 1 consulta + delay)
    "subdomain_max_resolve": int(os.getenv("SUBDOMAIN_MAX_RESOLVE", "100")),

    # Máximo de IPs a consultar en Shodan
    "shodan_max_ips": int(os.getenv("SHODAN_MAX_IPS", "30")),
}

REPORT = {
    "metadata": {
        "target": CONFIG["target_org"],
        "domain": CONFIG["target_domain"],
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "analyst": "OSINT-Pipeline-AI",
        "ai_model": CONFIG["gemini_model"],
    },
    "subdomains": [],
    "dns_records": {},
    "emails": [],
    "wayback_endpoints": [],
    "shodan_results": {},
    "exposed_buckets": [],
    "github_findings": [],
    "virustotal": {},
    "entities": defaultdict(list),
    "risk_classifications": [],
    "ai_summary": "",
    "shadow_it": [],
    "findings": [],
}

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": "Mozilla/5.0 (compatible; SecurityResearcher/1.0; OSINT-audit)",
})


# ─── Utilidades ──────────────────────────────────────────────────────────────

def banner(title: str):
    width = 72
    print(f"\n{Fore.CYAN}{'═' * width}")
    print(f"  {Fore.WHITE}{Style.BRIGHT}{title}")
    print(f"{Fore.CYAN}{'═' * width}{Style.RESET_ALL}")


def ok(msg: str):
    print(f"  {Fore.GREEN}[+]{Style.RESET_ALL} {msg}")


def warn(msg: str):
    print(f"  {Fore.YELLOW}[!]{Style.RESET_ALL} {msg}")


def info(msg: str):
    print(f"  {Fore.BLUE}[*]{Style.RESET_ALL} {msg}")


def err(msg: str):
    print(f"  {Fore.RED}[-]{Style.RESET_ALL} {msg}")


def get(url: str, params: dict = None, headers: dict = None,
        timeout: int = None) -> Optional[requests.Response]:
    """GET con manejo de errores y rate limiting."""
    try:
        time.sleep(CONFIG["delay_between_requests"])
        return SESSION.get(
            url,
            params=params,
            headers=headers,
            timeout=timeout or CONFIG["request_timeout"],
        )
    except requests.RequestException as e:
        err(f"Request failed [{url[:60]}]: {e}")
        return None


# ─── Cliente Gemini ──────────────────────────────────────────────────────────

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


def gemini_generate(prompt: str, system: str = None, json_mode: bool = False,
                    temperature: float = 0.2, max_tokens: int = 4096,
                    retries: int = 3) -> Optional[str]:
    """Llama a la API de Gemini (Google AI Studio). Devuelve texto o None.

    - json_mode=True fuerza salida application/json.
    - Reintenta con backoff ante 429 (cuota/RPM del free tier) y 5xx.
    """
    if not CONFIG["gemini_key"]:
        warn("GEMINI_API_KEY no configurado — omitiendo inferencia IA")
        return None

    body = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": temperature,
            "maxOutputTokens": max_tokens,
        },
    }
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    if json_mode:
        body["generationConfig"]["responseMimeType"] = "application/json"

    url = GEMINI_URL.format(model=CONFIG["gemini_model"])
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": CONFIG["gemini_key"],   # header: la key no queda en la URL ni en logs
    }

    for attempt in range(1, retries + 1):
        try:
            r = requests.post(url, headers=headers, json=body, timeout=90)
        except requests.RequestException as e:
            err(f"Gemini error de red: {e}")
            time.sleep(5 * attempt)
            continue

        if r.status_code == 200:
            try:
                data = r.json()
                cands = data.get("candidates", [])
                if not cands:
                    reason = data.get("promptFeedback", {}).get("blockReason", "sin candidatos")
                    warn(f"Gemini no devolvió contenido ({reason})")
                    return None
                parts = cands[0].get("content", {}).get("parts", [])
                text = "".join(p.get("text", "") for p in parts).strip()
                return text or None
            except Exception as e:
                err(f"Gemini: respuesta no parseable: {e}")
                return None

        if r.status_code in (429, 500, 503):
            wait = 15 * attempt
            warn(f"Gemini HTTP {r.status_code} — reintento {attempt}/{retries} en {wait}s")
            time.sleep(wait)
            continue

        # 400/401/403/404: error de configuración, no tiene sentido reintentar
        try:
            msg = r.json().get("error", {}).get("message", r.text[:200])
        except Exception:
            msg = r.text[:200]
        err(f"Gemini HTTP {r.status_code}: {msg}")
        return None

    return None


def gemini_json(prompt: str, system: str = None, **kw):
    """Como gemini_generate pero parsea JSON. Devuelve objeto Python o None."""
    text = gemini_generate(prompt, system=system, json_mode=True, **kw)
    if not text:
        return None
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        err(f"Gemini devolvió JSON inválido: {e}")
        return None


def add_finding(title: str, description: str, risk: str, source: str,
                evidence: str = ""):
    REPORT["findings"].append({
        "title": title,
        "description": description,
        "risk": risk,          # CRITICAL / HIGH / MEDIUM / LOW / INFO
        "source": source,
        "evidence": evidence,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
    })


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Reconocimiento DNS
# ═══════════════════════════════════════════════════════════════════════════════

def dns_recon():
    banner("MÓDULO  — Reconocimiento DNS")
    domain = CONFIG["target_domain"]
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    results = {}

    for rtype in record_types:
        info(f"Consultando registros {rtype} para {domain}")
        r = get(
            "https://dns.google/resolve",
            params={"name": domain, "type": rtype},
        )
        if not r:
            continue
        try:
            data = r.json()
            answers = data.get("Answer", [])
            if answers:
                values = [a["data"] for a in answers]
                results[rtype] = values
                ok(f"  {rtype}: {', '.join(values[:3])}")
        except Exception:
            pass

    txt_records = results.get("TXT", [])
    tech_indicators = {
        "v=spf1":                   "SPF configurado",
        "google-site-verification": "Google Workspace / Google Analytics",
        "MS=":                      "Microsoft 365 / Office 365",
        "docusign":                 "DocuSign (firma digital)",
        "atlassian":                "Atlassian (Jira/Confluence)",
        "stripe":                   "Stripe (pagos)",
        "hubspot":                  "HubSpot CRM",
        "salesforce":               "Salesforce CRM",
        "zendesk":                  "Zendesk Support",
        "intercom":                 "Intercom",
        "_dmarc":                   "DMARC configurado",
    }

    detected_tech = []
    for txt in txt_records:
        for key, tech in tech_indicators.items():
            if key.lower() in txt.lower():
                detected_tech.append(tech)
                ok(f"  Tecnología detectada via TXT: {tech}")

    if detected_tech:
        add_finding(
            "Stack tecnológico identificado via DNS TXT",
            f"Tecnologías detectadas: {', '.join(set(detected_tech))}",
            "INFO",
            "DNS/TXT Records",
            "\n".join(txt_records[:10])
        )

    r_dmarc = get(
        "https://dns.google/resolve",
        params={"name": f"_dmarc.{domain}", "type": "TXT"}
    )
    if r_dmarc:
        try:
            dmarc_data = r_dmarc.json().get("Answer", [])
            if not dmarc_data:
                warn("DMARC no configurado — el dominio es vulnerable a email spoofing")
                add_finding(
                    "DMARC no configurado",
                    "El dominio no tiene registro DMARC. Atacantes pueden suplantar "
                    "emails corporativos (phishing/BEC).",
                    "HIGH",
                    "DNS",
                )
            else:
                ok(f"DMARC encontrado: {dmarc_data[0]['data'][:80]}")
        except Exception:
            pass

    REPORT["dns_records"] = results
    return results



# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Enumeración pasiva de subdominios (crt.sh + OTX + DoH)
# ═══════════════════════════════════════════════════════════════════════════════

# Proveedores con riesgo conocido de subdomain takeover cuando el CNAME queda huérfano
TAKEOVER_PROVIDERS = (
    "github.io", "herokuapp.com", "herokudns.com", "s3.amazonaws.com",
    "s3-website", "azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net",
    "blob.core.windows.net", "azureedge.net", "cloudfront.net", "fastly.net",
    "pantheonsite.io", "wordpress.com", "zendesk.com", "readme.io", "ghost.io",
    "surge.sh", "bitbucket.io", "netlify.app", "unbouncepages.com",
    "helpscoutdocs.com", "statuspage.io", "myshopify.com",
)

NONPROD_RE = re.compile(
    r"(^|[.-])(dev|test|tst|stg|stage|staging|qa|uat|sandbox|demo|beta|preprod|"
    r"internal|intra|vpn|admin|jenkins|gitlab|jira|grafana|kibana)([.-]|\d|$)",
    re.IGNORECASE,
)


def _collect_crtsh(domain: str) -> set:
    """Certificate Transparency vía crt.sh (a veces lento o con 502/503: reintenta)."""
    names = set()
    for attempt in range(1, 4):
        info(f"crt.sh (intento {attempt}/3)...")
        r = get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=60)
        if r is not None and r.status_code == 200:
            try:
                for entry in r.json():
                    for n in str(entry.get("name_value", "")).splitlines():
                        n = n.strip().lower().lstrip("*.")
                        if n == domain or n.endswith("." + domain):
                            names.add(n)
                ok(f"crt.sh: {len(names)} nombres únicos")
                return names
            except Exception as e:
                err(f"crt.sh JSON inválido: {e}")
        elif r is not None:
            warn(f"crt.sh HTTP {r.status_code}")
        time.sleep(5 * attempt)
    warn("crt.sh no respondió — continuando con otras fuentes")
    return names


def _collect_otx(domain: str) -> set:
    """DNS pasivo de AlienVault OTX (sin key)."""
    names = set()
    info("AlienVault OTX passive DNS...")
    r = get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=30)
    if r is not None and r.status_code == 200:
        try:
            for rec in r.json().get("passive_dns", []):
                h = str(rec.get("hostname", "")).strip().lower().lstrip("*.")
                if h == domain or h.endswith("." + domain):
                    names.add(h)
            ok(f"OTX: {len(names)} nombres únicos")
        except Exception as e:
            err(f"OTX JSON inválido: {e}")
    elif r is not None:
        warn(f"OTX HTTP {r.status_code}")
    return names


def subdomain_recon():
    banner("MÓDULO  — Subdominios (pasivo: crt.sh + OTX)")
    domain = CONFIG["target_domain"]

    sources = defaultdict(set)
    for n in _collect_crtsh(domain):
        sources[n].add("crt.sh")
    for n in _collect_otx(domain):
        sources[n].add("otx")
    sources.pop(domain, None)   # el apex ya se cubre en dns_recon

    if not sources:
        warn("No se encontraron subdominios")
        REPORT["subdomains"] = []
        return []

    ok(f"Subdominios únicos encontrados: {len(sources)}")

    # Resolver primero los de mayor interés (no productivos), luego alfabético
    def _label(n):
        return n[: -(len(domain) + 1)]

    ordered = sorted(sources, key=lambda n: (not NONPROD_RE.search(_label(n)), n))
    limit = CONFIG["subdomain_max_resolve"]
    to_resolve = ordered[:limit]
    if len(ordered) > limit:
        warn(f"Resolviendo solo {limit} de {len(ordered)} (SUBDOMAIN_MAX_RESOLVE en .env)")

    resolved, takeover, nonprod = [], [], []
    for sub in to_resolve:
        r = get("https://dns.google/resolve", params={"name": sub, "type": "A"})
        ips, cnames, status = [], [], None
        if r is not None:
            try:
                data = r.json()
                status = data.get("Status")
                for a in data.get("Answer", []):
                    if a.get("type") == 1:
                        ips.append(a["data"])
                    elif a.get("type") == 5:
                        cnames.append(a["data"].rstrip(".").lower())
            except Exception:
                pass

        entry = {
            "subdomain": sub,
            "ip": ", ".join(ips) if ips else "—",
            "cname": ", ".join(cnames),
            "alive_dns": bool(ips),
            "sources": sorted(sources[sub]),
        }
        resolved.append(entry)

        if ips:
            ok(f"  {sub} → {entry['ip']}" + (f"  (CNAME {entry['cname']})" if cnames else ""))
        else:
            info(f"  {sub} sin A (status={status})" + (f" CNAME {entry['cname']}" if cnames else ""))

        # Candidato a takeover: CNAME a proveedor vulnerable y sin resolución
        if cnames and not ips and any(p in c for c in cnames for p in TAKEOVER_PROVIDERS):
            takeover.append(entry)
            warn(f"  POSIBLE TAKEOVER: {sub} → {entry['cname']}")

        if NONPROD_RE.search(_label(sub)):
            nonprod.append(entry)

    # Los no resueltos por el límite se registran igualmente (sin IP)
    for sub in ordered[limit:]:
        resolved.append({"subdomain": sub, "ip": "—", "cname": "", "alive_dns": False,
                         "sources": sorted(sources[sub]), "unresolved_by_limit": True})

    REPORT["subdomains"] = resolved
    live = [e for e in resolved if e["alive_dns"]]
    ok(f"Con resolución DNS: {len(live)} / {len(to_resolve)} resueltos")

    add_finding(
        f"{len(resolved)} subdominios descubiertos vía Certificate Transparency / DNS pasivo",
        f"{len(live)} resuelven actualmente. Cada subdominio amplía la superficie de ataque "
        "y debe estar en el inventario de activos.",
        "INFO",
        "crt.sh / AlienVault OTX",
        "\n".join(e["subdomain"] for e in resolved[:25]),
    )

    if nonprod:
        REPORT["shadow_it"].extend(
            {"url": e["subdomain"], "type": "Entorno no productivo (subdominio)", "status": "dns"}
            for e in nonprod
        )
        add_finding(
            f"{len(nonprod)} subdominios de entornos no productivos o administrativos",
            "Nombres que sugieren dev/test/staging/admin/CI-CD. Suelen tener menos controles "
            "y datos reales; confirmar que no estén expuestos a Internet sin autenticación.",
            "MEDIUM",
            "crt.sh / AlienVault OTX",
            "\n".join(f"{e['subdomain']}  [{e['ip']}]" for e in nonprod[:20]),
        )

    if takeover:
        add_finding(
            f"{len(takeover)} posibles subdomain takeover (CNAME huérfano)",
            "El subdominio apunta por CNAME a un servicio de terceros pero no resuelve a una IP. "
            "Candidato a toma de control si el recurso fue dado de baja. Verificar manualmente "
            "en el proveedor antes de clasificar como confirmado.",
            "HIGH",
            "DNS (DoH)",
            "\n".join(f"{e['subdomain']} → {e['cname']}" for e in takeover[:15]),
        )

    return resolved


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Shodan (exposición de servicios por IP, sin tocar al objetivo)
# ═══════════════════════════════════════════════════════════════════════════════

# Puertos que no deberían estar expuestos a Internet
RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 111: "rpcbind", 139: "NetBIOS", 445: "SMB",
    873: "rsync", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS",
    2375: "Docker API sin TLS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5601: "Kibana", 5900: "VNC", 5984: "CouchDB", 5985: "WinRM",
    6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

_SHODAN_STATE = {"api_ok": True}


def _shodan_lookup(ip: str) -> Optional[dict]:
    """Consulta Shodan para una IP. Con SHODAN_KEY usa la API; si la key no sirve
    (401/402/403) o no hay key, cae a Shodan InternetDB (gratis, sin auth)."""
    if CONFIG["shodan_key"] and _SHODAN_STATE["api_ok"]:
        r = get(f"https://api.shodan.io/shodan/host/{ip}",
                params={"key": CONFIG["shodan_key"]})
        if r is not None and r.status_code == 200:
            try:
                d = r.json()
                products = sorted({
                    f"{x.get('product')} {x.get('version', '')}".strip()
                    for x in d.get("data", []) if x.get("product")
                })
                return {
                    "ip": ip,
                    "ports": sorted(d.get("ports", [])),
                    "hostnames": d.get("hostnames", []),
                    "org": d.get("org"),
                    "isp": d.get("isp"),
                    "os": d.get("os"),
                    "products": products,
                    "vulns": sorted(d.get("vulns", []) or []),
                    "tags": d.get("tags", []),
                    "source": "shodan-api",
                }
            except Exception as e:
                err(f"Shodan API JSON inválido ({ip}): {e}")
        elif r is not None and r.status_code == 404:
            return {"ip": ip, "ports": [], "hostnames": [], "vulns": [], "tags": [],
                    "products": [], "source": "shodan-api", "note": "sin datos"}
        elif r is not None and r.status_code in (401, 402, 403):
            warn(f"Shodan API HTTP {r.status_code} (key inválida o plan sin acceso a host lookup) "
                 "— usando InternetDB")
            _SHODAN_STATE["api_ok"] = False
        elif r is not None:
            warn(f"Shodan API HTTP {r.status_code} para {ip} — usando InternetDB")

    r = get(f"https://internetdb.shodan.io/{ip}")
    if r is None:
        return None
    if r.status_code == 404:
        return {"ip": ip, "ports": [], "hostnames": [], "vulns": [], "tags": [],
                "products": [], "source": "internetdb", "note": "sin datos"}
    if r.status_code != 200:
        warn(f"InternetDB HTTP {r.status_code} para {ip}")
        return None
    try:
        d = r.json()
        return {
            "ip": ip,
            "ports": sorted(d.get("ports", [])),
            "hostnames": d.get("hostnames", []),
            "products": d.get("cpes", []),
            "vulns": sorted(d.get("vulns", []) or []),
            "tags": d.get("tags", []),
            "source": "internetdb",
        }
    except Exception as e:
        err(f"InternetDB JSON inválido ({ip}): {e}")
        return None


def shodan_recon():
    banner("MÓDULO  — Shodan — Servicios Expuestos por IP")

    # Reunir IPs públicas: apex (DNS A/AAAA) primero, luego subdominios resueltos
    ip_names = defaultdict(set)   # ip -> nombres asociados
    ordered_ips = []

    def _add(ip_str, name):
        try:
            ip = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return                                   # p.ej. un CNAME dentro de la respuesta
        if not ip.is_global:
            return
        key = str(ip)
        if key not in ip_names:
            ordered_ips.append(key)
        ip_names[key].add(name)

    for rtype in ("A", "AAAA"):
        for v in REPORT["dns_records"].get(rtype, []):
            _add(v, CONFIG["target_domain"])
    for s in REPORT["subdomains"]:
        if s.get("alive_dns"):
            for v in str(s.get("ip", "")).split(","):
                _add(v, s["subdomain"])

    if not ordered_ips:
        warn("No hay IPs públicas que consultar (¿falló DNS/subdominios?)")
        return {}

    limit = CONFIG["shodan_max_ips"]
    if len(ordered_ips) > limit:
        warn(f"Consultando {limit} de {len(ordered_ips)} IPs (SHODAN_MAX_IPS en .env)")
    ordered_ips = ordered_ips[:limit]

    mode = "API (SHODAN_KEY)" if CONFIG["shodan_key"] else "InternetDB (sin key)"
    info(f"{len(ordered_ips)} IPs a consultar — modo: {mode}")

    results = {}
    for ip in ordered_ips:
        data = _shodan_lookup(ip)
        if not data:
            continue
        data["names"] = sorted(ip_names[ip])
        results[ip] = data
        if data["ports"]:
            ok(f"  {ip} ({', '.join(data['names'][:2])}): puertos {data['ports'][:12]}"
               + (f" | {len(data['vulns'])} CVEs" if data["vulns"] else ""))
        else:
            info(f"  {ip}: sin datos en Shodan")

    REPORT["shodan_results"] = results
    if not results:
        return results

    # ── Hallazgos ────────────────────────────────────────────────────────
    with_ports = {ip: d for ip, d in results.items() if d["ports"]}
    add_finding(
        f"Shodan: {len(with_ports)} de {len(results)} IPs con servicios indexados",
        "Servicios visibles públicamente según Shodan. Si el dominio está detrás de un CDN/WAF "
        "(Cloudflare, Akamai, etc.) estas IPs pueden ser del proveedor y no de la organización.",
        "INFO",
        f"Shodan ({mode})",
        "\n".join(f"{ip}: {d['ports'][:15]}" for ip, d in list(with_ports.items())[:15]),
    )

    risky_lines = []
    for ip, d in results.items():
        bad = [f"{p}/{RISKY_PORTS[p]}" for p in d["ports"] if p in RISKY_PORTS]
        if bad:
            risky_lines.append(f"{ip} ({', '.join(d['names'][:2])}): {', '.join(bad)}")
    if risky_lines:
        warn(f"Puertos sensibles expuestos en {len(risky_lines)} IPs")
        add_finding(
            f"Puertos sensibles expuestos a Internet en {len(risky_lines)} IPs",
            "Bases de datos, administración remota o servicios de archivos accesibles desde "
            "Internet. Restringir por firewall/VPN o confirmar que son intencionales.",
            "HIGH",
            f"Shodan ({mode})",
            "\n".join(risky_lines[:20]),
        )

    vuln_lines = [f"{ip}: {', '.join(d['vulns'][:8])}" + (" …" if len(d["vulns"]) > 8 else "")
                  for ip, d in results.items() if d["vulns"]]
    if vuln_lines:
        total = sum(len(d["vulns"]) for d in results.values())
        warn(f"{total} CVEs asociados por Shodan")
        add_finding(
            f"Shodan asocia {total} CVEs a {len(vuln_lines)} IPs",
            "Shodan infiere las vulnerabilidades por versión del banner, sin explotarlas; "
            "puede haber falsos positivos (parches portados, banners desactualizados). "
            "Validar versión real y priorizar por CVSS/explotabilidad.",
            "HIGH",
            f"Shodan ({mode})",
            "\n".join(vuln_lines[:15]),
        )

    flagged = [f"{ip}: {', '.join(t for t in d['tags'] if t in ('compromised', 'malware', 'c2'))}"
               for ip, d in results.items()
               if any(t in ("compromised", "malware", "c2") for t in d["tags"])]
    if flagged:
        add_finding(
            f"Shodan etiqueta {len(flagged)} IPs como comprometidas/maliciosas",
            "Posible compromiso del host o IP con mala reputación. Investigar de inmediato.",
            "CRITICAL",
            f"Shodan ({mode})",
            "\n".join(flagged[:10]),
        )

    return results


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Email Harvesting (Hunter.io)
# ═══════════════════════════════════════════════════════════════════════════════

def harvest_emails():
    banner("MÓDULO  — Email Harvesting via Hunter.io")
    domain = CONFIG["target_domain"]
    emails = []

    if not CONFIG["hunter_key"]:
        warn("HUNTER_KEY no configurado — usando búsqueda pública alternativa")
        info("Buscando emails en texto archivado (Wayback CDX)...")
        r = get(
            "http://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "limit": "200",
                "filter": "mimetype:text/html",
            }
        )
        if r:
            try:
                urls = r.json()
                email_pattern = re.compile(
                    r'[a-zA-Z0-9._%+\-]+@' + re.escape(domain),
                    re.IGNORECASE
                )
                found_in_urls = set()
                for item in urls:
                    found_in_urls.update(email_pattern.findall(str(item)))
                if found_in_urls:
                    emails = [{"email": e, "source": "wayback"} for e in found_in_urls]
                    ok(f"Emails encontrados en Wayback: {list(found_in_urls)}")
            except Exception:
                pass
        REPORT["emails"] = emails
        return emails

    info(f"Consultando Hunter.io para @{domain}")
    r = get(
        "https://api.hunter.io/v2/domain-search",
        params={"domain": domain, "api_key": CONFIG["hunter_key"]}
    )
    if r and r.status_code == 200:
        data = r.json().get("data", {})
        raw_emails = data.get("emails", [])
        pattern = data.get("pattern", "unknown")
        ok(f"Patrón de email corporativo: {pattern}@{domain}")

        for e in raw_emails:
            entry = {
                "email": e.get("value"),
                "first_name": e.get("first_name"),
                "last_name": e.get("last_name"),
                "position": e.get("position"),
                "confidence": e.get("confidence"),
                "sources": [s.get("uri") for s in e.get("sources", [])[:3]],
            }
            emails.append(entry)
            ok(f"  {entry['email']} — {entry['position']} (conf: {entry['confidence']}%)")

        if emails:
            add_finding(
                f"{len(emails)} emails corporativos expuestos públicamente",
                f"Patrón: {pattern}@{domain}. Los emails pueden usarse para "
                "phishing, password spraying o enumeración de empleados.",
                "MEDIUM",
                "Hunter.io",
                "\n".join([e["email"] for e in emails[:20]])
            )

    REPORT["emails"] = emails
    return emails


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Wayback Machine (Endpoints y Rutas Históricas)
# ═══════════════════════════════════════════════════════════════════════════════

def wayback_recon():
    banner("MÓDULO  — Wayback Machine — Endpoints y Rutas Históricas")
    domain = CONFIG["target_domain"]
    endpoints = []
    interesting = []

    info("Consultando Wayback CDX API...")
    r = get(
        "http://web.archive.org/cdx/search/cdx",
        params={
            "url": f"*.{domain}/*",
            "output": "json",
            "fl": "original,statuscode,mimetype,timestamp",
            "limit": "500",
            "collapse": "urlkey",
        }
    )
    if not r:
        return []

    try:
        rows = r.json()
    except Exception:
        return []

    interesting_patterns = {
        r"/admin":           "Panel de administración",
        r"/wp-admin":        "WordPress admin",
        r"/wp-login":        "WordPress login",
        r"/phpmyadmin":      "phpMyAdmin expuesto",
        r"/api/":            "Endpoint de API",
        r"\.env":            "Archivo .env (credenciales)",
        r"\.git":            "Repositorio Git expuesto",
        r"backup":           "Archivo de backup",
        r"config":           "Archivo de configuración",
        r"\.sql":            "Dump de base de datos",
        r"\.xlsx|\.csv":     "Datos en hoja de cálculo",
        r"login|signin":     "Página de login",
        r"staging|dev|test": "Entorno no productivo",
        r"internal|intra":   "Sistema interno expuesto",
        r"swagger|api-docs": "Documentación de API expuesta",
        r"jenkins|gitlab":   "CI/CD expuesto",
        r"kibana|grafana":   "Dashboard de monitoreo expuesto",
    }

    seen = set()
    for row in rows[1:]:
        if len(row) < 2:
            continue
        url, status = row[0], row[1]
        if url in seen:
            continue
        seen.add(url)
        endpoints.append({"url": url, "status": status})

        for pattern, label in interesting_patterns.items():
            if re.search(pattern, url, re.IGNORECASE):
                interesting.append({"url": url, "type": label, "status": status})
                warn(f"  INTERESANTE [{label}]: {url}")
                break

    ok(f"Total URLs archivadas: {len(endpoints)}")
    ok(f"URLs de interés: {len(interesting)}")

    if interesting:
        shadow_it = [i for i in interesting if any(
            kw in i["type"].lower() for kw in
            ["no productivo", "interno", "backup", ".env", "git"]
        )]
        if shadow_it:
            REPORT["shadow_it"].extend(shadow_it)
            add_finding(
                f"{len(shadow_it)} recursos Shadow IT detectados en archivo histórico",
                "URLs de entornos no productivos, paneles admin o archivos sensibles "
                "encontrados en Wayback Machine.",
                "HIGH",
                "Wayback Machine CDX",
                "\n".join([i["url"] for i in shadow_it[:15]])
            )

    REPORT["wayback_endpoints"] = interesting
    return interesting


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Cloud Storage (S3, GCS, Azure Blob)
# ═══════════════════════════════════════════════════════════════════════════════

def check_cloud_storage():
    banner("MÓDULO  — Cloud Storage — Buckets y Blobs Expuestos")
    exposed = []

    for variant in CONFIG["bucket_variants"]:
        targets = [
            {"url": f"https://{variant}.s3.amazonaws.com", "provider": "AWS S3"},
            {"url": f"https://s3.amazonaws.com/{variant}", "provider": "AWS S3 (path)"},
            {"url": f"https://{variant}.storage.googleapis.com", "provider": "GCS"},
            {"url": f"https://storage.googleapis.com/{variant}", "provider": "GCS (path)"},
            {"url": f"https://{variant}.blob.core.windows.net", "provider": "Azure Blob"},
        ]

        for t in targets:
            r = get(t["url"])
            if not r:
                continue

            if r.status_code == 200:
                size = len(r.content)
                ok(f"  EXPUESTO PÚBLICAMENTE: [{t['provider']}] {t['url']}")
                exposed.append({
                    "url": t["url"],
                    "provider": t["provider"],
                    "status": "PUBLIC",
                    "response_size": size,
                })
                add_finding(
                    f"Bucket cloud PÚBLICO: {t['url']}",
                    f"El bucket en {t['provider']} es accesible públicamente. "
                    "Puede contener datos sensibles, backups o configuraciones.",
                    "CRITICAL",
                    t["provider"],
                    f"URL: {t['url']}\nStatus: 200 OK\nSize: {size} bytes"
                )

            elif r.status_code == 403:
                warn(f"  Bucket EXISTE (privado): [{t['provider']}] {t['url']}")
                exposed.append({
                    "url": t["url"],
                    "provider": t["provider"],
                    "status": "EXISTS_PRIVATE",
                })
                add_finding(
                    f"Bucket cloud identificado (privado): {variant}",
                    f"El bucket existe en {t['provider']} pero es privado. "
                    "Confirma que pertenece a la organización y está bien configurado.",
                    "MEDIUM",
                    t["provider"],
                    t["url"]
                )

            elif r.status_code in (301, 307):
                info(f"  Redirect detectado: {t['url']} → {r.headers.get('Location','')}")

    info(f"Revisados {len(CONFIG['bucket_variants'])} variantes × 5 providers = "
         f"{len(CONFIG['bucket_variants'])*5} URLs")
    ok(f"Buckets expuestos: {len([e for e in exposed if e['status']=='PUBLIC'])}")
    ok(f"Buckets identificados (privados): {len([e for e in exposed if 'PRIVATE' in e.get('status','')])} ")

    REPORT["exposed_buckets"] = exposed
    return exposed


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — GitHub Dorks (Secretos y Credenciales en Código)
# ═══════════════════════════════════════════════════════════════════════════════

def github_dorks():
    banner("MÓDULO  — GitHub — Búsqueda de Secretos y Código Expuesto")
    org = CONFIG["target_org"]
    findings = []

    dorks = [
        f'"{org}" password',
        f'"{org}" api_key',
        f'"{org}" secret_key',
        f'"{org}" aws_access_key',
        f'"{org}" database_url',
        f'"{org}" private_key',
        f'"{org}" token',
        f'"{CONFIG["target_domain"]}" password',
        f'"{CONFIG["target_domain"]}" config',
        f'"{CONFIG["target_domain"]}" .env',
        f'"{CONFIG["target_domain"]}" credentials',
    ]

    gh_headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "OSINT-SecurityAudit",
    }
    if CONFIG["github_token"]:
        gh_headers["Authorization"] = f"token {CONFIG['github_token']}"
        info("GitHub Search API autenticada via .env (GITHUB_TOKEN) — 30 req/min")
    else:
        info("GitHub Search API sin token (GITHUB_TOKEN no en .env) — 10 req/min")
        warn("La búsqueda de código en GitHub normalmente requiere token")

    for dork in dorks:
        r = get(
            "https://api.github.com/search/code",
            params={"q": dork, "per_page": 5},
            headers=gh_headers,
        )
        if not r:
            continue

        if r.status_code == 403:
            warn("GitHub rate limit alcanzado — esperando 60s...")
            time.sleep(60)
            continue

        if r.status_code == 422:
            continue

        try:
            data = r.json()
            total = data.get("total_count", 0)
            items = data.get("items", [])

            if total > 0:
                warn(f"  [{total} resultados] Dork: {dork}")
                for item in items:
                    finding = {
                        "dork": dork,
                        "total_count": total,
                        "repo": item.get("repository", {}).get("full_name"),
                        "file": item.get("name"),
                        "url": item.get("html_url"),
                        "sha": item.get("sha"),
                    }
                    findings.append(finding)
                    ok(f"    Repo: {finding['repo']} | Archivo: {finding['file']}")
        except Exception:
            pass

    if findings:
        repos = list(set([f["repo"] for f in findings if f.get("repo")]))
        add_finding(
            f"Código relacionado con la organización en GitHub ({len(findings)} resultados)",
            f"Se encontraron {len(findings)} archivos en {len(repos)} repositorios. "
            "Revisar si contienen credenciales, configs o datos sensibles.",
            "HIGH",
            "GitHub Search API",
            "\n".join([f["url"] for f in findings[:10] if f.get("url")])
        )

    info("\nURLs de búsqueda manual recomendadas (abrir en navegador):")
    manual_dorks = [
        f"https://github.com/search?q={org}+password&type=code",
        f"https://github.com/search?q={org}+api_key&type=code",
        f"https://github.com/search?q={CONFIG['target_domain']}&type=code",
        f"https://github.com/search?q=%22{CONFIG['target_domain']}%22+.env&type=code",
    ]
    for url in manual_dorks:
        info(f"  {url}")

    REPORT["github_findings"] = findings
    return findings


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — VirusTotal (Reputación de Dominio)
# ═══════════════════════════════════════════════════════════════════════════════

def virustotal_recon():
    banner("MÓDULO  — VirusTotal — Reputación de Dominio")
    domain = CONFIG["target_domain"]
    results = {}

    if not CONFIG["virustotal_key"]:
        info("VIRUSTOTAL_KEY no configurada — la API v3 la requiere")
        info("Registra gratis en: https://www.virustotal.com/gui/join-us")
        REPORT["virustotal"] = results
        return results

    info(f"Consultando VirusTotal para {domain}")
    r = get(f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": CONFIG["virustotal_key"]})

    if r and r.status_code == 200:
        try:
            attrs = r.json().get("data", {}).get("attributes", {})
            results = {
                "reputation": attrs.get("reputation", 0),
                "categories": attrs.get("categories", {}),
                "last_analysis_stats": attrs.get("last_analysis_stats", {}),
                "registrar": attrs.get("registrar"),
                "creation_date": attrs.get("creation_date"),
                "last_update": attrs.get("last_update_date"),
                "tags": attrs.get("tags", []),
            }
            ok(f"Reputación VT: {results['reputation']}")
            ok(f"Registrar: {results['registrar']}")
            if results["categories"]:
                ok(f"Categorías: {results['categories']}")
            malicious = results["last_analysis_stats"].get("malicious", 0)
            if malicious > 0:
                add_finding(
                    f"Dominio marcado como malicioso en {malicious} motores AV",
                    "El dominio tiene detecciones en VirusTotal.",
                    "CRITICAL",
                    "VirusTotal",
                    json.dumps(results["last_analysis_stats"])
                )
        except Exception as e:
            err(f"Error parseando VT: {e}")
    elif r:
        warn(f"VirusTotal HTTP {r.status_code}")

    REPORT["virustotal"] = results
    return results


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Gemini NER (Extracción de Entidades con IA)
# ═══════════════════════════════════════════════════════════════════════════════

def ai_ner_extraction():
    banner("MÓDULO  — Gemini NER — Extracción de Entidades con IA")

    corpus_parts = []

    for email_entry in REPORT["emails"]:
        if isinstance(email_entry, dict):
            parts = [
                email_entry.get("email", ""),
                email_entry.get("first_name", ""),
                email_entry.get("last_name", ""),
                email_entry.get("position", ""),
            ]
            corpus_parts.append(" ".join(filter(None, parts)))

    for record in REPORT["dns_records"].get("TXT", []):
        corpus_parts.append(record)

    for f in REPORT["findings"]:
        corpus_parts.append(f"{f['title']}. {f['description']}")

    if not corpus_parts:
        corpus_parts = [
            f"{CONFIG['target_org']} ({CONFIG['target_domain']}) is the target organization "
            f"under OSINT analysis. Slug: {CONFIG['target_slug']}."
        ]

    corpus = "\n".join(corpus_parts)[:6000]
    info(f"Procesando {len(corpus)} caracteres de texto OSINT con {CONFIG['gemini_model']}...")

    system = (
        "Eres un extractor de entidades nombradas (NER) para análisis OSINT. "
        "Extrae SOLO entidades que aparezcan literalmente en el texto; no inventes ni infieras. "
        "Responde únicamente con JSON."
    )
    prompt = f"""Extrae las entidades del siguiente texto y devuélvelas con este esquema exacto:
{{"PER": [personas], "ORG": [organizaciones/productos/servicios], "LOC": [ubicaciones], "MISC": [otras entidades relevantes]}}
Listas sin duplicados; listas vacías si no hay entidades de ese tipo.

TEXTO:
{corpus}"""

    result = gemini_json(prompt, system=system, temperature=0.0)
    if not isinstance(result, dict):
        warn("NER no disponible (verifica GEMINI_API_KEY)")
        return {}

    entity_map = {
        "PER": "Personas",
        "ORG": "Organizaciones",
        "LOC": "Ubicaciones",
        "MISC": "Miscelánea",
    }

    entities = {}
    for label, display in entity_map.items():
        words = result.get(label, [])
        if not isinstance(words, list):
            continue
        words = list(dict.fromkeys(str(w).strip() for w in words if str(w).strip()))
        if words:
            entities[label] = words
            ok(f"  {display}: {', '.join(words[:8])}")
            REPORT["entities"][display] = words

    if entities.get("PER"):
        add_finding(
            "Personas identificadas via NER en datos OSINT",
            f"El modelo NER identificó personas: {', '.join(entities['PER'][:10])}",
            "INFO",
            f"Gemini / {CONFIG['gemini_model']}",
        )

    return entities


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Gemini Clasificación de Riesgos (una sola llamada por lote)
# ═══════════════════════════════════════════════════════════════════════════════

def ai_risk_classification():
    banner("MÓDULO  — Gemini — Clasificación de Riesgos")

    candidate_labels = [
        "credential leak",
        "sensitive financial data",
        "personal information",
        "infrastructure information",
        "shadow IT",
        "public exposure",
        "low risk information",
    ]

    texts = [f["description"] for f in REPORT["findings"]][:8]
    if not texts:
        texts = [
            f"Exposed subdomain pointing to {CONFIG['target_domain']}",
            f"Email addresses found for {CONFIG['target_org']} ({CONFIG['target_slug']}) employees",
        ]

    info(f"Clasificando {len(texts)} textos en una sola llamada...")

    numbered = "\n".join(f"{i}: {t[:300]}" for i, t in enumerate(texts))
    system = (
        "Eres un analista de riesgos de ciberseguridad. Clasificas hallazgos OSINT "
        "en exactamente una categoría de una lista cerrada. Responde únicamente con JSON."
    )
    prompt = f"""Categorías permitidas: {json.dumps(candidate_labels)}

Para cada texto numerado devuelve un arreglo JSON de objetos:
{{"index": <int>, "category": "<una categoría permitida>", "confidence": <número 0 a 1>,
  "alternatives": [{{"category": "...", "confidence": 0.0}}, ...]}}   (hasta 2 alternativas)

TEXTOS:
{numbered}"""

    result = gemini_json(prompt, system=system, temperature=0.0)
    classified = []

    if isinstance(result, dict):
        result = result.get("results") or result.get("classifications") or []

    if isinstance(result, list):
        for item in result:
            if not isinstance(item, dict):
                continue
            try:
                idx = int(item.get("index"))
                text = texts[idx]
            except (TypeError, ValueError, IndexError):
                continue
            cat = item.get("category")
            if cat not in candidate_labels:
                continue
            conf = float(item.get("confidence", 0) or 0)
            alts = [
                (a.get("category"), round(float(a.get("confidence", 0) or 0), 3))
                for a in item.get("alternatives", [])
                if isinstance(a, dict) and a.get("category") in candidate_labels
            ]
            ok(f"  [{idx}] {text[:50]}... → {cat} ({conf:.0%})")
            classified.append({
                "text": text[:80],
                "top_category": cat,
                "confidence": round(conf, 3),
                "all_labels": [(cat, round(conf, 3))] + alts,
            })
    else:
        warn("Clasificación no disponible (verifica GEMINI_API_KEY)")

    REPORT["risk_classifications"] = classified
    return classified


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Gemini Correlation (Síntesis de Hallazgos)
# ═══════════════════════════════════════════════════════════════════════════════

def ai_correlation():
    banner("MÓDULO  — Síntesis IA — Correlación de Hallazgos")
    info(f"Usando Gemini ({CONFIG['gemini_model']}) para correlacionar y priorizar hallazgos...")

    findings_summary = json.dumps({
        "target": CONFIG["target_org"],
        "subdomains_found": len(REPORT["subdomains"]),
        "subdomains_live": len([s for s in REPORT["subdomains"] if s.get("alive_dns")]),
        "subdomains_sample": [s["subdomain"] for s in REPORT["subdomains"][:30]],
        "emails_found": len(REPORT["emails"]),
        "exposed_buckets": len([b for b in REPORT["exposed_buckets"] if b.get("status") == "PUBLIC"]),
        "github_findings": len(REPORT["github_findings"]),
        "shodan": {ip: {"ports": d.get("ports"), "vulns": d.get("vulns", [])[:10],
                        "tags": d.get("tags")}
                   for ip, d in list(REPORT["shodan_results"].items())[:15]},
        "shadow_it_items": len(REPORT["shadow_it"]),
        "findings": REPORT["findings"][:10],
        "entities": dict(REPORT["entities"]),
        "dns_technologies": REPORT["dns_records"].get("TXT", [])[:5],
    }, indent=2, ensure_ascii=False)

    system = (
        "Eres un analista senior de ciberseguridad y OSINT. Basas tu análisis únicamente "
        "en los datos proporcionados; si algo no está en los datos, dilo en lugar de suponerlo."
    )
    prompt = f"""Analiza los siguientes hallazgos de reconocimiento pasivo para la organización "{CONFIG['target_org']}" ({CONFIG['target_domain']})
y genera un análisis ejecutivo conciso en español que incluya:

1. Resumen de la superficie de ataque encontrada
2. Los 3 hallazgos más críticos y por qué
3. Patrones de Shadow IT detectados
4. Riesgos de correlación (cómo los hallazgos se relacionan entre sí)
5. Top 5 acciones de remediación inmediata

DATOS OSINT RECOLECTADOS:
{findings_summary}

Responde en formato estructurado, conciso y accionable. Máximo 400 palabras."""

    content = gemini_generate(prompt, system=system, temperature=0.3, max_tokens=4096)
    if content:
        ok("Análisis IA generado exitosamente")
        print(f"\n{Fore.CYAN}{'─'*60}{Style.RESET_ALL}")
        print(content)
        print(f"{Fore.CYAN}{'─'*60}{Style.RESET_ALL}\n")
        REPORT["ai_summary"] = content
        return content

    # Fallback: síntesis basada en reglas
    summary = f"""
## Síntesis OSINT — {CONFIG['target_org']} ({CONFIG['target_domain']})

**Superficie de ataque:**
- {len(REPORT['subdomains'])} subdominios descubiertos
- {len(REPORT['emails'])} emails corporativos expuestos
- {len(REPORT['exposed_buckets'])} recursos cloud identificados
- {len(REPORT['github_findings'])} menciones en repositorios públicos

**Hallazgos críticos:**
{chr(10).join([f"- [{f['risk']}] {f['title']}" for f in REPORT['findings'][:5]])}

**Shadow IT detectado:** {len(REPORT['shadow_it'])} elementos
"""
    REPORT["ai_summary"] = summary
    return summary


# ═══════════════════════════════════════════════════════════════════════════════
#  MÓDULO  — Generación de Reporte Markdown
# ═══════════════════════════════════════════════════════════════════════════════

def generate_report():
    banner("MÓDULO  — Generación de Reporte Ejecutivo")

    now = datetime.datetime.now(datetime.timezone.utc)
    reportes_dir = Path("reportes")
    reportes_dir.mkdir(exist_ok=True)
    report_path = reportes_dir / f"osint_report_{CONFIG['target_slug']}_{now.strftime('%Y%m%d_%H%M')}.md"

    risk_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(
        REPORT["findings"],
        key=lambda x: risk_order.get(x.get("risk", "INFO"), 5)
    )

    risk_counts = defaultdict(int)
    for f in REPORT["findings"]:
        risk_counts[f.get("risk", "INFO")] += 1

    md = f"""# OSINT Intelligence Report
## Objetivo: {CONFIG['target_org']} ({CONFIG['target_domain']})

| Campo | Valor |
|-------|-------|
| Fecha | {now.strftime('%Y-%m-%d %H:%M UTC')} |
| Metodología | Reconocimiento pasivo + semi-activo |
| Herramientas | Google DNS-over-HTTPS, crt.sh, AlienVault OTX, Shodan, Wayback Machine, Hunter.io, GitHub, VirusTotal, Gemini ({CONFIG['gemini_model']}) |
| Clasificación | CONFIDENCIAL — Uso interno |

---

## Resumen Ejecutivo

{REPORT.get('ai_summary') or 'Ver hallazgos detallados a continuación.'}

---

## Métricas de Superficie de Ataque

| Métrica | Valor |
|---------|-------|
| Subdominios descubiertos | {len(REPORT['subdomains'])} |
| Emails corporativos expuestos | {len(REPORT['emails'])} |
| Recursos cloud identificados | {len(REPORT['exposed_buckets'])} |
| Findings en GitHub | {len(REPORT['github_findings'])} |
| IPs analizadas en Shodan | {len(REPORT['shodan_results'])} |
| Elementos Shadow IT | {len(REPORT['shadow_it'])} |
| **Hallazgos CRÍTICOS** | **{risk_counts.get('CRITICAL', 0)}** |
| Hallazgos ALTOS | {risk_counts.get('HIGH', 0)} |
| Hallazgos MEDIOS | {risk_counts.get('MEDIUM', 0)} |
| Hallazgos BAJOS/INFO | {risk_counts.get('LOW', 0) + risk_counts.get('INFO', 0)} |

---

## Hallazgos Detallados

"""

    for i, finding in enumerate(sorted_findings, 1):
        risk_emoji = {
            "CRITICAL": "🔴", "HIGH": "🟠",
            "MEDIUM": "🟡", "LOW": "🟢", "INFO": "🔵"
        }.get(finding.get("risk", "INFO"), "⚪")

        md += f"""### {i}. {risk_emoji} [{finding.get('risk','INFO')}] {finding['title']}

**Fuente:** {finding.get('source', 'N/A')}
**Descripción:** {finding['description']}

"""
        if finding.get("evidence"):
            md += f"**Evidencia:**\n```\n{finding['evidence'][:300]}\n```\n\n"

        md += "---\n\n"

    # Clasificación IA de riesgos
    if REPORT["risk_classifications"]:
        md += "## Clasificación de Riesgos (IA)\n\n"
        md += "| Texto | Categoría | Confianza |\n|-------|-----------|-----------|\n"
        for c in REPORT["risk_classifications"]:
            txt = c["text"].replace("|", "\\|").replace("\n", " ")
            md += f"| {txt} | {c['top_category']} | {c['confidence']:.0%} |\n"
        md += "\n"

    md += "## Subdominios Descubiertos\n\n"
    if REPORT["subdomains"]:
        md += "| Subdominio | IP | CNAME | Fuente |\n|-----------|----|-------|--------|\n"
        for s in REPORT["subdomains"][:50]:
            md += (f"| `{s['subdomain']}` | `{s['ip']}` | "
                   f"{('`' + s['cname'] + '`') if s.get('cname') else ''} | "
                   f"{', '.join(s.get('sources', []))} |\n")
        if len(REPORT["subdomains"]) > 50:
            md += f"\n_Mostrando 50 de {len(REPORT['subdomains'])}; ver JSON para el listado completo._\n"
    else:
        md += "_No se encontraron subdominios resolvibles._\n"

    md += "\n## Exposición en Internet (Shodan)\n\n"
    if REPORT["shodan_results"]:
        md += "| IP | Nombres | Puertos | CVEs | Fuente |\n|----|---------|---------|------|--------|\n"
        for ip, d in list(REPORT["shodan_results"].items())[:40]:
            cves = d.get("vulns", [])
            cve_txt = ", ".join(cves[:3]) + (f" (+{len(cves) - 3})" if len(cves) > 3 else "")
            md += (f"| `{ip}` | {', '.join(d.get('names', [])[:2])} | "
                   f"{', '.join(map(str, d.get('ports', [])[:12])) or '—'} | "
                   f"{cve_txt or '—'} | {d.get('source', '')} |\n")
    else:
        md += "_Sin datos de Shodan en este scan._\n"

    md += "\n## Registros DNS\n\n"
    for rtype, values in REPORT["dns_records"].items():
        md += f"**{rtype}:** {', '.join(values[:5])}\n\n"

    md += "## Emails Corporativos Expuestos\n\n"
    if REPORT["emails"]:
        md += "| Email | Nombre | Cargo | Confianza |\n|-------|--------|-------|-----------|\n"
        for e in REPORT["emails"][:20]:
            if isinstance(e, dict):
                md += (f"| `{e.get('email','')}` | "
                       f"{e.get('first_name') or ''} {e.get('last_name') or ''} | "
                       f"{e.get('position') or 'N/A'} | {e.get('confidence','?')}% |\n")
    else:
        md += "_No se encontraron emails._\n"

    md += "\n## Entidades Extraídas con IA (NER)\n\n"
    for category, items in REPORT["entities"].items():
        if items:
            md += f"**{category}:** {', '.join(list(items)[:10])}\n\n"

    md += "## Shadow IT Detectado\n\n"
    if REPORT["shadow_it"]:
        for item in REPORT["shadow_it"][:15]:
            md += f"- `{item.get('url','N/A')}` — {item.get('type','')}\n"
    else:
        md += "_No se detectaron elementos de Shadow IT en este scan._\n"

    md += """
## Recomendaciones de Remediación

### Prioridad Inmediata (24-72h)
1. Revisar y eliminar buckets cloud sin uso o mal configurados
2. Rotar credenciales si se encontraron en repositorios GitHub
3. Habilitar DMARC si no está configurado (previene spoofing)
4. Auditar subdominios huérfanos para prevenir takeover

### Corto Plazo (7-30 días)
5. Inventariar todos los servicios SaaS en uso (eliminar Shadow IT)
6. Implementar monitoreo continuo de superficie de ataque
7. Revisar y limpiar metadata de documentos públicos (FOCA)
8. Configurar alertas en Have I Been Pwned para el dominio corporativo

### Mediano Plazo (30-90 días)
9. Implementar programa de gestión de activos digitales
10. Capacitar empleados sobre exposición de datos en LinkedIn/GitHub

---

## Metodología

Este reporte fue generado mediante reconocimiento **exclusivamente pasivo y semi-activo**.
No se realizó ningún ataque, exploit ni acceso no autorizado.
Todas las fuentes consultadas son públicas y legalmente accesibles.

**Herramientas:** Google DNS-over-HTTPS · crt.sh · AlienVault OTX · Shodan · Wayback Machine · Hunter.io ·
GitHub Search · VirusTotal · Google Gemini API

*Reporte generado automáticamente por OSINT-Pipeline v1.3 (Gemini)*
"""

    report_path.write_text(md, encoding="utf-8")
    ok(f"Reporte guardado: {report_path}")

    json_path = report_path.with_suffix(".json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(REPORT, f, indent=2, ensure_ascii=False, default=str)
    ok(f"Datos JSON guardados: {json_path}")

    return str(report_path)


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN — Orquestador del Pipeline
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    print(f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════════════╗
║        OSINT CON ESTEROIDES — Pipeline IA Automatizado (Gemini)     ║
║        Objetivo: {CONFIG['target_org']:<38}         ║
║        Dominio:  {CONFIG['target_domain']:<38}         ║
╚══════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
""")

    if not CONFIG["gemini_key"]:
        warn("GEMINI_API_KEY no configurado — módulos IA deshabilitados")
        warn("Key gratis en: https://aistudio.google.com/api-keys")

    start = time.time()

    steps = [
        ("DNS", dns_recon),
        ("Subdominios", subdomain_recon),
        ("Shodan", shodan_recon),
        ("Emails", harvest_emails),
        ("Wayback", wayback_recon),
        ("Cloud Storage", check_cloud_storage),
        ("GitHub", github_dorks),
        ("VirusTotal", virustotal_recon),
        ("NER (Gemini)", ai_ner_extraction),
        ("Clasificación (Gemini)", ai_risk_classification),
        ("Correlación (Gemini)", ai_correlation),
    ]
    for name, fn in steps:
        try:
            fn()
        except Exception as e:
            err(f"Módulo {name} falló: {e}")
            log.exception("Módulo %s falló", name)

    try:
        report_path = generate_report()
    except Exception as e:
        err(f"Generación de reporte falló: {e}")
        log.exception("generate_report falló")
        report_path = "N/A"

    elapsed = time.time() - start
    banner("PIPELINE COMPLETO")
    ok(f"Tiempo total: {elapsed:.1f}s")
    ok(f"Hallazgos totales: {len(REPORT['findings'])}")
    ok(f"Reporte: {report_path}")

    risk_counts = defaultdict(int)
    for f in REPORT["findings"]:
        risk_counts[f.get("risk", "INFO")] += 1

    print(f"""
  {Fore.RED}CRÍTICOS: {risk_counts['CRITICAL']}{Style.RESET_ALL}  |  \
{Fore.YELLOW}ALTOS: {risk_counts['HIGH']}{Style.RESET_ALL}  |  \
{Fore.BLUE}MEDIOS: {risk_counts['MEDIUM']}{Style.RESET_ALL}  |  \
{Fore.GREEN}BAJOS: {risk_counts['LOW'] + risk_counts['INFO']}{Style.RESET_ALL}
""")


if __name__ == "__main__":
    main()
