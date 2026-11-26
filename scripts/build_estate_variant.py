"""Generate a seeded variant of the sample estate: a different organisation with different volumes.

    python scripts/build_estate_variant.py OUT_DIR [--seed 7] [--scale 1.0] [--messy] [--handoff | --amc]

What changes per seed (so tests on several seeds prove nothing depends on one data set):

* organisation name, domain, NetBIOS name, tenant settings; supplier names and domains
* every person (first/last names), every machine name (a different naming scheme), the internal IP plan
* phishing / attacker infrastructure, the privileged secret and the honeypot share names
* **volumes**: extra staff (directory users with groups and methods), extra laptops - some with CrowdStrike, some
  with Defender, some with both, some with no EDR at all and some missing from the CMDB - extra vulnerable
  machines, a larger phishing campaign, more shadow-IT activity and extra benign / bulk emails

``--messy`` adds what a real tenant looks like and a demo does not, to the generated population (the storyline is
untouched): event volume (sign-ins, DNS activity, low-severity EDR alerts, more findings per machine), people with
accented and non-Latin names, renamed users (new UPN, old SAM and alias), leavers with live devices, re-imaged laptops
(two EDR records, one serial), stale devices, hostname case and FQDN differences between tools, missing and null
optional fields, epoch-millisecond timestamps, ServiceNow custom ``u_`` fields and untidy values, and a CVE no
intelligence feed knows. With ``--scale`` it is the volume test estate (``scripts/measure_scale.py``).

``--handoff`` builds the estate the organisation's data handoff workbook describes (docs/DATA_HANDOFF_RECONCILIATION.md):
its naming (``example.invalid``, ``analyst.demo``, ``demo-laptop-01``), RFC 5737 documentation addresses for every
address that is not private, the messy volume, and the workbook's scenarios that the storyline lacks - OAuth consent
after the click (PHISH-02) and a routine consent, a contradicting EDR verdict (EDGE-01), a second person on the same
public IP, a stale device re-using a host name and address (EDGE-02), and 1-3 % replayed records in shuffled order.

``--amc`` builds an Indian asset manager (the kind of organisation the NAM build is for): a fictional fund house
on a ``-demo.in`` domain, Indian names, fund-operations / fund-accounting / investor-services / distribution / dealing /
compliance departments and their DLP policy groups, an investor database, a fund-operations file share and an investor
portal, a registrar and transfer agent and a custodian as the outside partners, and fund-accounting / investor-registry
integrations. The DLP classifiers (PAN, Aadhaar, investor records) are the built-in estate's, untouched: the
decision table reads them.

The attack storyline stays the one the built-in estate models; everything around it varies. Output:
``fixtures/`` (+ ``settings.json``), ``corpus/`` (+ ``labels.json``), ``suppliers.yaml``, ``estate.json``.
"""

from __future__ import annotations

import argparse
import base64
import copy
import importlib.util
import json
import random
import re
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"

FIRST = ["Aisha", "Mateo", "Hannah", "Ravi", "Chloe", "Kwame", "Elif", "Tomasz", "Yuki", "Ingrid", "Diego", "Leila", "Oscar",
         "Mei", "Samir", "Freya", "Jonah", "Anika", "Luca", "Zara", "Ethan", "Noor", "Felix", "Ama", "Sven", "Rosa", "Idris",
         "Clara", "Hugo", "Tara", "Nikhil", "Esme", "Kofi", "Lina", "Marco", "Signe", "Tobias", "Valeria", "Wen", "Yara"]
LAST = ["Okafor", "Lindqvist", "Moreau", "Castillo", "Nakamura", "Petrov", "Haddad", "Fischer", "Adeyemi", "Kowalski",
        "Brennan", "Varga", "Oyelaran", "Duarte", "Sato", "Novak", "Achebe", "Bergstrom", "Rahman", "Costa", "Ibarra",
        "Mensah", "Holm", "Quintero", "Abara", "Keller", "Rinaldi", "Sorensen", "Tanaka", "Yilmaz", "Farouk", "Laine",
        "Oduya", "Pereira", "Schultz", "Vance", "Whitaker", "Zhou", "Amari", "Delgado"]
ORGS = [("Harbourline Logistics", "harbourline-demo.net", "HBL"), ("Veridian Foods", "veridianfoods-demo.com", "VRF"),
        ("Kestrel Energy", "kestrel-energy-demo.io", "KES"), ("Brightwater Health", "brightwater-demo.org", "BWH"),
        ("Solano Retail Group", "solano-retail-demo.com", "SRG"), ("Tidewell Insurance", "tidewell-demo.co", "TWI")]
LOOKALIKE = ["micr0soft-servicedesk.net", "m1crosoft-accountteam.com", "microsfot-passwordhelp.com", "mlcrosoft-idverify.net"]
QR_INFRA = [("staff-benefits.salary-review.help", "salary-review.help"), ("hr-portal.bonus-confirm.info", "bonus-confirm.info")]
TOR = ["45.155.205.99", "185.107.56.14", "193.189.100.201", "171.25.193.78"]
SUPPLIERS = [("Meridian Freight", "meridian-freight.com"), ("Pinecrest Industrial", "pinecrest-industrial.com"),
             ("Silverline Components", "silverline-components.com"), ("Brixton Packaging", "brixton-packaging.co")]
SECOND_SUPPLIERS = [("Atlas Cargo Group", "atlas-cargo-group.com"), ("Northgate Chemicals", "northgate-chemicals.com")]
ERP = ["Oracle-ERP-Payroll-Admin", "Workday-Prod-Integration", "Dynamics-Finance-Service", "NetSuite-Prod-Treasury"]
DEPTS = [("Operations", "Operations Coordinator"), ("Finance", "Financial Analyst"), ("Sales", "Account Executive"),
         ("Engineering", "Software Engineer"), ("HR", "People Partner"), ("Legal", "Paralegal"), ("Marketing", "Campaign Manager"),
         ("Procurement", "Buyer"), ("IT", "Service Desk Analyst"), ("Customer Care", "Support Specialist")]
# --amc: an Indian asset manager (fictional names; none is a real company)
AMC_ORGS = [("Tarangini Asset Management", "tarangini-amc-demo.in", "TAM"),
            ("Sahyadri Crest Investment Managers", "sahyadricrest-demo.in", "SCI")]
AMC_FIRST = ["Aditya", "Kavya", "Rohan", "Ishita", "Vikram", "Neha", "Siddharth", "Pooja", "Karthik", "Ananya", "Manish",
             "Divya", "Harish", "Shreya", "Varun", "Lakshmi", "Nikhil", "Ritu", "Gaurav", "Swati", "Pranav", "Deepa",
             "Abhishek", "Nandini"]
AMC_LAST = ["Sharma", "Iyengar", "Kulkarni", "Banerjee", "Reddy", "Menon", "Joshi", "Chatterjee", "Pillai", "Deshpande",
            "Agarwal", "Bhat", "Ghosh", "Naidu", "Saxena", "Kapoor", "Mukherjee", "Hegde", "Trivedi", "Das"]
AMC_DEPTS = [("Fund Operations", "Fund Operations Executive"), ("Fund Accounting", "NAV Analyst"),
             ("Investor Services", "Investor Services Officer"), ("Distribution", "Relationship Manager"),
             ("Dealing", "Dealer"), ("Risk and Compliance", "Compliance Officer"), ("Research", "Research Analyst"),
             ("Technology", "Application Support Engineer"), ("Treasury", "Treasury Analyst"), ("HR", "People Partner")]
AMC_REGISTRARS = [("Sahayak Registry Services", "sahayak-registry-demo.in"), ("Vahini Transfer Agency", "vahini-rta-demo.in")]
AMC_CUSTODIANS = [("Ratnakar Custodial Services Group", "ratnakar-custody-demo.in"),
                  ("Meghdoot Fund Administration Group", "meghdoot-fundadmin-demo.in")]
AMC_ERP = ["Fund-Accounting-Prod-Service", "Investor-Registry-Integration"]
# the built-in estate's departments, titles and DLP policy groups, as a fund house names them (longest match first)
AMC_ROLES = [("Finance Analyst", "NAV Analyst"), ("Accounts Payable", "Investor Services Officer"),
             ("Finance Team", "Fund Operations Team"), ("DLP-Policy-Finance", "DLP-Policy-FundOps"),
             ("Account Manager", "Relationship Manager"), ("Sales Team", "Distribution Team"),
             ("DLP-Policy-Sales", "DLP-Policy-Distribution"), ("Engineering Team", "Technology Team"),
             ("DLP-Policy-Engineering", "DLP-Policy-Technology"), ("Finance", "Fund Operations"),
             ("Sales", "Distribution"), ("Engineering", "Technology")]
SHADOW = [("dropbox.com", [{"label": "File Storage", "type": "content"}]),
          ("chatgpt.com", [{"label": "Generative AI", "type": "application"}]),
          ("teamviewer.com", [{"label": "Remote Access", "type": "content"}]),
          ("protonvpn.com", [{"label": "Personal VPN", "type": "content"}]),
          ("gofile.io", [{"label": "File Storage", "type": "content"}]),
          ("perplexity.ai", [{"label": "Generative AI", "type": "application"}])]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def mapping_for(seed: int, amc: bool = False) -> tuple[list[tuple[str, str]], dict]:
    rng = random.Random(seed)
    org_name, dom, nb = (AMC_ORGS if amc else ORGS)[seed % len(AMC_ORGS if amc else ORGS)]
    slug = dom.split(".")[0]
    firsts, lasts = rng.sample(AMC_FIRST if amc else FIRST, 12), rng.sample(AMC_LAST if amc else LAST, 12)
    people = {"jane": 0, "bob": 1, "priya": 2, "raj": 3, "arun": 4, "meera": 5, "tom": 6, "li": 7, "sunita": 8, "anil": 9}
    lastn = {"doe": 0, "lee": 1, "nair": 2, "mehta": 3, "chen": 7, "iyer": 8, "rao": 9}
    first = {k: firsts[i].lower() for k, i in people.items()}
    last = {k: lasts[i].lower() for k, i in lastn.items()}
    style = seed % 3                                     # three different machine naming schemes

    def laptop(n: int, who: str) -> str:
        return [f"{nb}-NB-{n:04d}", f"{first[who].upper()}-{nb}-L{n % 100:02d}", f"LT{n:05d}-{nb}"][style]

    hosts = {"JANE-LT01": laptop(412, "jane"), "BOB-LT02": laptop(377, "bob"), "PRIYA-LT07": laptop(233, "priya"),
             "ARUN-LT05": laptop(519, "arun"), "MEERA-LT06": laptop(611, "meera"), "TOM-LT07": laptop(702, "tom"),
             "LI-DEV08": laptop(588, "li")}
    servers = {"web01": ["web", "portal", "shop"][style] + f"{rng.randint(2, 9):02d}",
               "db01": ["sql", "pgdb", "ora"][style] + f"{rng.randint(2, 9):02d}",
               "fs01": ["files", "nas", "share"][style] + f"{rng.randint(2, 9):02d}"}
    if amc:                                    # the investor portal, the investor database, the fund-operations share
        servers = {"web01": f"invportal{rng.randint(2, 9):02d}", "db01": f"invdb{rng.randint(2, 9):02d}",
                   "fs01": f"fundops-fs{rng.randint(2, 9):02d}"}
    a, b, c = rng.randint(16, 60), rng.randint(1, 250), rng.randint(61, 120)
    supplier, supplier_dom = rng.choice(AMC_REGISTRARS if amc else SUPPLIERS)
    second, second_dom = rng.choice(AMC_CUSTODIANS if amc else SECOND_SUPPLIERS)
    lookalike_supplier = supplier_dom.replace("i", "l", 1)
    qr_full, qr_root = QR_INFRA[seed % len(QR_INFRA)]
    org_look = dom.replace("o", "0", 1)
    m: list[tuple[str, str]] = [
        ("Acme Human Resources", f"{org_name} Human Resources"), ("acmebackups", slug.replace("-", "") + "backups"),
        ("Acme Production", f"{org_name} Production"), ("Acme Development", f"{org_name} Development"),   # Azure subs
        ("acme-demo.com", dom), ("acme-dem0.com", org_look), ("acme-demo", slug), ("ACME", nb),
        ("micros0ft-helpdesk.com", LOOKALIKE[seed % len(LOOKALIKE)]), ("micros0ft", LOOKALIKE[seed % len(LOOKALIKE)].split("-")[0]),
        ("185.220.101.4", TOR[seed % len(TOR)]),
        ("benefits-portal.payroll-update.support", qr_full), ("payroll-update.support", qr_root),
        ("krishna-logistlcs.com", lookalike_supplier), ("krishna-logistics.com", supplier_dom), ("Krishna Logistics", supplier),
        ("Global Freight Ltd", second), ("Global Freight", second.split(" Group")[0]), ("global-freight-ltd.com", second_dom),
        ("SAP-Prod-Finance-Service", (AMC_ERP if amc else ERP)[seed % len(AMC_ERP if amc else ERP)]),
        ("FS01-Finance-Backups", f"{servers['fs01'].upper()}-Finance-Archive"),
        *hosts.items(), *servers.items(),
        ("10.20.1.", f"10.{a}.{b}."), ("10.10.0.", f"10.{c}.0."), ("203.0.113.10", f"198.51.100.{rng.randint(20, 250)}"),
        *first.items(), *last.items(), *(AMC_ROLES if amc else []),
    ]
    meta = {"seed": seed, "org_name": org_name, "org": dom, "netbios": nb, "supplier": supplier, "supplier_domain": supplier_dom,
            "lookalike_supplier": lookalike_supplier, "people_pool": list(zip(firsts[10:], lasts[10:])),
            "profile": "asset_manager" if amc else "generic"}
    return m, meta


def handoff_mapping() -> tuple[list[tuple[str, str]], dict]:
    """The data handoff workbook's naming: organisation ``example.invalid``, people ``<role>.demo``, devices
    ``demo-laptop-NN`` / ``demo-<role>-01``, internal networks and public addresses in RFC 5737 documentation ranges,
    every outside domain under the reserved ``.invalid`` top-level domain."""
    org, nb = "example.invalid", "EXAMPLE"
    firsts = {"jane": "analyst", "bob": "other", "priya": "payables", "raj": "exec", "arun": "sales", "meera": "hr",
              "tom": "legal", "li": "developer", "sunita": "ops", "anil": "infra"}
    lasts = {k: "demo" for k in ("doe", "lee", "nair", "mehta", "chen", "iyer", "rao")}
    m: list[tuple[str, str]] = [
        ("Acme Human Resources", "Example Organisation Human Resources"), ("acmebackups", "examplebackups"),
        ("Acme Production", "Example Organisation Production"), ("Acme Development", "Example Organisation Development"),
        ("acme-demo.com", org), ("acme-dem0.com", "examp1e.invalid"), ("acme-demo", "example"), ("ACME", nb),
        ("micros0ft-helpdesk.com", "m1crosoft-servicedesk.invalid"), ("micros0ft", "m1crosoft"),
        ("185.220.101.4", "198.51.100.66"),
        ("benefits-portal.payroll-update.support", "staff-benefits.salary-review.invalid"),
        ("payroll-update.support", "salary-review.invalid"),
        ("krishna-logistlcs.com", "merldian-freight.invalid"), ("krishna-logistics.com", "meridian-freight.invalid"),
        ("Krishna Logistics", "Meridian Freight"), ("Global Freight Ltd", "Atlas Cargo Group"),
        ("Global Freight", "Atlas Cargo"), ("global-freight-ltd.com", "atlas-cargo-group.invalid"),
        ("SAP-Prod-Finance-Service", "Oracle-ERP-Payroll-Admin"), ("FS01-Finance-Backups", "DEMO-FS-01-Finance-Archive"),
        ("JANE-LT01", "DEMO-LAPTOP-01"), ("BOB-LT02", "DEMO-LAPTOP-02"), ("PRIYA-LT07", "DEMO-LAPTOP-07"),
        ("ARUN-LT05", "DEMO-LAPTOP-05"), ("MEERA-LT06", "DEMO-LAPTOP-06"), ("TOM-LT07", "DEMO-LAPTOP-08"),
        ("LI-DEV08", "DEMO-DEV-01"), ("web01", "demo-web-01"), ("db01", "demo-db-01"), ("fs01", "demo-fs-01"),
        ("10.20.1.", "192.0.2."), ("10.10.0.", "203.0.113."), ("203.0.113.10", "198.51.100.15"),
        *firsts.items(), *lasts.items(),
    ]
    meta = {"seed": 0, "org_name": "Example Organisation", "org": org, "netbios": nb, "supplier": "Meridian Freight",
            "supplier_domain": "meridian-freight.invalid", "lookalike_supplier": "merldian-freight.invalid",
            "people_pool": [("Hannah", "Okafor"), ("Ravi", "Lindqvist")], "handoff": True}
    return m, meta


HANDOFF_BACKGROUND = {"dns": 760, "signins": 260, "blocked_threat_dns": 110}   # >= 1,000 events, ~85-90 % benign
SECURITY_DNS = [("update-check.pkg-mirror.invalid", "Malware"), ("secure-login.verify-account.invalid", "Phishing"),
                ("cdn.beacon-relay.invalid", "Command and Control"), ("miner.pool-stats.invalid", "Cryptomining")]


def make_handoff(fx: dict, org: str, rng: random.Random, laptops: list[dict], extra: list[dict]) -> dict:
    """The handoff workbook's scenarios that the storyline does not carry (see the module docstring). Returns counts."""
    analyst, other = f"analyst.demo@{org}", f"other.demo@{org}"
    ent, cs, umb = fx["entra"]["routes"], fx["crowdstrike"]["routes"], fx["umbrella"]["routes"]
    # PHISH-02: the clicker grants an application access 15 minutes after the click; a routine consent by someone who
    # never clicked is the negative case
    audits = _route(ent, "GET", r"^/v1.0/auditLogs/directoryAudits$")["body"]["value"]
    for i, (who, app, when) in enumerate([(analyst, "Invoice Viewer Pro", "2026-09-20T09:20:00Z"),
                                          (other, "Meeting Notes Sync", "2026-09-19T14:00:00Z")]):
        audits.append({"id": f"da-consent-{i + 1:03d}", "activityDateTime": when, "activityDisplayName": "Consent to application",
                       "category": "ApplicationManagement", "result": "success", "correlationId": f"corr-consent-{i + 1:03d}",
                       "initiatedBy": {"user": {"userPrincipalName": who}},
                       "targetResources": [{"id": f"sp-handoff-{i + 1:03d}", "displayName": app, "type": "ServicePrincipal"}]})
    # EDGE-01: Falcon closes a detection on the clicker's laptop as a false positive while Defender still reports it
    ents = _route(cs, "POST", r"^/alerts/entities/alerts/v2$")["body"]["resources"]
    src = next(a for a in ents if (a.get("device") or {}).get("hostname") == "DEMO-LAPTOP-01")
    contra = {**json.loads(json.dumps(src)), "composite_id": src["composite_id"] + "-fp", "status": "closed",
              "tags": ["false_positive"], "severity": 20, "display_name": "Low-confidence script activity (closed false positive)"}
    ents.append(contra)
    _route(cs, "GET", r"^/alerts/queries/alerts/v2$")["body"]["resources"].append(contra["composite_id"])
    # EDGE-01: a second person signs in from the same public address (a shared office / NAT egress): two people, not one
    signins = _route(ent, "GET", r"^/v1.0/auditLogs/signIns$")["body"]["value"]
    base = next(s for s in signins if s.get("ipAddress") == "198.51.100.15")
    signins.append({**json.loads(json.dumps(base)), "id": "si-shared-ip-001", "userPrincipalName": other,
                    "userId": "u-other-shared", "createdDateTime": "2026-09-20T08:40:00Z",
                    "deviceDetail": {"deviceId": "", "displayName": "", "isCompliant": True}})
    # EDGE-02: a stale device re-uses the laptop's host name and address two months earlier (DHCP, re-issued name)
    devs = _route(cs, "POST", r"^/devices/entities/devices/v2$")["body"]["resources"]
    laptop = next(d for d in devs if d.get("hostname") == "DEMO-LAPTOP-01")
    devs.append({**json.loads(json.dumps(laptop)), "device_id": "cs-aid-reuse-0001", "serial_number": "CZC9REUSE01",
                 "mac_address": "00-1A-2B-9F-9F-01", "first_seen": "2025-11-02T08:00:00Z", "last_seen": "2026-07-15T08:00:00Z"})
    _route(cs, "GET", r"^/devices/queries/devices-scroll/v1$")["body"]["resources"].append("cs-aid-reuse-0001")
    # background volume (workbook: >= 1,000 events, 80-95 % benign): browsing, sign-ins (some failed), and threat
    # categories the DNS layer blocked - suspicious but contained; times spread over the day plus 0-15 min ingest lag
    dns = _route(umb, "GET", r"^/reports/v2/activity/dns$")["body"]["data"]
    hosts = laptops or [{"hostname": "DEMO-LAPTOP-02", "ip": "192.0.2.22"}]

    def at(i: int) -> str:
        return f"2026-09-20T{6 + i % 13:02d}:{(i * 7) % 60:02d}:{(i * 13) % 60:02d}Z"

    def dns_row(i: int, dom: str, cat: str, kind: str, verdict: str) -> dict:
        h = hosts[i % len(hosts)]
        return {"timestamp": at(i), "domain": dom, "verdict": verdict, "internalip": h["ip"], "externalip": "198.51.100.44",
                "querytype": "A", "categories": [{"label": cat, "type": kind}],
                "identities": [{"label": h["hostname"], "type": {"type": "roaming"}}]}

    for i in range(HANDOFF_BACKGROUND["dns"]):
        dom, cat = BENIGN_DNS[(i * 5 + 3) % len(BENIGN_DNS)]
        dns.append(dns_row(i, dom, cat, "content", "allowed"))
    for i in range(HANDOFF_BACKGROUND["blocked_threat_dns"]):
        dom, cat = SECURITY_DNS[i % len(SECURITY_DNS)]
        dns.append(dns_row(i * 3 + 1, dom, cat, "security", "blocked"))
    people = [u["upn"] for u in extra] or [other]
    for i in range(HANDOFF_BACKGROUND["signins"]):
        failed = i % 17 == 0                                    # a mistyped password now and then: not a risk signal
        signins.append({"id": f"si-bg-{i:04d}", "createdDateTime": at(i * 2 + 1), "userPrincipalName": people[i % len(people)],
                        "userId": f"u-bg-{i % len(people):03d}", "appDisplayName": ["Office 365 Exchange Online", "Microsoft Teams",
                        "SharePoint Online"][i % 3], "ipAddress": f"192.0.2.{30 + i % 60}", "clientAppUsed": "Browser",
                        "status": {"errorCode": 50126 if failed else 0, "failureReason": "Invalid username or password" if failed else None},
                        "location": {"city": "Kolkata", "countryOrRegion": "IN"}, "riskLevelDuringSignIn": "none",
                        "riskState": "none", "conditionalAccessStatus": "success" if not failed else "notApplied",
                        "deviceDetail": {"deviceId": "", "displayName": "", "isCompliant": True}, "isInteractive": True,
                        "riskEventTypes_v2": []})
    # 1-3 % replayed records, delivered out of order
    dups = 0
    for rows in (signins, _route(umb, "GET", r"^/reports/v2/activity/dns$")["body"]["data"]):
        k = max(1, round(len(rows) * 0.02))
        rows += [json.loads(json.dumps(r)) for r in rng.sample(rows, k)]
        rng.shuffle(rows)
        dups += k
    return {"consents": 2, "contradicting_alerts": 1, "shared_ip_signins": 1, "reused_devices": 1, "replayed": dups,
            **{f"background_{k}": v for k, v in HANDOFF_BACKGROUND.items()}}


# ------------------------------------------------------------------------------------------------ helpers
def _rename_eml(raw: bytes, rx, table, rename_text) -> bytes:
    """Rename headers and text, including base64-encoded text parts (decoded, renamed, re-encoded)."""
    text = raw.decode("utf-8", errors="surrogateescape")

    def block(mt):
        body = mt.group(2)
        try:
            dec = base64.b64decode("".join(body.split()), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):              # not base64 text (binascii.Error is a ValueError)
            return mt.group(0)
        new = rename_text(dec, rx, table)
        if new == dec:
            return mt.group(0)
        enc = base64.b64encode(new.encode()).decode()
        width = max(len(x) for x in body.strip().splitlines()) or 76
        eol = "\r\n" if "\r\n" in body else "\n"
        return mt.group(1) + eol.join(enc[i:i + width] for i in range(0, len(enc), width)) + eol

    text = re.sub(r"(Content-Transfer-Encoding:\s*base64[^\n]*\n(?:[^\n]+\n)*?\r?\n)((?:[A-Za-z0-9+/=]+\r?\n)+)", block, text, flags=re.IGNORECASE)
    return rename_text(text, rx, table).encode("utf-8", errors="surrogateescape")


def _route(routes, method, path, params=None, body_contains=None):
    for r in routes:
        if r["method"] == method and r["path"] == path and r.get("params") == params and r.get("body_contains") == body_contains:
            return r
    raise KeyError((method, path, params, body_contains))


def _insert_before(routes, anchor, new):
    i = routes.index(anchor)
    routes[i:i] = new


UNICODE_FIRST = ["José", "Zoë", "Łukasz", "Søren", "Ana-María", "François", "Đặng", "李伟", "Μαρία", "Ömer", "Siobhán", "Ngozi"]
BENIGN_DNS = [("login.microsoftonline.com", "SaaS and B2B"), ("outlook.office365.com", "SaaS and B2B"),
              ("github.com", "Software/Technology"), ("zoom.us", "Online Meetings"), ("slack.com", "Chat"),
              ("windowsupdate.com", "Software Updates"), ("salesforce.com", "SaaS and B2B"), ("bbc.co.uk", "News")]
NOISE_ALERTS = [("Suspicious file dropped by browser", "Low", "Execution"),
                ("Unwanted software detected", "Informational", "Malware"),
                ("Suspicious scheduled task created", "Low", "Persistence"),
                ("Possible credential dumping tool blocked", "Medium", "CredentialAccess")]


def make_messy(fx: dict, extra: list[dict], laptops: list[dict], rng: random.Random, seed: int, org: str, nb: str,
               scale: float) -> dict:
    """Real-tenant disorder and volume on the generated population (see the module docstring). Returns counts."""
    stats = {"renamed": 0, "unicode": 0, "leavers": 0, "reimaged": 0, "stale": 0, "signins": 0, "dns_rows": 0,
             "noise_alerts": 0, "extra_findings": 0}
    ent = fx["entra"]["routes"]
    users = _route(ent, "GET", r"^/v1.0/users$")["body"]["value"]
    by_id = {u["id"]: u for u in users}
    for u in extra:
        rec = by_id[u["id"]]
        r = rng.random()
        if r < 0.15:                                          # accented / non-Latin display names
            rec["displayName"] = f"{rng.choice(UNICODE_FIRST)} {u['name'].split()[-1]}"
            stats["unicode"] += 1
        elif r < 0.25:                                        # renamed: new UPN, the old one kept as an alias
            old = rec["userPrincipalName"]
            new = f"{u['sam'].split('.')[0]}.{rng.choice(['okoro', 'lindgren', 'mbeki', 'castell'])}{stats['renamed']}@{org}"   # UPNs are unique
            rec.update(userPrincipalName=new, mail=new, proxyAddresses=[f"SMTP:{new}", f"smtp:{old}"])
            u["renamed_from"] = old
            stats["renamed"] += 1
        if rng.random() < 0.2:
            rec.pop("department", None)
        if rng.random() < 0.1:
            rec["jobTitle"] = None
        if rng.random() < 0.05:                               # left the company, device still reporting
            rec["accountEnabled"] = False
            stats["leavers"] += 1

    cs = fx["crowdstrike"]["routes"]
    cs_ids = _route(cs, "GET", r"^/devices/queries/devices-scroll/v1$")["body"]["resources"]
    cs_devs = _route(cs, "POST", r"^/devices/entities/devices/v2$")["body"]["resources"]
    mde = fx["defender_endpoint"]["routes"]
    md_all = _route(mde, "GET", r"^/api/machines$")["body"]["value"]
    for d in [d for d in cs_devs if d["device_id"].startswith(f"cs-x{seed}-")]:
        if rng.random() < 0.2:
            d["serial_number"] = None
        if rng.random() < 0.15:
            d.pop("local_ip", None)
        d["_unknown_vendor_field"] = {"ring": rng.choice(["pilot", "broad"])}
        if rng.random() < 0.1:                                # re-imaged: a second sensor id, same box, older
            twin = dict(d, device_id=d["device_id"] + "-old", last_seen="2026-06-17T08:00:00Z", agent_version="7.10.17706.0")
            cs_devs.append(twin)
            cs_ids.append(twin["device_id"])
            stats["reimaged"] += 1
    for m in [m for m in md_all if str(m.get("id", "")).startswith(f"mde-x{seed}-")]:
        if rng.random() < 0.3:
            m["computerDnsName"] = m["computerDnsName"].upper()
        if rng.random() < 0.2:
            m.pop("lastIpAddress", None)
        if rng.random() < 0.1:
            m["osVersion"] = None
    n_stale = max(1, int(len(laptops) * 0.08))
    for i in range(n_stale):                                  # machines nobody retired: last seen months ago
        did = f"cs-x{seed}-stale{i:03d}"
        cs_ids.append(did)
        cs_devs.append({"device_id": did, "hostname": f"{nb}-OLD-{i:03d}", "local_ip": None, "external_ip": None,
                        "serial_number": f"OLD{seed}{i:04d}", "os_version": "Windows 10 Enterprise", "platform_name": "Windows",
                        "agent_version": "6.45.15802.0", "status": "normal", "last_seen": "2026-03-01T06:00:00Z", "tags": []})
        stats["stale"] += 1

    sn = fx["servicenow"]["routes"]
    for ci in _route(sn, "GET", r"^/api/now/table/cmdb_ci_computer$")["body"]["result"]:
        ci["u_cost_centre"] = {"value": f"CC{rng.randint(1000, 9999)}", "display_value": f"CC{rng.randint(1000, 9999)}"}
        ci["u_patch_window"] = {"value": rng.choice(["sat-02", "sun-04", ""]), "display_value": ""}
        if rng.random() < 0.15:
            ci.pop("business_criticality", None)
        if rng.random() < 0.2 and "environment" in ci:
            ci["environment"] = {**ci["environment"], "display_value": ci["environment"]["display_value"] + " "}

    # ---------------- volume
    per_user = max(2, int(4 * max(1.0, scale ** 0.5)))
    signins = _route(ent, "GET", r"^/v1.0/auditLogs/signIns$")["body"]["value"]
    tmpl = dict(signins[0])
    k = 0
    for u in extra:
        rec = by_id[u["id"]]
        for j in range(per_user):
            k += 1
            signins.append(dict(tmpl, id=f"si-x{seed}-{k:06d}", userPrincipalName=rec["userPrincipalName"], userId=u["id"],
                                createdDateTime=f"2026-09-{19 + j % 2}T{(7 + j) % 24:02d}:{k % 60:02d}:{(k * 7) % 60:02d}Z",
                                ipAddress=f"198.51.100.{k % 200 + 20}",
                                riskLevelDuringSignIn="medium" if rng.random() < 0.03 else "none",
                                deviceDetail={"deviceId": None, "displayName": None, "isCompliant": None},
                                location={"city": rng.choice(["Pune", "London", "Dublin", None]), "countryOrRegion": None}))
    stats["signins"] = k
    dns = _route(fx["umbrella"]["routes"], "GET", r"^/reports/v2/activity/dns$")["body"]["data"]
    per_host = max(5, int(12 * max(1.0, scale ** 0.5)))
    for i, h in enumerate(laptops):
        for j in range(per_host):
            dom, cat = BENIGN_DNS[(i + j) % len(BENIGN_DNS)]
            ts = f"2026-09-20T{(j % 14) + 6:02d}:{(i + j) % 60:02d}:{(i * 3 + j) % 60:02d}Z"
            dns.append({"timestamp": ts if j % 2 else int(datetime.fromisoformat(ts).timestamp() * 1000),
                        "domain": dom, "verdict": "allowed", "internalip": h["ip"], "externalip": "198.51.100.44",
                        "querytype": "A", "categories": [{"label": cat, "type": "content"}],
                        "identities": [{"label": h["hostname"], "type": {"type": "roaming"}}]})
            stats["dns_rows"] += 1
    alerts = _route(mde, "GET", r"^/api/alerts$")["body"]["value"]
    for i, h in enumerate(laptops):
        if h["mde"] and rng.random() < 0.15:
            title, sev, cat = rng.choice(NOISE_ALERTS)
            alerts.append({"id": f"da-x{seed}-{i:04d}", "title": title, "severity": sev, "category": cat, "status": "New",
                           "machineId": h["mde"], "computerDnsName": h["fqdn"],
                           "alertCreationTime": f"2026-09-{18 + i % 3}T{(i * 5) % 24:02d}:{i % 60:02d}:00Z",
                           "lastUpdateTime": f"2026-09-{18 + i % 3}T{(i * 5) % 24:02d}:{i % 60:02d}:30Z",
                           "mitreTechniques": [], "detectionSource": "WindowsDefenderAv", "evidence": [],
                           "relatedUser": {"userName": h["user"]["sam"], "domainName": nb}})
            stats["noise_alerts"] += 1
    md_vulns = _route(mde, "GET", r"^/api/vulnerabilities/machinesVulnerabilities$")["body"]["value"]
    for h in laptops:
        if h["mde"] and h["vulnerable"] and rng.random() < 0.5:   # a CVE no intelligence feed in the estate knows
            md_vulns.append({"id": f"{h['mde']}_CVE-2024-21338", "machineId": h["mde"], "cveId": "CVE-2024-21338",
                             "productName": "Microsoft Windows", "productVersion": "11", "severity": "High",
                             "fixingKbId": None})
            stats["extra_findings"] += 1
    return stats


# ------------------------------------------------------------------------------------------------ main
def main(out: str, seed: int = 7, scale: float = 1.0, messy: bool = False, handoff: bool = False,
         amc: bool = False) -> Path:
    rng = random.Random(seed * 7919)
    ren = _load("rename_estate")
    bf = _load("build_fixtures")
    tmp = Path(tempfile.mkdtemp())
    bf.OUT = tmp                                               # regenerate the built-in fixtures, then transform them
    sys.path.insert(0, str(SCRIPTS))
    fb = _load("fixture_builders")
    for b in [bf.crowdstrike, *fb.BUILDERS]:
        b()
    mapping, meta = handoff_mapping() if handoff else mapping_for(seed, amc=amc)
    messy = messy or handoff
    rx, table = ren.build_pattern(mapping)
    org, nb = meta["org"], meta["netbios"]
    dst = Path(out)
    shutil.rmtree(dst, ignore_errors=True)
    (dst / "fixtures").mkdir(parents=True)
    (dst / "corpus").mkdir(parents=True)
    fx = {f.stem: ren._walk(json.loads(f.read_text(encoding="utf-8")), rx, table) for f in tmp.glob("*.json")}

    # threat-intel URL lookups are keyed by the URL's base64url id: re-key the phishing URL route for the new URL
    new_url = "https://login." + next(v for k, v in mapping if k == "micros0ft-helpdesk.com")
    for r in fx["threat_intel"]["routes"]:
        if r["path"].startswith(r"^/vt/api/v3/urls/") and r["path"] != r"^/vt/":
            r["path"] = r"^/vt/api/v3/urls/" + base64.urlsafe_b64encode(new_url[:24].encode()).decode()

    # ---------------- volumes: extra staff and laptops
    n_users = max(3, int(rng.randint(6, 14) * scale))
    pool_first = [f for f in (AMC_FIRST if amc else FIRST)
                  if f.lower() not in {v for k, v in mapping if k.islower() and k.isalpha()}]
    pool_last = list(AMC_LAST if amc else LAST)
    depts = AMC_DEPTS if amc else DEPTS
    rng.shuffle(pool_first)
    rng.shuffle(pool_last)
    extra = []
    for i in range(n_users):
        fn, ln = pool_first[i % len(pool_first)], pool_last[(i * 3 + 1) % len(pool_last)]
        dept, title = depts[rng.randrange(len(depts))]
        sam = f"{fn.lower()}.{ln.lower()}{'' if i < len(pool_first) else i}"
        extra.append({"id": f"u-x{seed}-{i:03d}", "sam": sam, "upn": f"{sam}@{org}", "name": f"{fn} {ln}", "dept": dept, "title": title})
    users_route = _route(fx["entra"]["routes"], "GET", r"^/v1.0/users$")
    for u in extra:
        users_route["body"]["value"].append({"id": u["id"], "userPrincipalName": u["upn"], "mail": u["upn"], "displayName": u["name"],
                                             "department": u["dept"], "jobTitle": u["title"], "accountEnabled": True,
                                             "onPremisesSamAccountName": u["sam"], "createdDateTime": "2023-03-01T00:00:00Z"})
        fx["entra"]["routes"] += [
            {"method": "GET", "path": rf"^/v1.0/users/{u['upn']}$", "status": 200, "body": users_route["body"]["value"][-1]},
            {"method": "GET", "path": rf"^/v1.0/users/{u['upn']}/transitiveMemberOf$", "status": 200,
             "body": {"value": [{"@odata.type": "#microsoft.graph.group", "displayName": f"{u['dept']} Team"}]}},
            {"method": "GET", "path": rf"^/v1.0/users/{u['upn']}/authentication/methods$", "status": 200, "body": {"value": [
                {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod"},
                {"@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"}]}},
            {"method": "GET", "path": rf"^/v1.0/users/{u['upn']}/mailFolders/inbox/messageRules$", "status": 200, "body": {"value": []}}]

    laptops = []
    net = next(v for k, v in mapping if k == "10.20.1.")
    for i, u in enumerate(extra[: max(2, int(len(extra) * 0.8))]):
        n = 800 + i * 7 + seed
        name = [f"{nb}-NB-{n:04d}", f"{u['sam'].split('.')[0].upper()}-{nb}-L{n % 100:02d}", f"LT{n:05d}-{nb}"][seed % 3]
        edr = rng.choice(["cs", "mde", "both", "both", "none"])
        _, a8, b8, _ = net.split(".")                      # 150 hosts per /24, then the next subnet (large estates)
        ip = f"10.{a8}.{(int(b8) + i // 150) % 256}.{100 + i % 150}"
        laptops.append({"user": u, "hostname": name, "fqdn": f"{name.lower()}.{org}", "ip": ip,
                        "cs": f"cs-x{seed}-{i:03d}" if edr in {"cs", "both"} else None,
                        "mde": f"mde-x{seed}-{i:03d}" if edr in {"mde", "both"} else None, "serial": f"PF{rng.randrange(16**6):06X}",
                        "vulnerable": rng.random() < 0.6, "in_cmdb": rng.random() < 0.7})
    cs, mde = fx["crowdstrike"]["routes"], fx["defender_endpoint"]["routes"]
    cs_ids = _route(cs, "GET", r"^/devices/queries/devices-scroll/v1$")
    cs_devs = _route(cs, "POST", r"^/devices/entities/devices/v2$")
    cs_star = _route(cs, "GET", r"^/devices/queries/devices/v1$", {"filter": "*"})
    cs_vulns = _route(cs, "GET", r"^/spotlight/combined/vulnerabilities/v1$")
    tmpl_vuln = next(v for v in cs_vulns["body"]["resources"] if v["cve"]["id"] == "CVE-2024-21412")
    md_all = _route(mde, "GET", r"^/api/machines$")
    md_star = _route(mde, "GET", r"^/api/machines$", {"$filter": "*"})
    md_vulns = _route(mde, "GET", r"^/api/vulnerabilities/machinesVulnerabilities$")
    md_users = next(r for r in mde if r["path"] == r"^/api/users/[^/]+/machines$")
    for h in laptops:
        if h["cs"]:
            cs_ids["body"]["resources"].append(h["cs"])
            cs_devs["body"]["resources"].append({"device_id": h["cs"], "hostname": h["hostname"], "local_ip": h["ip"],
                                                 "external_ip": "198.51.100.44", "mac_address": None, "serial_number": h["serial"],
                                                 "os_version": "Windows 11 Enterprise", "platform_name": "Windows",
                                                 "agent_version": "7.18.18209.0", "status": "normal", "last_seen": "2026-09-20T10:00:00Z",
                                                 "tags": []})
            _insert_before(cs, cs_star, [{"method": "GET", "path": r"^/devices/queries/devices/v1$", "status": 200,
                                          "params": {"filter": f"hostname:'{h['hostname']}'"},
                                          "body": {"resources": [h["cs"]], "meta": {}}}])
            if h["vulnerable"]:
                v = copy.deepcopy(tmpl_vuln)
                v.update({"id": f"{h['cs']}_CVE-2024-21412", "aid": h["cs"]})
                v["host_info"] = {"hostname": h["hostname"], "local_ip": h["ip"], "os_version": "Windows 11 Enterprise"}
                cs_vulns["body"]["resources"].append(v)
        if h["mde"]:
            m = {"id": h["mde"], "computerDnsName": h["fqdn"], "aadDeviceId": None, "lastIpAddress": h["ip"], "osPlatform": "Windows",
                 "osVersion": "Windows 11 Enterprise", "riskScore": "Low", "exposureLevel": "Medium", "healthStatus": "Active",
                 "onboardingStatus": "Onboarded", "lastSeen": "2026-09-20T10:00:00Z", "machineTags": []}
            md_all["body"]["value"].append(m)
            _insert_before(mde, md_star, [
                {"method": "GET", "path": r"^/api/machines$", "status": 200, "params": {"$filter": f"computerDnsName eq '{h['fqdn']}'"},
                 "body": {"value": [m]}},
                {"method": "GET", "path": r"^/api/machines$", "status": 200,
                 "params": {"$filter": f"startswith(computerDnsName,'{h['hostname'].lower()}')"}, "body": {"value": [m]}}])
            _insert_before(mde, md_users, [{"method": "GET", "path": rf"^/api/users/{h['user']['sam']}/machines$", "status": 200,
                                            "body": {"value": [m]}}])
            if h["vulnerable"]:
                md_vulns["body"]["value"].append({"id": f"{h['mde']}_CVE-2024-21412", "machineId": h["mde"], "cveId": "CVE-2024-21412",
                                                  "productName": "Microsoft Windows", "productVersion": "11", "severity": "High",
                                                  "fixingKbId": "KB5034765"})
    sn = fx["servicenow"]["routes"]
    sn_all = _route(sn, "GET", r"^/api/now/table/cmdb_ci_computer$")
    sn_star = _route(sn, "GET", r"^/api/now/table/cmdb_ci_computer$", {"sysparm_query": "~^name="})

    def snf(value, display=None):          # sysparm_display_value=all: {"value", "display_value"} per field
        return {"value": value, "display_value": value if display is None else display}

    for h in laptops:
        if h["in_cmdb"]:
            ci = {"sys_id": snf(f"ci-{h['hostname'].lower()}"), "name": snf(h["hostname"]), "fqdn": snf(h["fqdn"]),
                  "ip_address": snf(h["ip"]), "os": snf("Windows 11 Enterprise"), "serial_number": snf(h["serial"]),
                  "owned_by": snf(f"usr-{h['user']['sam']}", h["user"]["name"]),
                  "support_group": snf("grp-end-user-computing", "End User Computing"),
                  "environment": snf("corporate", "Corporate"), "business_criticality": snf("3", "3 - less critical"),
                  "location": snf("loc-hq", "HQ"), "sys_updated_on": snf("2026-09-20 02:00:00", "2026-09-20 07:30:00")}
            sn_all["body"]["result"].append(ci)
            _insert_before(sn, sn_star, [{"method": "GET", "path": r"^/api/now/table/cmdb_ci_computer$", "status": 200,
                                          "params": {"sysparm_query": f"name={h['hostname']}"}, "body": {"result": [ci]}}])

    # ---------------- a bigger phishing campaign
    o365 = fx["defender_office365"]["routes"]
    senders = _route(o365, "POST", r"^/v1.0/security/runHuntingQuery$", None, "let senders")
    base_ev = senders["body"]["results"][0]
    extra_rcpt = rng.sample(extra, k=rng.randint(2, max(3, (2 * len(extra)) // 3)))
    new_events = [dict(base_ev, RecipientEmailAddress=u["upn"], Timestamp=f"2026-09-20T09:02:{30 + i:02d}Z")
                  for i, u in enumerate(extra_rcpt)]
    nmid = base_ev["NetworkMessageId"]
    for r in o365:
        bc = r.get("body_contains")
        if r["path"].endswith("runHuntingQuery$") and (bc == "let senders" or bc == nmid or bc == base_ev["InternetMessageId"]):
            r["body"]["results"] = r["body"]["results"][: len(r["body"]["results"])] + new_events

    # ---------------- more shadow IT
    umb = fx["umbrella"]["routes"]
    umb_all = _route(umb, "GET", r"^/reports/v2/activity/dns$")
    umb_ip_star = _route(umb, "GET", r"^/reports/v2/activity/dns$", {"ip": "*"})
    for i, h in enumerate(laptops):
        rows = []
        for dom_, cats in rng.sample(SHADOW, k=rng.randint(0, 2)):
            for j in range(rng.randint(1, 3)):
                rows.append({"timestamp": f"2026-09-20T{10 + i % 8:02d}:{(7 * j + i) % 60:02d}:00Z", "domain": dom_,
                             "verdict": "allowed" if rng.random() < 0.8 else "blocked", "internalip": h["ip"],
                             "externalip": "198.51.100.44", "querytype": "A", "categories": cats,
                             "identities": [{"label": h["hostname"], "type": {"type": "roaming"}},
                                            {"label": h["user"]["upn"], "type": {"type": "directory_user"}}]})
        umb_all["body"]["data"] += rows
        _insert_before(umb, umb_ip_star, [{"method": "GET", "path": r"^/reports/v2/activity/dns$", "status": 200,
                                           "params": {"ip": h["ip"]}, "body": {"data": rows}}])

    messy_stats = make_messy(fx, extra, laptops, rng, seed, org, nb, scale) if messy else None
    handoff_stats = make_handoff(fx, org, rng, laptops, extra) if handoff else None

    for name, doc in fx.items():
        (dst / "fixtures" / f"{name}.json").write_text(json.dumps(doc, indent=1), encoding="utf-8")

    # ---------------- tenant settings for the connectors
    sys.path.insert(0, str(ROOT))
    from soc_platform.connectors.registry import discover

    settings = {n: {k: ren.rename_text(v, rx, table) if isinstance(v, str) else v for k, v in m_.fake_settings.items()}
                for n, m_ in discover().items() if m_.fake_settings}
    (dst / "fixtures" / "settings.json").write_text(json.dumps(settings, indent=1), encoding="utf-8")

    # ---------------- corpus (renamed, plus seed-specific benign and bulk mail)
    labels = json.loads((ROOT / "artifacts/phishing/corpus/labels.json").read_text())
    labels.pop("quishing_qr", None)                          # its URL lives in QR pixels, which text renaming cannot change
    for f in (ROOT / "artifacts/phishing/corpus").glob("*.eml"):
        if f.stem in labels:
            (dst / "corpus" / f.name).write_bytes(_rename_eml(f.read_bytes(), rx, table, ren.rename_text))
    ec = _load("build_email_corpus")
    ec.ORG = org
    extra_mail = [
        ("safe", f"it-announcements@{org}", f"{meta['org_name']} IT", "Planned maintenance: VPN gateway upgrade on Saturday",
         "The VPN gateway will be upgraded on Saturday 22:00-23:00. No action is needed.", "spf=pass dkim=pass dmarc=pass", f"mail.{org}", "10.0.0.30"),
        ("safe", "no-reply@calendar.example", "Calendar", "Invitation: Quarterly planning review",
         "You have been invited to the quarterly planning review on Thursday at 10:00.", "spf=pass dkim=pass dmarc=pass", "mta.calendar.example", "198.51.100.61"),
        ("spam", "hello@growth-webinars.example", "Growth Webinars", "Last chance: free webinar on scaling your team",
         "Register today for our free webinar. Limited seats. Unsubscribe any time.", "spf=pass dkim=pass dmarc=pass", "mta.growth-webinars.example", "198.51.100.88"),
        ("spam", "promo@office-supplies-deals.example", "Office Supplies Deals", "Big savings on printer paper this month",
         "Save big on office supplies this month only. Unsubscribe from promotional mail here.", "spf=pass dkim=pass dmarc=pass", "mta.office-supplies-deals.example", "198.51.100.93"),
    ]
    for i, (label, frm, disp, subj, body, auth, relay, ip) in enumerate(rng.sample(extra_mail, k=rng.randint(2, 4))):
        m = ec._base(label, frm, disp, extra[i % len(extra)]["upn"], subj, auth=auth, relay=relay, ip=ip, minutes=30 + i)
        m.set_content(body)
        stem = f"extra_{label}_{i}"
        (dst / "corpus" / f"{stem}.eml").write_bytes(ec.stable_bytes(m, f"{seed}|{stem}"))
        labels[stem] = label
    (dst / "corpus" / "labels.json").write_text(json.dumps(labels, indent=1), encoding="utf-8")

    sup = (ROOT / "config" / "suppliers.yaml").read_text(encoding="utf-8")
    (dst / "suppliers.yaml").write_text(ren.rename_text(sup, rx, table), encoding="utf-8")
    focus = ren.rename_text("jane.doe@acme-demo.com", rx, table)
    uploads = [f"{s}.eml" for s in labels if s not in {"cred_phish_lookalike", "html_attachment_phish", "iso_dropper",
                                                        "malspam_macro", "legit_github", "legit_internal"}]
    estate = {**meta, "fixtures_dir": str(dst / "fixtures"), "corpus_dir": str(dst / "corpus"),
              "suppliers_file": str(dst / "suppliers.yaml"), "focus_upn": focus, "campaign_cve": "CVE-2021-44228",
              "phish_subject_token": "password expires", "uploads": sorted(uploads), "lead": f"soc.lead@{org}",
              "extra_users": len(extra), "extra_laptops": len(laptops), "extra_recipients": len(extra_rcpt),
              "laptops_without_edr": sum(1 for h in laptops if not h["cs"] and not h["mde"]),
              # the ones a tool still lists (the CMDB): a device no tool lists cannot be found missing anything
              "listed_laptops_without_edr": sum(1 for h in laptops if not h["cs"] and not h["mde"] and h["in_cmdb"]),
              "messy": messy_stats, "handoff": handoff_stats,
              "original_tokens": ["jane", "acme", "krishna", "micros0ft", "web01", "sap-prod", "185.220.101.4"]}
    if handoff:
        estate["lead"] = f"soc.lead@{org}"
    (dst / "estate.json").write_text(json.dumps(estate, indent=1), encoding="utf-8")
    shutil.rmtree(tmp, ignore_errors=True)
    return dst


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--messy", action="store_true", help="add real-tenant disorder and event volume")
    ap.add_argument("--handoff", action="store_true", help="the data handoff workbook's estate (naming, addresses, scenarios)")
    ap.add_argument("--amc", action="store_true", help="an Indian asset manager (fund house names, departments, servers, partners)")
    a = ap.parse_args()
    print(main(a.out, a.seed, a.scale, a.messy, a.handoff, a.amc))
