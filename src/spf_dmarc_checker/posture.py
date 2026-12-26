"""Combines the SPF and DMARC results into one verdict."""

import re
from dataclasses import asdict, dataclass

from . import dmarc, spf
from .lookup import Cached

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")


@dataclass
class Report:
    domain: str
    verdict: str  # "PROTECTED", "PARTIAL", "EXPOSED" or "UNKNOWN"
    reason: str
    spf: spf.SpfResult
    dmarc: dmarc.DmarcResult

    @property
    def findings(self):
        found = self.spf.findings + self.dmarc.findings
        return sorted(found, key=lambda f: SEVERITY_ORDER[f.severity])

    def to_dict(self) -> dict:
        data = asdict(self)
        data["spf"]["vendors"] = self.spf.vendors
        data["spf"]["unrecognized"] = self.spf.unrecognized
        return data


def normalize(domain: str) -> str:
    text = domain.strip().rstrip(".").lower()
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        text = ""
    labels = text.split(".")
    if len(text) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError(f"{domain!r} is not a domain name (expected something like example.com)")
    return text


def _verdict(s: spf.SpfResult, d: dmarc.DmarcResult) -> tuple[str, str]:
    if d.status == "unknown":
        return "UNKNOWN", "the DMARC lookup failed"
    if d.policy not in ("quarantine", "reject"):
        return "EXPOSED", "DMARC does not tell receivers to block forged mail"
    if s.status == "valid" and s.all_result == "pass":
        # A forger passes SPF with an aligned domain, and so passes DMARC too.
        return "EXPOSED", "SPF approves every sender, which also defeats DMARC"
    if s.status == "unknown":
        return "UNKNOWN", "an SPF lookup failed"
    gaps = []
    if d.policy == "quarantine":
        gaps.append("DMARC is quarantine, not reject" + (" (test mode)" if d.testing else ""))
    if d.pct < 100:
        gaps.append(f"older receivers may apply DMARC to only {d.pct}% of failing mail")
    if not d.subdomains_enforced:
        gaps.append("subdomains are not enforced")
    if s.status != "valid":
        gaps.append(f"SPF is {s.status}")
    elif s.all_result == "neutral":
        gaps.append("SPF is neutral about unlisted senders")
    if gaps:
        return "PARTIAL", "; ".join(gaps)
    return "PROTECTED", "DMARC rejects forged mail and SPF is valid"


def check_domain(domain: str, source) -> Report:
    source = Cached(source)
    spf_result = spf.check(domain, source)
    dmarc_result = dmarc.check(domain, source, exists=domain not in source.missing)
    verdict, reason = _verdict(spf_result, dmarc_result)
    if domain in source.missing and dmarc_result.status == "absent":
        verdict, reason = "UNKNOWN", "this domain does not exist in DNS; check the spelling"
        spf_result.findings.clear()
        dmarc_result.findings.clear()
    return Report(domain, verdict, reason, spf_result, dmarc_result)
