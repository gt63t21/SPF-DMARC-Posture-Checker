"""DMARC record discovery and parsing (RFC 7489)."""

import re
from dataclasses import dataclass, field

from .findings import Finding
from .lookup import LookupFailed

POLICIES = ("none", "quarantine", "reject")


@dataclass
class DmarcResult:
    status: str = "absent"  # "valid", "absent", "invalid" or "unknown" (DNS failed)
    policy: str = "absent"  # the policy that applies: none, quarantine, reject or absent
    record: str | None = None
    found_at: str | None = None
    inherited: bool = False
    pct: int = 100
    tags: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


def select_records(txts: list[str]) -> list[str]:
    return [t for t in txts if re.match(r"v[ \t]*=[ \t]*DMARC1[ \t]*(;|$)", t)]


def parse(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if not part.strip():
            continue
        name, equals, value = part.partition("=")
        name = name.strip().lower()
        if not equals or not name:
            raise ValueError(f'"{part.strip()}" is not a tag=value pair')
        if name in tags:
            raise ValueError(f'tag "{name}" appears more than once')
        tags[name] = value.strip()
    return tags


def _candidates(domain: str) -> list[str]:
    """The domain, then each parent down to two labels.

    RFC 7489 checks the domain and then its organizational domain, which needs the
    Public Suffix List. Walking up reaches the same record in ordinary cases.
    """
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(max(1, len(labels) - 1))]


def check(domain: str, source) -> DmarcResult:
    result = DmarcResult()
    records: list[str] = []
    for candidate in _candidates(domain):
        try:
            records = select_records(source.txt(f"_dmarc.{candidate}"))
        except LookupFailed as exc:
            result.status = "unknown"
            result.policy = "unknown"
            result.findings.append(Finding("high", str(exc), "Try again, or use another resolver."))
            return result
        if records:
            result.found_at = f"_dmarc.{candidate}"
            result.inherited = candidate != domain
            break

    if not records:
        result.findings.append(
            Finding(
                "high",
                "No DMARC record: receivers get no instruction to block forged mail.",
                f'Start with a TXT record at _dmarc.{domain}: "v=DMARC1; p=none; '
                f'rua=mailto:dmarc@{domain}", then tighten it once reports look right.',
            )
        )
        return result
    if len(records) > 1:
        result.status = "invalid"
        result.record = " | ".join(records)
        result.findings.append(
            Finding(
                "high",
                f"{len(records)} DMARC records at {result.found_at}: receivers ignore all of them.",
                "Keep exactly one.",
            )
        )
        return result

    result.record = records[0]
    try:
        result.tags = parse(result.record)
    except ValueError as exc:
        result.status = "invalid"
        result.findings.append(
            Finding("high", f"DMARC syntax error: {exc}.", "Correct the record.")
        )
        return result

    _apply_policy(result)
    return result


def _apply_policy(result: DmarcResult) -> None:
    tags = result.tags
    policy_tag = "sp" if result.inherited and "sp" in tags else "p"
    policy = tags.get(policy_tag, "").lower()
    has_reports = "mailto:" in tags.get("rua", "").lower()

    if tags.get("p", "").lower() not in POLICIES or policy not in POLICIES:
        # RFC 7489 section 6.6.3: treat as p=none if there is a usable rua, else ignore.
        result.status = "invalid"
        result.policy = "none" if has_reports else "absent"
        effect = "treat it as p=none" if has_reports else "ignore the record"
        result.findings.append(
            Finding(
                "high",
                f"DMARC has a missing or invalid p/sp policy, so receivers {effect}.",
                "Set p= to none, quarantine or reject.",
            )
        )
        return

    result.status, result.policy = "valid", policy
    if policy == "none":
        result.findings.append(
            Finding(
                "high",
                f"DMARC policy is {policy_tag}=none: forged mail is reported but not blocked.",
                "Review the reports, then move to quarantine and on to reject.",
            )
        )
    elif policy == "quarantine":
        result.findings.append(
            Finding(
                "low",
                "DMARC policy is quarantine: forged mail goes to spam instead of being refused.",
                "Move to p=reject when all your legitimate mail passes.",
            )
        )

    pct = tags.get("pct", "100")
    if re.fullmatch(r"[0-9]{1,3}", pct) and int(pct) <= 100:
        result.pct = int(pct)
        if result.pct < 100 and policy != "none":
            result.findings.append(
                Finding(
                    "medium",
                    f"pct={result.pct}: the policy covers only {result.pct}% of failing mail.",
                    "Raise pct to 100, or remove the tag.",
                )
            )
    else:
        result.findings.append(
            Finding("low", f'pct="{pct}" is not a number from 0 to 100.', "Remove the tag.")
        )

    if (
        not result.inherited
        and policy != "none"
        and tags.get("sp", policy).lower() not in ("quarantine", "reject")
    ):
        result.findings.append(
            Finding(
                "medium",
                "The sp tag leaves subdomains without enforcement, so they can still be forged.",
                "Set sp to match p, or remove it.",
            )
        )
    if not has_reports:
        result.findings.append(
            Finding(
                "low",
                "No rua address: you receive no reports about who sends as this domain.",
                "Add rua=mailto: with an address you read.",
            )
        )
