"""DMARC record discovery and parsing (RFC 9989, which replaced RFC 7489 in May 2026)."""

import re
from dataclasses import dataclass, field

from .findings import Finding
from .lookup import LookupFailed

POLICIES = ("none", "quarantine", "reject")
ONE_LEVEL_DOWN = {"reject": "quarantine", "quarantine": "none", "none": "none"}
REMOVED_TAGS = ("rf", "ri")  # pct was removed too, but is handled separately
MAX_QUERIES = 8  # RFC 9989 DNS Tree Walk


@dataclass
class DmarcResult:
    status: str = "absent"  # "valid", "absent", "invalid" or "unknown" (DNS failed)
    policy: str = "absent"  # what receivers are asked to do, after t=y is applied
    record: str | None = None
    found_at: str | None = None
    organizational_domain: str | None = None
    inherited: bool = False
    testing: bool = False
    pct: int = 100  # removed by RFC 9989, but older receivers may still apply it
    subdomains_enforced: bool = True
    tags: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


@dataclass
class _Found:
    domain: str
    record: str
    tags: dict[str, str]


def select_records(txts: list[str]) -> list[str]:
    return [t for t in txts if re.match(r"v[ \t]*=[ \t]*DMARC1[ \t]*(;|$)", t)]


def parse(record: str) -> tuple[dict[str, str], list[str]]:
    """Returns the tags, and any parts that are not tag=value and so are ignored."""
    tags: dict[str, str] = {}
    ignored = []
    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        name, equals, value = (piece.strip() for piece in part.partition("="))
        name = name.lower()
        if not equals or not name:
            ignored.append(part)
        elif name in tags:
            # The tag=value syntax comes from DKIM, where a repeated tag voids the list.
            raise ValueError(f'tag "{name}" appears more than once')
        else:
            tags[name] = value
    return tags, ignored


def walk_names(domain: str) -> list[str]:
    """Names to query, in order. Long names skip ahead so there are never more than 8."""
    labels = domain.split(".")
    parents = labels[1:] if len(labels) <= MAX_QUERIES else labels[-(MAX_QUERIES - 1) :]
    return [domain] + [".".join(parents[i:]) for i in range(len(parents))]


def _tree_walk(domain: str, source, result: DmarcResult) -> list[_Found]:
    found: list[_Found] = []
    for name in walk_names(domain):
        try:
            records = select_records(source.txt(f"_dmarc.{name}"))
        except LookupFailed:
            if found and found[0].domain == domain:
                break  # The domain's own record applies whatever is above it.
            raise
        if len(records) > 1:
            result.findings.append(
                Finding(
                    "high",
                    f"{len(records)} DMARC records at _dmarc.{name}: receivers ignore all of them.",
                    "Keep exactly one.",
                )
            )
            continue
        if not records:
            continue
        try:
            tags, _ = parse(records[0])
        except ValueError as exc:
            result.findings.append(
                Finding(
                    "high",
                    f"DMARC syntax error at _dmarc.{name}: {exc}. Receivers may ignore the record.",
                    "Correct the record.",
                )
            )
            continue
        found.append(_Found(name, records[0], tags))
        if tags.get("psd", "").lower() in ("y", "n"):
            break
    return found


def _organizational_domain(domain: str, found: list[_Found]) -> str:
    for item in found:  # longest name first
        psd = item.tags.get("psd", "").lower()
        if psd == "n":
            return item.domain
        if psd == "y" and item.domain != domain:
            extra = len(domain.split(".")) - len(item.domain.split("."))
            return ".".join(domain.split(".")[extra - 1 :])
    return found[-1].domain if found else domain


def check(domain: str, source, exists: bool = True) -> DmarcResult:
    """`exists` is False when DNS says the domain does not exist, which selects the np tag."""
    result = DmarcResult()
    try:
        found = _tree_walk(domain, source, result)
    except LookupFailed as exc:
        result.status = result.policy = "unknown"
        result.findings.append(Finding("high", str(exc), "Try again, or use another resolver."))
        return result

    result.organizational_domain = org = _organizational_domain(domain, found)
    # Preference order: the domain itself, its organizational domain, its public suffix.
    by_domain = {item.domain: item for item in found}
    chosen = by_domain.get(domain) or by_domain.get(org)
    if not chosen and found and found[-1].tags.get("psd", "").lower() == "y":
        chosen = found[-1]

    if not chosen:
        if result.findings:
            result.status = "invalid"
            return result
        result.findings.append(
            Finding(
                "high",
                "No DMARC record: receivers get no instruction to block forged mail.",
                f'Start with a TXT record at _dmarc.{domain}: "v=DMARC1; p=none; '
                f'rua=mailto:dmarc@{domain}", then tighten it once reports look right.',
            )
        )
        return result

    result.record, result.tags = chosen.record, chosen.tags
    result.found_at = f"_dmarc.{chosen.domain}"
    result.inherited = chosen.domain != domain
    for part in parse(chosen.record)[1]:
        result.findings.append(
            Finding("low", f'DMARC ignores "{part}": it is not a tag=value pair.', "Remove it.")
        )
    _apply_policy(result, exists)
    # sp and np only matter in the record of an organizational domain or public suffix.
    if result.status == "valid" and not result.inherited and domain == org:
        _check_subdomains(result)
    return result


def _apply_policy(result: DmarcResult, exists: bool) -> None:
    tags = result.tags
    policy_tag = "p"
    if result.inherited:
        order = ("sp", "p") if exists else ("np", "sp", "p")
        policy_tag = next((t for t in order if t in tags), "p")
    has_reports = "mailto:" in tags.get("rua", "").lower()

    bad = [t for t in ("sp", "np") if t in tags and tags[t].lower() not in POLICIES]
    if tags.get("p", "").lower() not in POLICIES or bad:
        result.status = "invalid"
        has_uri = bool(re.search(r"(^|,)\s*[a-z][a-z0-9+.-]*:[^\s,]", tags.get("rua", ""), re.I))
        result.policy = "none" if has_uri else "absent"
        effect = "treat it as p=none" if has_uri else "ignore the record"
        result.findings.append(
            Finding(
                "high",
                f"DMARC has a missing or invalid p, sp or np policy, so receivers {effect}.",
                "Set each one to none, quarantine or reject.",
            )
        )
        return

    published = tags[policy_tag].lower()
    result.status = "valid"
    result.testing = tags.get("t", "").lower() == "y"
    result.policy = ONE_LEVEL_DOWN[published] if result.testing else published
    if published == "none":
        result.findings.append(
            Finding(
                "high",
                f"DMARC policy is {policy_tag}=none: forged mail is reported but not blocked.",
                "Review the reports, then move to quarantine and on to reject.",
            )
        )
    elif result.testing:
        result.findings.append(
            Finding(
                "high" if result.policy == "none" else "medium",
                f"t=y is test mode: {policy_tag}={published} is applied as {result.policy}.",
                "Remove t=y when testing is finished.",
            )
        )
    elif published == "quarantine":
        result.findings.append(
            Finding(
                "low",
                "DMARC policy is quarantine: forged mail goes to spam instead of being refused.",
                "Move to p=reject when all your legitimate mail passes.",
            )
        )
    _check_old_tags(result)
    if not has_reports:
        result.findings.append(
            Finding(
                "low",
                "No rua address: you receive no reports about who sends as this domain.",
                "Add rua=mailto: with an address you read.",
            )
        )


def _check_old_tags(result: DmarcResult) -> None:
    pct = result.tags.get("pct")
    if pct is not None:
        if re.fullmatch(r"[0-9]{1,3}", pct) and int(pct) < 100:
            result.pct = int(pct)
        if result.pct < 100 and result.policy != "none":
            result.findings.append(
                Finding(
                    "medium",
                    f"pct={pct} was removed from DMARC by RFC 9989. Older receivers may still "
                    f"apply the policy to only {result.pct}% of failing mail.",
                    "Remove pct. To test a policy, use t=y instead.",
                )
            )
        else:
            result.findings.append(
                Finding("info", "The pct tag was removed from DMARC by RFC 9989.", "Remove it.")
            )
    for tag in REMOVED_TAGS:
        if tag in result.tags:
            result.findings.append(
                Finding("info", f"The {tag} tag was removed from DMARC by RFC 9989.", "Remove it.")
            )


def _check_subdomains(result: DmarcResult) -> None:
    tags = result.tags
    if result.policy == "none":
        return  # Already reported as the main problem.
    existing = tags.get("sp", tags["p"]).lower()
    missing = tags.get("np", existing).lower()
    weak = []
    for policy, label in ((existing, "existing"), (missing, "nonexistent")):
        if (ONE_LEVEL_DOWN[policy] if result.testing else policy) == "none":
            weak.append(label)
    if weak:
        result.subdomains_enforced = False
        result.findings.append(
            Finding(
                "medium",
                f"The policy for {' and '.join(weak)} subdomains is none, "
                "so they can still be forged.",
                "Set sp and np to match p, or remove them.",
            )
        )
