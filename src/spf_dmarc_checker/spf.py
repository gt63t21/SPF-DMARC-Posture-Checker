"""SPF record parsing and include expansion (RFC 7208).

This reads the published policy. It does not evaluate whether a given IP address passes.
"""

import ipaddress
import re
from dataclasses import dataclass, field

from .findings import Finding
from .lookup import LookupFailed
from .vendors import is_under, vendor_for

LOOKUP_LIMIT = 10  # RFC 7208 section 4.6.4
EXPANSION_CAP = 50  # our own stop, so a hostile record cannot keep us busy

ALL_MEANING = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
COSTS_LOOKUP = {"include", "a", "mx", "ptr", "exists"}

_MODIFIER = re.compile(r"([a-z][a-z0-9_.-]*)=(.*)", re.IGNORECASE)
_MECHANISM = re.compile(r"([+\-~?]?)([a-z0-9]+)(?::(.+?))?((?:/\d+)?(?://\d+)?)", re.IGNORECASE)


class SpfSyntaxError(ValueError):
    pass


@dataclass(frozen=True)
class Term:
    name: str
    value: str = ""
    qualifier: str = "+"


@dataclass
class Include:
    domain: str
    vendor: str | None
    via: str  # the domain whose record names it


@dataclass
class SpfResult:
    status: str = "absent"  # "valid", "absent", "invalid" or "unknown" (DNS failed)
    record: str | None = None
    all_result: str | None = None  # what unlisted senders get
    lookups: int = 0
    includes: list[Include] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def vendors(self) -> list[str]:
        return sorted({i.vendor for i in self.includes if i.vendor})

    @property
    def unrecognized(self) -> list[str]:
        return sorted({i.domain for i in self.includes if not i.vendor})


def select_records(txts: list[str]) -> list[str]:
    # "v=spf10" is not SPF: the version must be followed by a space or the end.
    return [t for t in txts if re.match(r"v=spf1( |$)", t, re.IGNORECASE)]


def parse(record: str) -> list[Term]:
    terms = []
    for raw in record.split(" ")[1:]:
        if not raw:
            continue
        if match := _MODIFIER.fullmatch(raw):
            name, value = match[1].lower(), match[2]
            if name == "redirect" and not value:
                raise SpfSyntaxError("redirect= has no domain")
            if name in ("redirect", "exp") and any(t.name == name for t in terms):
                raise SpfSyntaxError(f"{name}= appears more than once")
            terms.append(Term(name + "=", value) if name != "redirect" else Term(name, value))
            continue
        terms.append(_parse_mechanism(raw))
    return terms


def _parse_mechanism(raw: str) -> Term:
    match = _MECHANISM.fullmatch(raw)
    if not match or match[2].lower() not in MECHANISMS:
        raise SpfSyntaxError(f'"{raw}" is not a valid SPF term')
    qualifier, name = match[1] or "+", match[2].lower()
    value, cidr = match[3] or "", match[4]
    if name in ("ip4", "ip6"):
        network = ipaddress.IPv4Network if name == "ip4" else ipaddress.IPv6Network
        try:
            network(value + cidr, strict=False)
        except ValueError as exc:
            raise SpfSyntaxError(f'"{raw}" is not a valid address range') from exc
        return Term(name, value + cidr, qualifier)
    if name in ("include", "exists") and not value:
        raise SpfSyntaxError(f'"{raw}" has no domain')
    if name == "all" and value:
        raise SpfSyntaxError(f'"{raw}" is not valid: all takes no value')
    if cidr and name not in ("a", "mx"):
        raise SpfSyntaxError(f'"{raw}" is not valid: {name} takes no prefix length')
    return Term(name, value, qualifier)


def check(domain: str, source) -> SpfResult:
    result = SpfResult()
    try:
        records = select_records(source.txt(domain))
    except LookupFailed as exc:
        result.status = "unknown"
        result.findings.append(Finding("high", str(exc), "Try again, or use another resolver."))
        return result

    if not records:
        result.findings.append(
            Finding(
                "high",
                "No SPF record: receivers cannot tell which servers may send for this domain.",
                'Publish a TXT record listing your senders, or "v=spf1 -all" if it sends no mail.',
            )
        )
        return result
    if len(records) > 1:
        result.status = "invalid"
        result.record = " | ".join(records)
        result.findings.append(
            Finding(
                "high",
                f"{len(records)} SPF records found. More than one is a permanent error.",
                "Merge them into a single record.",
            )
        )
        return result

    result.status, result.record = "valid", records[0]
    result.all_result = _Walker(domain, source, result).walk(domain, records[0], (domain,), None)
    if result.status == "valid":
        _judge_policy(result)
    if result.lookups > LOOKUP_LIMIT:
        result.status = "invalid"
        shown = f"at least {result.lookups}" if result.lookups >= EXPANSION_CAP else result.lookups
        result.findings.append(
            Finding(
                "high",
                f"SPF needs {shown} DNS lookups; the limit is {LOOKUP_LIMIT}. "
                "Receivers may return a permanent error.",
                "Remove unused includes, or replace a/mx terms with ip4/ip6 ranges.",
            )
        )
    elif result.lookups >= LOOKUP_LIMIT - 1:
        result.findings.append(
            Finding(
                "low",
                f"SPF uses {result.lookups} of {LOOKUP_LIMIT} allowed DNS lookups.",
                "Adding one more vendor may break the record. Remove any you no longer use.",
            )
        )
    return result


class _Walker:
    def __init__(self, root: str, source, result: SpfResult):
        self.root = root
        self.source = source
        self.result = result

    def _fail(self, message: str, fix: str = "") -> None:
        if self.result.status == "valid":
            self.result.status = "invalid"
        finding = Finding("high", message, fix)
        if finding not in self.result.findings:
            self.result.findings.append(finding)

    def _note(self, severity: str, message: str, fix: str = "") -> None:
        finding = Finding(severity, message, fix)
        if finding not in self.result.findings:
            self.result.findings.append(finding)

    def walk(self, domain: str, record: str, path: tuple, vendor: str | None) -> str | None:
        """Follow one record. Returns its result for senders that match nothing."""
        try:
            terms = parse(record)
        except SpfSyntaxError as exc:
            self._fail(f"SPF syntax error in {domain}: {exc}.", "Correct or remove that term.")
            return None

        redirect = next((t for t in terms if t.name == "redirect"), None)
        for position, term in enumerate(terms):
            if term.name in COSTS_LOOKUP:
                self.result.lookups += 1
            if term.name == "ptr":
                self._note(
                    "low",
                    f"{domain} uses the ptr mechanism, which RFC 7208 says not to use.",
                    "Replace it with ip4/ip6 ranges.",
                )
            if term.name == "include":
                self._follow(domain, term, path, vendor)
            if term.name == "all":
                ignored = [t for t in terms[position + 1 :] if t.name in MECHANISMS]
                if ignored or redirect:
                    self._note(
                        "medium",
                        f'Terms after "all" in {domain} are ignored, including any redirect.',
                        'Move "all" to the end of the record.',
                    )
                return ALL_MEANING[term.qualifier]
        if redirect:
            self.result.lookups += 1
            return self._follow(domain, redirect, path, vendor)
        return "neutral"

    def _follow(self, domain: str, term: Term, path: tuple, vendor: str | None) -> str | None:
        target = term.value.lower().rstrip(".")
        if "%{" in target:
            # The part after the last macro is fixed, and often names the vendor.
            fixed = target.rpartition("}")[2].lstrip(".")
            if term.name == "include" and not is_under(fixed, self.root):
                entry = Include(target, vendor_for(fixed) or vendor, domain)
                if entry not in self.result.includes:
                    self.result.includes.append(entry)
            self._note(
                "info",
                f"{term.name} {term.value} in {domain} uses a macro that depends on each "
                "message, so it was counted but not followed.",
            )
            return None

        # A vendor's own nested includes belong to that vendor.
        owner = vendor_for(target) or vendor
        nested_in_vendor = vendor is not None and owner == vendor
        if not nested_in_vendor and not is_under(target, self.root):
            entry = Include(target, owner, domain)
            if entry not in self.result.includes:
                self.result.includes.append(entry)

        if target in path:
            self._fail(f"SPF loop: {domain} refers back to {target}.", "Remove the circular term.")
            return None
        if self.result.lookups >= EXPANSION_CAP:
            return None
        try:
            records = select_records(self.source.txt(target))
        except LookupFailed as exc:
            self.result.status = "unknown"
            self._note("high", str(exc), "Try again, or use another resolver.")
            return None
        if len(records) != 1:
            count = "no SPF record" if not records else f"{len(records)} SPF records"
            self._fail(
                f"{domain} has {term.name} {target}, which has {count}. "
                "That is a permanent error.",
                "Remove the term, or check the name with the vendor.",
            )
            return None
        return self.walk(target, records[0], (*path, target), owner)


def _judge_policy(result: SpfResult) -> None:
    if result.all_result == "pass":
        result.findings.append(
            Finding(
                "high",
                'SPF ends in "+all": every server on the internet passes.',
                'Change it to "~all" or "-all".',
            )
        )
    elif result.all_result == "neutral":
        result.findings.append(
            Finding(
                "medium",
                "SPF gives unlisted senders a neutral result, so it makes no claim about them.",
                'End the record with "~all" or "-all".',
            )
        )
