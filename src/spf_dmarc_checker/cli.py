"""Command line interface."""

import argparse
import json
import os
import sys

from .lookup import DEFAULT_DOH, DnsSource, DohSource, FileSource, LookupFailed
from .posture import Report, check_domain, normalize

COLORS = {
    "PROTECTED": "32", "PARTIAL": "33", "EXPOSED": "31", "UNKNOWN": "35",
    "high": "31", "medium": "33", "low": "36", "info": "2",
}  # fmt: skip


def _printable(text: str) -> str:
    # Records are written by strangers. Escape control characters so that one
    # cannot send commands to the terminal.
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def render(report: Report, color: bool = False) -> str:
    def paint(text: str, key: str) -> str:
        return f"\033[{COLORS[key]}m{text}\033[0m" if color else text

    s, d = report.spf, report.dmarc
    policy = d.policy
    if d.testing:
        policy += " (test mode, t=y)"
    if d.status == "invalid":
        policy += " (record is invalid)"
    elif d.inherited:
        policy += f" (inherited from {d.found_at})"
    lines = [
        f"{report.domain}  {paint(report.verdict, report.verdict)}",
        f"  {_printable(report.reason)}",
        "",
        f"  DMARC policy   {_printable(policy)}",
        f"  DMARC record   {_printable(d.record or '-')}",
        f"  SPF status     {s.status}"
        + (f", unlisted senders: {s.all_result}" if s.all_result else ""),
        f"  SPF record     {_printable(s.record or '-')}",
        f"  SPF lookups    {s.lookups} of 10",
        f"  Vendors        {', '.join(s.vendors) or '-'}",
    ]
    if s.unrecognized:
        lines.append(f"  Other includes {_printable(', '.join(s.unrecognized))}")
    if report.findings:
        lines += ["", "  Findings"]
        for finding in report.findings:
            tag = paint(f"{finding.severity.upper():<6}", finding.severity)
            lines.append(f"  {tag} {_printable(finding.message)}")
            if finding.fix:
                lines.append(f"         Fix: {_printable(finding.fix)}")
    return "\n".join(lines)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="spf-dmarc-check",
        description="Check how well SPF and DMARC protect a domain from email spoofing. "
        "Reads public DNS records only.",
        epilog="Exit codes: 0 done, 1 a domain is not PROTECTED (with --strict), "
        "2 bad input or an UNKNOWN verdict.",
    )
    parser.add_argument("domains", nargs="*", metavar="DOMAIN")
    parser.add_argument("-f", "--file", help="read domains from a file, one per line")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--strict", action="store_true", help="exit 1 unless all are PROTECTED")
    parser.add_argument("--timeout", type=float, default=5.0, help="seconds per lookup (default 5)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--nameserver", metavar="IP", help="use this DNS server")
    source.add_argument(
        "--doh",
        nargs="?",
        const=DEFAULT_DOH,
        metavar="URL",
        help=f"use DNS-over-HTTPS (default {DEFAULT_DOH})",
    )
    source.add_argument("--records", metavar="JSON", help="read records from a file, no network")
    return parser


def _read_domains(args, parser) -> list[str]:
    names = list(args.domains)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as handle:
                names += [line.split("#")[0].strip() for line in handle]
        except (OSError, UnicodeDecodeError) as exc:
            parser.error(f"cannot read {args.file}: {exc}")
    try:
        domains = list(dict.fromkeys(normalize(name) for name in names if name))
    except ValueError as exc:
        parser.error(str(exc))
    if not domains:
        parser.error("give at least one domain")
    return domains


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    domains = _read_domains(args, parser)
    try:
        if args.records:
            source = FileSource(args.records)
        elif args.doh:
            source = DohSource(args.doh, args.timeout)
        else:
            source = DnsSource(args.nameserver, args.timeout)
    except LookupFailed as exc:
        parser.error(str(exc))

    reports = [check_domain(domain, source) for domain in domains]
    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print("\n\n".join(render(r, color) for r in reports))

    if any(r.verdict == "UNKNOWN" for r in reports):
        return 2
    if args.strict and any(r.verdict != "PROTECTED" for r in reports):
        return 1
    return 0
