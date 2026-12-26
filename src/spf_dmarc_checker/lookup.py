"""TXT lookups: live DNS, DNS-over-HTTPS, or an offline JSON file.

Every source has one method, txt(name) -> list[str]. It returns [] when there is no
TXT record, raises NoSuchName when DNS says the name does not exist, and raises
LookupFailed when we could not find out. A timeout is not a missing record.
"""

import json
import urllib.request

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver

DEFAULT_DOH = "https://cloudflare-dns.com/dns-query"


class LookupFailed(Exception):
    pass


class NoSuchName(Exception):
    pass


def _join(rdata) -> str:
    # One TXT record may be split into several strings, which are joined with no
    # separator (RFC 7208 section 3.3).
    return b"".join(rdata.strings).decode("utf-8", errors="replace")


class DnsSource:
    def __init__(self, nameserver: str | None = None, timeout: float = 5.0):
        try:
            self._resolver = dns.resolver.Resolver(configure=nameserver is None)
            if nameserver:
                self._resolver.nameservers = [nameserver]
        except (dns.exception.DNSException, ValueError) as exc:
            raise LookupFailed(f"cannot set up DNS resolver: {exc}") from exc
        self._timeout = timeout

    def txt(self, name: str) -> list[str]:
        try:
            answer = self._resolver.resolve(name, "TXT", lifetime=self._timeout, search=False)
        except dns.resolver.NXDOMAIN as exc:
            raise NoSuchName(name) from exc
        except dns.resolver.NoAnswer:
            return []
        except dns.exception.DNSException as exc:
            raise LookupFailed(f"TXT lookup for {name} failed: {exc}") from exc
        return [_join(r) for r in answer]


class DohSource:
    """DNS-over-HTTPS (RFC 8484), for networks that block or rewrite port 53."""

    def __init__(self, url: str = DEFAULT_DOH, timeout: float = 5.0):
        if not url.startswith("https://"):
            raise LookupFailed("the DNS-over-HTTPS URL must start with https://")
        self._url = url
        self._timeout = timeout

    def txt(self, name: str) -> list[str]:
        try:
            query = dns.message.make_query(name, "TXT", id=0)
            request = urllib.request.Request(
                self._url,
                data=query.to_wire(),
                headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                    "User-Agent": "spf-dmarc-posture-checker",
                },
            )
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                reply = dns.message.from_wire(response.read(65535))
        except (OSError, dns.exception.DNSException) as exc:
            raise LookupFailed(f"TXT lookup for {name} failed: {exc}") from exc
        if reply.rcode() == dns.rcode.NXDOMAIN:
            raise NoSuchName(name)
        if reply.rcode() != dns.rcode.NOERROR:
            raise LookupFailed(f"TXT lookup for {name} failed: {dns.rcode.to_text(reply.rcode())}")
        return [
            _join(r) for rrset in reply.answer if rrset.rdtype == dns.rdatatype.TXT for r in rrset
        ]


class FileSource:
    """Offline records: a JSON object mapping each name to a list of TXT strings."""

    def __init__(self, path: str):
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError) as exc:
            raise LookupFailed(f"cannot read records file {path}: {exc}") from exc
        if not isinstance(data, dict) or not all(
            isinstance(v, list) and all(isinstance(s, str) for s in v) for v in data.values()
        ):
            raise LookupFailed(f"{path} must map each name to a list of TXT strings")
        self._records = {name.lower().rstrip("."): values for name, values in data.items()}

    def txt(self, name: str) -> list[str]:
        return self._records.get(name.lower().rstrip("."), [])


class Cached:
    """Remembers answers, so a record included twice is only queried once.

    A name that does not exist reads as having no records, and is noted in `missing`.
    """

    def __init__(self, source):
        self._source = source
        self._answers: dict[str, list[str]] = {}
        self.missing: set[str] = set()

    def txt(self, name: str) -> list[str]:
        if name not in self._answers:
            try:
                self._answers[name] = self._source.txt(name)
            except NoSuchName:
                self._answers[name] = []
                self.missing.add(name)
        return self._answers[name]
