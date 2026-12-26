# SPF / DMARC Posture Checker

[![CI](https://github.com/gt63t21/SPF-DMARC-Posture-Checker/actions/workflows/ci.yml/badge.svg)](https://github.com/gt63t21/SPF-DMARC-Posture-Checker/actions/workflows/ci.yml)

Checks how well a domain's public SPF and DMARC records protect it from email spoofing, and lists the vendors allowed to send as it.

![Output for three demo domains](docs/demo.png)

## Install and run

Needs Python 3.10 or later. From a clone of this repository:

```bash
pip install .
```

```bash
spf-dmarc-check example.com
```

To try it without a network, use the demo records:

```bash
spf-dmarc-check protected.example monitoring.example open.example --records examples/demo-records.json
```

| Option | What it does |
| --- | --- |
| `-f domains.txt` | Reads domains from a file, one per line; `#` starts a comment |
| `--json` | Prints JSON |
| `--strict` | Exits 1 unless every domain is PROTECTED, for use in CI |
| `--doh [URL]` | Uses DNS-over-HTTPS, for networks that block port 53 |
| `--nameserver IP` | Uses a specific DNS server |
| `--records file.json` | Reads records from a file, so you can check a change before publishing it |

Exit code 2 means bad input or an UNKNOWN verdict.

## What the verdicts mean

| Verdict | Meaning |
| --- | --- |
| PROTECTED | DMARC is `reject` for all mail and subdomains, and SPF is valid |
| PARTIAL | DMARC is enforced, but with a gap such as `quarantine`, test mode (`t=y`), `sp=none` or `np=none`, a leftover `pct` below 100, or missing or broken SPF |
| EXPOSED | DMARC is absent, invalid or `none`, or SPF ends in `+all` |
| UNKNOWN | A DNS lookup failed or the domain does not exist, so there is no verdict |

`+all` is EXPOSED even with `p=reject`. It makes every server pass SPF, and DMARC accepts mail that passes SPF for the matching domain.

## How it works

```
domain ──> TXT lookup ──> spf.py    parse, follow includes, count lookups, name vendors ──┐
                     └──> dmarc.py  find the record (or a parent's), read the policy ─────┴──> posture.py ──> text or JSON
```

- **SPF ([RFC 7208](https://www.rfc-editor.org/rfc/rfc7208))**: finds syntax errors, duplicate records, loops, broken includes, and records over the 10-lookup limit.
- **DMARC ([RFC 9989](https://www.rfc-editor.org/rfc/rfc9989), May 2026, which replaced RFC 7489)**: reads `p`, `sp`, `np`, `t`, `psd` and `rua`. A domain with no record of its own gets its policy from its organizational domain, found with the RFC's DNS Tree Walk (at most 8 queries). Tags the RFC removed (`pct`, `rf`, `ri`) are reported.
- **Vendors**: include targets are matched against a short list in [`vendors.py`](src/spf_dmarc_checker/vendors.py). Anything else appears under "Other includes".

## What it does NOT do

- It does not check DKIM. DKIM selectors cannot be listed from DNS, so a PROTECTED domain may still have DKIM problems.
- It does not send mail, connect to mail servers, or test whether an IP address passes SPF.
- It does not see vendors that a domain authorizes by IP address or only through DKIM. The vendor list is a minimum.
- It follows the current DMARC standard. Receivers still on RFC 7489 use the Public Suffix List instead of the Tree Walk, and may choose a different record for a subdomain.
- It does not enforce SPF's limits on empty lookups or on the number of MX hosts.
- It does not stop lookalike domains or forged display names. Neither do SPF and DMARC.

It only reads public DNS records.

## How I built it

This is project 3 from the CIS 4560 (Baruch College, Fall 2026) list of optional portfolio projects.

- **What the assistant wrote:** Claude Code wrote the first version of the code, tests and this README.
- **What was tested:** the automated tests use made-up records and never touch the network. The assistant also ran the tool on eight real domain names through two DNS-over-HTTPS resolvers and got the same results from both.
- **What the assistant got wrong:** that live run exposed three bugs the first tests missed. Vendors behind SPF macros were dropped, Google's `_netblocks` includes were not recognized, and a mistyped domain was reported as EXPOSED. Each now has a regression test. The first version was also built to RFC 7489, which had already been replaced, and used the nearest parent's DMARC record instead of the organizational domain's.
- **What I verified and changed:** _to be filled in by the author._

## Development

```bash
pip install -e ".[dev]"
```

```bash
ruff check . && pytest
```

## Roadmap

- Check that third-party `rua` addresses have agreed to receive reports
- Markdown or HTML report for many domains

## License

[MIT](LICENSE)
