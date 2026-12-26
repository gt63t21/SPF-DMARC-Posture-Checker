# Changelog

## 0.2.0

DMARC checks now follow [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989) (May 2026), which replaced RFC 7489. SPF still follows RFC 7208, which is current.

### Added

- `np`: the policy for subdomains that do not exist.
- `t=y` (test mode): the policy is applied one level lower, so `reject` counts as `quarantine` and `quarantine` as `none`.
- `psd`: marks a public suffix or an organizational domain.
- `organizational_domain`, `testing` and `subdomains_enforced` in the JSON output.

### Changed

- An inherited policy now comes from the organizational domain, found with the DNS Tree Walk (at most 8 queries). Version 0.1.0 used the nearest parent, which was wrong when several parents had records.
- `pct`, `rf` and `ri` are reported as removed. A `pct` below 100 still gives PARTIAL, because older receivers may apply it.
- Duplicate or broken records at one level are discarded and the search continues upward.
- A part of a record that is not `tag=value` is ignored instead of voiding the whole record.
- `sp` is ignored in a record that is not at the organizational domain.

## 0.1.0

First version.
