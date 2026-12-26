import json

import pytest

from spf_dmarc_checker import dmarc, spf
from spf_dmarc_checker.cli import main, render
from spf_dmarc_checker.lookup import DnsSource, FileSource, LookupFailed, NoSuchName
from spf_dmarc_checker.posture import check_domain, normalize

D = "example.com"
REJECT = "v=DMARC1; p=reject; rua=mailto:r@example.com"


class Records:
    """Fake DNS. A value of None simulates a failed lookup."""

    def __init__(self, records):
        self.records = records

    def txt(self, name):
        value = self.records.get(name, [])
        if value is None:
            raise LookupFailed(f"{name} timed out")
        return [value] if isinstance(value, str) else value


def check_spf(record, **others):
    extra = {k.replace("__", "."): v for k, v in others.items()}
    return spf.check(D, Records({D: record, **extra}))


def check_dmarc(record, domain=D):
    return dmarc.check(domain, Records({"_dmarc." + D: record}))


def verdict(spf_record, dmarc_record):
    records = {D: spf_record, "_dmarc." + D: dmarc_record}
    return check_domain(D, Records({k: v for k, v in records.items() if v != ""})).verdict


# SPF


@pytest.mark.parametrize(
    "record, expected",
    [
        ("v=spf1 -all", "fail"),
        ("v=spf1 ~all", "softfail"),
        ("v=spf1 ?all", "neutral"),
        ("v=spf1 all", "pass"),
        ("V=SPF1 +ALL", "pass"),
        ("v=spf1", "neutral"),
        ("v=spf1 a:x.com/24 mx//64 a/24//64 ip4:192.0.2.1 ip6:2001:db8::/32 -all", "fail"),
        ("v=spf1 unknown=ignored exp=e.example.com -all", "fail"),
    ],
)
def test_spf_all_result(record, expected):
    result = check_spf(record)
    assert (result.status, result.all_result) == ("valid", expected)


@pytest.mark.parametrize(
    "term",
    ["ipv4:192.0.2.1", "ip4:999.1.1.1", "ip4:192.0.2.0/33", "ip4", "include:", "include",
     "redirect=", "-all:x", "all/24", "include:a.com/24"],
)  # fmt: skip
def test_spf_syntax_errors(term):
    assert check_spf(f"v=spf1 {term} -all").status == "invalid"


def test_spf_ignores_other_txt_and_lookalike_versions():
    assert check_spf(["google-site-verification=x", "v=spf10 -all"]).status == "absent"


def test_two_spf_records_are_invalid():
    assert check_spf(["v=spf1 -all", "v=spf1 ~all"]).status == "invalid"


def test_nested_vendor_includes_are_counted_but_listed_once():
    result = check_spf(
        "v=spf1 include:_spf.google.com -all",
        _spf__google__com="v=spf1 include:_netblocks.google.com ~all",
        _netblocks__google__com="v=spf1 ip4:192.0.2.0/24 ~all",
    )
    assert result.vendors == ["Google Workspace"]
    assert result.unrecognized == []
    assert result.lookups == 2


def test_vendor_behind_own_subdomain_is_found():
    result = check_spf(
        "v=spf1 include:_spf.example.com -all",
        **{"_spf.example.com": "v=spf1 include:sendgrid.net ~all", "sendgrid.net": "v=spf1 ~all"},
    )
    assert result.vendors == ["Twilio SendGrid"]
    assert result.unrecognized == []


def test_unrecognized_include_is_listed():
    result = check_spf("v=spf1 include:notsendgrid.net -all", notsendgrid__net="v=spf1 -all")
    assert (result.vendors, result.unrecognized) == ([], ["notsendgrid.net"])


@pytest.mark.parametrize("count, status", [(10, "valid"), (11, "invalid")])
def test_lookup_limit(count, status):
    terms = " ".join(f"a:h{i}.example.com" for i in range(count))
    result = check_spf(f"v=spf1 {terms} -all")
    assert (result.lookups, result.status) == (count, status)


def test_redirect_supplies_the_all_result_and_costs_a_lookup():
    result = check_spf("v=spf1 redirect=other.com", other__com="v=spf1 mx -all")
    assert (result.all_result, result.lookups) == ("fail", 2)


def test_redirect_is_ignored_when_all_is_present():
    result = check_spf("v=spf1 redirect=other.com ~all")
    assert (result.status, result.all_result, result.lookups) == ("valid", "softfail", 0)


def test_include_after_all_is_not_followed():
    result = check_spf("v=spf1 -all include:sendgrid.net")
    assert (result.lookups, result.vendors) == (0, [])


def test_include_loop_and_missing_target_are_invalid():
    assert check_spf("v=spf1 include:b.com -all", b__com=f"v=spf1 include:{D} -all").status == (
        "invalid"
    )
    assert check_spf("v=spf1 include:gone.com -all").status == "invalid"


def test_exponential_includes_stop():
    records = {D: "v=spf1 " + "include:l0.com " * 9 + "-all"}
    for i in range(12):
        records[f"l{i}.com"] = "v=spf1 " + f"include:l{i + 1}.com " * 9 + "-all"
    result = spf.check(D, Records(records))
    assert result.status == "invalid"
    assert result.lookups < 500


def test_macro_include_is_not_followed():
    result = check_spf("v=spf1 include:%{i}._spf.x.com -all")
    assert (result.status, result.lookups) == ("valid", 1)


def test_macro_include_still_names_the_vendor():
    # Shape of baruch.cuny.edu's record, December 2026.
    result = check_spf("v=spf1 include:%{ir}.%{v}.%{d}.spf.has.pphosted.com ~all")
    assert result.vendors == ["Proofpoint"]


def test_google_netblocks_included_directly_are_google():
    # github.com does this.
    result = check_spf(
        "v=spf1 include:_netblocks.google.com ~all", _netblocks__google__com="v=spf1 ~all"
    )
    assert (result.vendors, result.unrecognized) == (["Google Workspace"], [])


def test_failed_include_lookup_is_unknown_not_invalid():
    assert check_spf("v=spf1 include:b.com -all", b__com=None).status == "unknown"


# DMARC


@pytest.mark.parametrize("policy", ["none", "quarantine", "reject"])
def test_dmarc_policy(policy):
    assert check_dmarc(f"v=DMARC1; p={policy}").policy == policy


def test_dmarc_is_lenient_about_spacing_and_policy_case():
    assert check_dmarc("v = DMARC1 ;p = Reject ;").policy == "reject"


@pytest.mark.parametrize(
    "record, status, policy",
    [
        ([], "absent", "absent"),
        ("v=DMARC2; p=reject", "absent", "absent"),
        ([REJECT, REJECT], "invalid", "absent"),
        ("v=DMARC1; p=block", "invalid", "absent"),
        ("v=DMARC1; rua=mailto:r@example.com", "invalid", "none"),
        ("v=DMARC1; rua=https://example.com/r", "invalid", "none"),
        ("v=DMARC1; p=reject; np=block", "invalid", "absent"),
        ("v=DMARC1; p=reject; p=none", "invalid", "absent"),
        (None, "unknown", "unknown"),
    ],
)
def test_dmarc_problems(record, status, policy):
    result = check_dmarc(record)
    assert (result.status, result.policy) == (status, policy)


def walk(domain, exists=True, **records):
    names = {"_dmarc." + k.replace("__", "."): v for k, v in records.items()}
    return dmarc.check(domain, Records(names), exists)


def test_walk_never_makes_more_than_eight_queries():
    # The example from the DNS Tree Walk section of RFC 9989.
    assert dmarc.walk_names("a.b.c.d.e.f.g.h.i.j.mail.example.com") == [
        "a.b.c.d.e.f.g.h.i.j.mail.example.com",
        "g.h.i.j.mail.example.com",
        "h.i.j.mail.example.com",
        "i.j.mail.example.com",
        "j.mail.example.com",
        "mail.example.com",
        "example.com",
        "com",
    ]
    assert len(dmarc.walk_names("a.b.c.d.e.f.example.com")) == 8
    assert dmarc.walk_names("a.b.c.d.e.f.example.com")[1] == "b.c.d.e.f.example.com"


def test_organizational_record_beats_a_nearer_parent():
    result = walk(
        "a.mail.example.com",
        mail__example__com="v=DMARC1; p=none",
        example__com="v=DMARC1; p=reject",
    )
    assert (result.policy, result.organizational_domain) == ("reject", "example.com")


def test_psd_n_marks_the_organizational_domain():
    result = walk(
        "a.mail.example.com",
        mail__example__com="v=DMARC1; p=quarantine; psd=n",
        example__com="v=DMARC1; p=reject",
    )
    assert (result.policy, result.organizational_domain) == ("quarantine", "mail.example.com")


def test_psd_y_puts_the_organizational_domain_one_label_below():
    psd = "v=DMARC1; p=reject; sp=quarantine; psd=y"
    own = walk("mail.giant.bank.example", giant__bank__example=REJECT, bank__example=psd)
    assert (own.policy, own.organizational_domain) == ("reject", "giant.bank.example")
    fallback = walk("mail.mega.bank.example", bank__example=psd)
    assert (fallback.policy, fallback.organizational_domain) == ("quarantine", "mega.bank.example")


def test_np_applies_only_to_nonexistent_subdomains():
    record = "v=DMARC1; p=quarantine; sp=none; np=reject"
    assert walk("x.example.com", example__com=record).policy == "none"
    assert walk("x.example.com", exists=False, example__com=record).policy == "reject"
    no_np = "v=DMARC1; p=reject; sp=none"
    assert walk("x.example.com", exists=False, example__com=no_np).policy == "none"


def test_duplicate_records_are_discarded_and_the_walk_continues():
    result = walk("x.example.com", x__example__com=[REJECT, REJECT], example__com=REJECT)
    assert (result.status, result.policy, result.inherited) == ("valid", "reject", True)
    assert any("2 DMARC records" in f.message for f in result.findings)


@pytest.mark.parametrize(
    "policy, effective", [("reject", "quarantine"), ("quarantine", "none"), ("none", "none")]
)
def test_test_mode_lowers_the_policy_one_level(policy, effective):
    assert check_dmarc(f"v=DMARC1; p={policy}; t=y").policy == effective
    assert check_dmarc(f"v=DMARC1; p={policy}; t=n").policy == policy


def test_malformed_and_unknown_tags_are_ignored():
    assert check_dmarc("v=DMARC1; p=reject; junk; zz=1").policy == "reject"


def test_removed_tags_are_reported():
    findings = check_dmarc(REJECT + "; pct=100; rf=afrf; ri=1").findings
    messages = " ".join(f.message for f in findings)
    assert all(f"{tag} tag was removed" in messages for tag in ("pct", "rf", "ri"))


def test_sp_is_ignored_in_a_subdomains_own_record():
    result = walk("x.example.com", x__example__com=REJECT + "; sp=none", example__com=REJECT)
    assert result.subdomains_enforced


def test_subdomain_inherits_sp_then_p():
    result = check_dmarc("v=DMARC1; p=reject; sp=none", "a.b.example.com")
    assert (result.policy, result.inherited) == ("none", True)
    assert check_dmarc("v=DMARC1; p=reject", "mail.example.com").policy == "reject"


# Verdict


@pytest.mark.parametrize(
    "spf_record, dmarc_record, expected",
    [
        ("v=spf1 -all", REJECT, "PROTECTED"),
        ("v=spf1 ~all", REJECT, "PROTECTED"),
        ("v=spf1 -all", "v=DMARC1; p=quarantine", "PARTIAL"),
        ("v=spf1 -all", "v=DMARC1; p=reject; pct=50", "PARTIAL"),
        ("v=spf1 -all", "v=DMARC1; p=reject; pct=0", "PARTIAL"),
        ("v=spf1 -all", "v=DMARC1; p=reject; sp=none", "PARTIAL"),
        ("v=spf1 -all", "v=DMARC1; p=reject; np=none", "PARTIAL"),
        ("v=spf1 -all", "v=DMARC1; p=reject; t=y", "PARTIAL"),
        ("v=spf1 -all", "v=DMARC1; p=quarantine; t=y", "EXPOSED"),
        ("v=spf1 ?all", REJECT, "PARTIAL"),
        ("", REJECT, "PARTIAL"),
        ("v=spf1 -all", "v=DMARC1; p=none", "EXPOSED"),
        ("v=spf1 -all", "", "EXPOSED"),
        ("v=spf1 +all", REJECT, "EXPOSED"),
        ("v=spf1 -all", None, "UNKNOWN"),
        (None, REJECT, "UNKNOWN"),
    ],
)
def test_verdict(spf_record, dmarc_record, expected):
    assert verdict(spf_record, dmarc_record) == expected


class MissingNames(Records):
    def txt(self, name):
        if name not in self.records:
            raise NoSuchName(name)
        return super().txt(name)


def test_nonexistent_domain_is_unknown_but_can_inherit_dmarc():
    source = MissingNames({"_dmarc." + D: REJECT})
    typo = check_domain("exmaple.com", source)
    assert (typo.verdict, typo.findings) == ("UNKNOWN", [])
    assert check_domain("nope.example.com", source).dmarc.policy == "reject"


# Input and output


def test_normalize():
    assert normalize(" Example.COM. ") == "example.com"
    assert normalize("bücher.example") == "xn--bcher-kva.example"
    for bad in ["", "localhost", "https://example.com", "a@example.com", "a..com", "-a.com"]:
        with pytest.raises(ValueError):
            normalize(bad)


def test_control_characters_are_escaped():
    report = check_domain(D, Records({D: "v=spf1 \x1b[2J -all"}))
    assert "\x1b" not in render(report)


def test_cli_json_and_exit_codes(tmp_path, capsys):
    path = tmp_path / "records.json"
    path.write_text(json.dumps({D: ["v=spf1 -all"], "_dmarc." + D: [REJECT]}))
    assert main([D, "--records", str(path), "--json", "--strict"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["verdict"] == "PROTECTED"
    assert main(["other.com", "--records", str(path)]) == 0
    assert main(["other.com", "--records", str(path), "--strict"]) == 1


def test_cli_reads_domain_file(tmp_path, capsys):
    domains = tmp_path / "domains.txt"
    domains.write_text("# mine\n\nexample.com  # main\nEXAMPLE.com\n")
    main(["-f", str(domains), "--records", "examples/demo-records.json", "--json"])
    assert [r["domain"] for r in json.loads(capsys.readouterr().out)] == ["example.com"]


@pytest.mark.parametrize("argv", [[], ["https://example.com"], [D, "--records", "missing.json"]])
def test_cli_bad_input(argv):
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2


def test_records_file_must_have_the_right_shape(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"example.com": "v=spf1 -all"}')
    with pytest.raises(LookupFailed):
        FileSource(str(path))


def test_bad_nameserver_is_reported():
    with pytest.raises(LookupFailed):
        DnsSource("not-an-ip")
