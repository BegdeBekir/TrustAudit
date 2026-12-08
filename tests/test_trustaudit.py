import argparse
from datetime import datetime, timedelta, timezone

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from trustaudit import cli

BASE = "DC=corp,DC=local"
CONFIG = "CN=Configuration," + BASE
DOM = "S-1-5-21-1-2-3"
PARTNER = "S-1-5-21-111-222-333"


def ft(days_ago):
    t = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return str(int((t - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000))


def gt(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y%m%d%H%M%S.0Z")


def trust(name, flat, direction, attrs, ttype=2, sid=PARTNER, enc=0x18, changed=1):
    kw = {"trustPartner": name, "flatName": flat, "trustDirection": direction, "trustType": ttype, "trustAttributes": attrs,
          "whenChanged": gt(changed)}
    if sid:
        kw["securityIdentifier"] = sid_bytes(sid)
    if enc is not None:
        kw["msDS-SupportedEncryptionTypes"] = enc
    return FakeEntry("CN=%s,CN=System,%s" % (name, BASE), objectClass=["top", "leaf", "trustedDomain"], **kw)


def directory(extra=()):
    da = "CN=Domain Admins,CN=Users," + BASE
    entries = [
        FakeEntry(BASE, objectClass=["top", "domain", "domainDNS"], objectSid=sid_bytes(DOM)),
        FakeEntry("CN=CORP,CN=Partitions," + CONFIG, objectClass=["top", "crossRef"], dnsRoot="corp.local", nETBIOSName="CORP", nCName=BASE,
                  systemFlags=3),
        FakeEntry("CN=EMEA,CN=Partitions," + CONFIG, objectClass=["top", "crossRef"], dnsRoot="emea.corp.local", nETBIOSName="EMEA",
                  nCName="DC=emea," + BASE, systemFlags=3),
        FakeEntry(da, objectClass=["top", "group"], sAMAccountName="Domain Admins", objectSid=sid_bytes(DOM + "-512")),
        FakeEntry("CN=Administrators,CN=Builtin," + BASE, objectClass=["top", "group"], sAMAccountName="Administrators",
                  objectSid=sid_bytes("S-1-5-32-544")),
    ]
    return FakeDirectory(entries + list(extra))


def run(monkeypatch, d, **kw):
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2, stale_days=90)
    a.__dict__.update(kw)
    rows, findings = cli.audit("10.0.0.10", a)
    return rows, {f.check: f for f in findings}


def test_no_trusts(monkeypatch):
    rows, by = run(monkeypatch, directory())
    kinds = [(r["kind"], r["name"]) for r in rows]
    assert ("forest domain", "corp.local") in kinds and ("forest domain", "emea.corp.local") in kinds and ("trust", "(none)") in kinds
    assert not by


def test_external_without_sid_filtering(monkeypatch):
    rows, by = run(monkeypatch, directory([trust("partner.corp", "PARTNER", 3, 0, enc=4)]))
    t = next(r for r in rows if r["kind"] == "trust")
    assert t["sid_filtering"] == "off" and t["direction"] == "two-way" and t["trust_kind"] == "external"
    assert by["trust-sid-filtering-off"].severity == "high"
    assert by["trust-rc4"].severity == "low" and "RC4" in by["trust-rc4"].detail
    assert by["trust-no-selective-auth"].severity == "low"


def test_quarantined_inbound_is_quiet(monkeypatch):
    rows, by = run(monkeypatch, directory([trust("vendor.local", "VENDOR", 1, 0x4 | 0x10)]))
    assert not by
    assert next(r for r in rows if r["kind"] == "trust")["sid_filtering"] == "n/a"  # inbound: their side filters


def test_forest_trust_flags(monkeypatch):
    _, by = run(monkeypatch, directory([trust("bigcorp.com", "BIGCORP", 2, 0x8 | 0x40 | 0x800)]))
    assert by["trust-sid-history-enabled"].severity == "high" and by["trust-tgt-delegation"].severity == "high"
    assert "trust-sid-filtering-off" not in by
    _, by = run(monkeypatch, directory([trust("bigcorp.com", "BIGCORP", 2, 0x8 | 0x10)]))
    assert not by  # default forest trust with selective auth and AES


def test_missing_enctypes_means_rc4(monkeypatch):
    _, by = run(monkeypatch, directory([trust("bigcorp.com", "BIGCORP", 1, 0x8, enc=None)]))
    assert "not set (RC4)" in by["trust-rc4"].detail


def test_intra_forest_note(monkeypatch):
    rows, by = run(monkeypatch, directory([trust("emea.corp.local", "EMEA", 3, 0x20)]))
    assert not by and any(r["kind"] == "note" and "security boundary" in r["detail"] for r in rows)


def test_stale_trust_from_trust_account(monkeypatch):
    acct = FakeEntry("CN=OLDVENDOR$,CN=Users," + BASE, objectClass=["user"], sAMAccountName="OLDVENDOR$", userAccountControl=2080,
                     pwdLastSet=ft(400))
    rows, by = run(monkeypatch, directory([trust("oldvendor.local", "OLDVENDOR", 1, 0x4 | 0x10), acct]))
    assert by["trust-stale"].evidence["password_age_days"] in (399, 400)
    _, by = run(monkeypatch, directory([trust("oldvendor.local", "OLDVENDOR", 1, 0x4 | 0x10, changed=200)]))
    assert "trust-stale" in by  # whenChanged fallback


def test_foreign_admin(monkeypatch):
    fsp = FakeEntry("CN=%s-1105,CN=ForeignSecurityPrincipals,%s" % (PARTNER, BASE), objectClass=["top", "foreignSecurityPrincipal"],
                    cn=PARTNER + "-1105", objectSid=sid_bytes(PARTNER + "-1105"), memberOf=["CN=Administrators,CN=Builtin," + BASE])
    wk = FakeEntry("CN=S-1-5-11,CN=ForeignSecurityPrincipals," + BASE, objectClass=["top", "foreignSecurityPrincipal"], cn="S-1-5-11",
                   objectSid=sid_bytes("S-1-5-11"), memberOf=["CN=Users,CN=Builtin," + BASE])
    rows, by = run(monkeypatch, directory([trust("partner.corp", "PARTNER", 3, 0x4 | 0x10), fsp, wk]))
    f = by["trust-foreign-admin"]
    assert f.severity == "high" and f.evidence["partner"] == "partner.corp" and f.evidence["groups"] == ["Administrators"]
    assert sum(1 for r in rows if r["kind"] == "foreign member") == 1


def test_sid_history(monkeypatch):
    users = [FakeEntry("CN=m1,CN=Users," + BASE, objectClass=["user"], sAMAccountName="m1", sIDHistory=[sid_bytes(DOM + "-512")]),
             FakeEntry("CN=m2,CN=Users," + BASE, objectClass=["user"], sAMAccountName="m2", sIDHistory=[sid_bytes(PARTNER + "-519")]),
             FakeEntry("CN=m3,CN=Users," + BASE, objectClass=["user"], sAMAccountName="m3", sIDHistory=[sid_bytes(PARTNER + "-1200")])]
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: directory([trust("partner.corp", "PARTNER", 3, 0x4 | 0x10)] + users))
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2, stale_days=90)
    rows, findings = cli.audit("10.0.0.10", a)
    priv = {(f.evidence["account"], f.severity) for f in findings if f.check == "trust-sid-history-privileged"}
    assert priv == {("m1", "critical"), ("m2", "high")}  # same-domain DA SID; partner Enterprise Admins SID
    left = [f for f in findings if f.check == "trust-sid-history"][0]
    assert left.severity == "low" and left.evidence["accounts"] == ["m3 (%s-1200)" % PARTNER]
    detail = {r["name"]: r["detail"] for r in rows if r["kind"] == "sid history"}
    assert "this domain!" in detail["m1"] and "partner.corp" in detail["m3"]


def test_needs_account():
    assert cli.main(["10.0.0.10", "-q"]) == 2


# --- final pass: msDS-TrustForestTrustInfo -----------------------------------------------------------------------------------
import struct as _st


def _rec(rtype, flags, data):
    body = _st.pack("<IQB", flags, 0, rtype) + data
    return _st.pack("<I", len(body)) + body


def _s(x):
    b = x.encode()
    return _st.pack("<I", len(b)) + b


def ftinfo():
    sid = bytes([1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]) + _st.pack("<III", 11, 22, 33)
    recs = [_rec(0, 0, _s("partner.com")), _rec(0, 0, _s("com")), _rec(1, 0, _s("legacy.partner.com")),
            _rec(0, 2, _s("old.net")), _rec(2, 1, _st.pack("<I", len(sid)) + sid + _s("partner.com") + _s("PARTNER"))]
    return _st.pack("<II", 1, len(recs)) + b"".join(recs)


def test_parse_ftinfo():
    r = cli.parse_ftinfo(ftinfo())
    assert [(x["type"], x["name"], x["status"]) for x in r] == [
        ("namespace", "partner.com", "enabled"), ("namespace", "com", "enabled"), ("excluded namespace", "legacy.partner.com", "enabled"),
        ("namespace", "old.net", "disabled by admin"), ("domain", "partner.com", "SID disabled by admin")]
    assert r[-1]["sid"] == "S-1-5-21-11-22-33" and r[-1]["netbios"] == "PARTNER"
    assert cli.parse_ftinfo(b"") == [] and cli.parse_ftinfo(_st.pack("<II", 1, 3)) == []


def test_forest_trust_info_rows_and_broad_namespace(monkeypatch):
    t = trust("partner.com", "PARTNER", 2, 0x8 | 0x10)
    t.attrs["msds-trustforesttrustinfo"] = [ftinfo()]
    rows, by = run(monkeypatch, directory([t]))
    ft = [(r["kind"], r["name"]) for r in rows if r["kind"].startswith("forest trust")]
    assert ("forest trust namespace", "com") in ft and ("forest trust excluded namespace", "legacy.partner.com") in ft
    assert by["trust-forest-broad-namespace"].evidence["namespaces"] == ["com"]
