"""TrustAudit — Active Directory trusts and what crosses them: every trust with its direction, type, transitivity,
SID filtering, selective authentication, TGT delegation and encryption; stale trusts whose password no longer
rotates; the domains of the forest; foreign principals sitting in privileged groups; and SID history on accounts
(same-domain or privileged SIDs are a classic persistence backdoor). Read-only LDAP."""
from __future__ import annotations

import functools
import struct
from datetime import datetime, timezone

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _ldap as L
from . import _sd as SD

DIRECTION = {0: "disabled", 1: "inbound", 2: "outbound", 3: "two-way"}
TYPE = {1: "downlevel (NT4)", 2: "Active Directory", 3: "MIT Kerberos realm", 4: "DCE"}
NON_TRANSITIVE, UPLEVEL_ONLY, QUARANTINED, FOREST_TRANSITIVE = 0x1, 0x2, 0x4, 0x8
CROSS_ORG, WITHIN_FOREST, TREAT_AS_EXTERNAL, USES_RC4 = 0x10, 0x20, 0x40, 0x80
NO_TGT_DELEGATION, PIM_TRUST, ENABLE_TGT_DELEGATION = 0x200, 0x400, 0x800
ATTR_NAMES = {NON_TRANSITIVE: "non-transitive", UPLEVEL_ONLY: "uplevel-only", QUARANTINED: "quarantined (SID filtering)",
              FOREST_TRANSITIVE: "forest", CROSS_ORG: "selective authentication", WITHIN_FOREST: "within forest",
              TREAT_AS_EXTERNAL: "treat as external (SID history allowed)", USES_RC4: "uses RC4", NO_TGT_DELEGATION: "no TGT delegation",
              PIM_TRUST: "PIM trust", ENABLE_TGT_DELEGATION: "TGT delegation enabled"}
ENC_AES = 0x8 | 0x10
PRIV_RIDS = {500, 502, 512, 516, 517, 518, 519, 520, 526, 527, 498, 521}
PRIV_BUILTIN = {"S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"}


TLN_FLAGS = {1: "disabled (new)", 2: "disabled by admin", 4: "disabled (conflict)"}
DOM_FLAGS = {1: "SID disabled by admin", 2: "SID disabled (conflict)", 4: "NetBIOS disabled by admin", 8: "NetBIOS disabled (conflict)"}


def parse_ftinfo(blob: bytes) -> list[dict]:
    """msDS-TrustForestTrustInfo (MS-ADTS 6.1.6.9.3): the partner forest's name suffixes (TLN), excluded suffixes (TLN-EX)
    and domains (SID, DNS, NetBIOS) with their enable / disable flags."""
    out = []
    if len(blob) < 8:
        return out
    _ver, count = struct.unpack_from("<II", blob, 0)
    p = 8
    for _ in range(count):
        if p + 4 > len(blob):
            break
        ln = struct.unpack_from("<I", blob, p)[0]
        rec = blob[p + 4:p + 4 + ln]
        p += 4 + ln
        if len(rec) < 13:
            continue
        flags, rtype = struct.unpack_from("<I", rec, 0)[0], rec[12]
        q = 13
        try:
            if rtype in (0, 1):
                n = struct.unpack_from("<I", rec, q)[0]
                name = rec[q + 4:q + 4 + n].decode("utf-8", "replace")
                out.append({"type": "namespace" if rtype == 0 else "excluded namespace", "name": name, "flags": flags,
                            "status": ", ".join(v for k, v in TLN_FLAGS.items() if flags & k) or "enabled"})
            elif rtype == 2:
                n = struct.unpack_from("<I", rec, q)[0]
                sid = L.sid_to_str(rec[q + 4:q + 4 + n]) if n else ""
                q += 4 + n
                n = struct.unpack_from("<I", rec, q)[0]
                dns = rec[q + 4:q + 4 + n].decode("utf-8", "replace")
                q += 4 + n
                n = struct.unpack_from("<I", rec, q)[0]
                nb = rec[q + 4:q + 4 + n].decode("utf-8", "replace")
                out.append({"type": "domain", "name": dns, "netbios": nb, "sid": sid, "flags": flags,
                            "status": ", ".join(v for k, v in DOM_FLAGS.items() if flags & k) or "enabled"})
        except (struct.error, ValueError, IndexError):
            continue
    return out


def kind_of_trust(attrs: int, ttype: int) -> str:
    if ttype == 3:
        return "realm"
    if attrs & WITHIN_FOREST:
        return "intra-forest"
    if attrs & FOREST_TRANSITIVE:
        return "forest"
    return "external"


def enc_names(v: int) -> str:
    names = [n for bit, n in ((0x1, "DES-CBC-CRC"), (0x2, "DES-CBC-MD5"), (0x4, "RC4"), (0x8, "AES128"), (0x10, "AES256")) if v & bit]
    return "/".join(names) or "not set (RC4)"


def rid(sid: str) -> int:
    try:
        return int(sid.rsplit("-", 1)[1])
    except (ValueError, IndexError):
        return -1


class Audit:
    def __init__(self, host, c, d: ad.Domain, args) -> None:
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.now = datetime.now(timezone.utc)
        self.partners: dict = {}  # domain SID -> partner name

    def row(self, kind, name, direction="", ttype="", detail="", **extra):
        r = {"host": self.host, "domain": self.d.dns, "kind": kind, "name": name, "direction": direction, "type": ttype, "detail": detail}
        r.update(extra)
        self.rows.append(r)

    def find(self, check, title, sev, detail, fix, ev):
        self.findings.append(core.Finding(self.host, 389, check, title, sev, detail, ev, fix))

    def run(self) -> None:
        self.forest()
        trusts = self.c.search("CN=System," + self.d.base, "(objectClass=trustedDomain)",
                               ["trustPartner", "flatName", "trustDirection", "trustType", "trustAttributes", "securityIdentifier",
                                "msDS-SupportedEncryptionTypes", "whenCreated", "whenChanged", "msDS-TrustForestTrustInfo"],
                               L.ONELEVEL, 0)
        accounts = {}
        try:
            for e in self.c.search(self.d.base, "(userAccountControl:1.2.840.113556.1.4.803:=2048)", ["sAMAccountName", "pwdLastSet"]):
                accounts[e.get("sAMAccountName").rstrip("$").upper()] = e
        except L.LDAPError as e:
            core.debug("trust accounts: %s" % e)
        for t in trusts:
            self.trust(t, accounts)
        if not trusts:
            self.row("trust", "(none)", detail="this domain has no trust objects")
        self.foreign_members()
        self.sid_history()

    def forest(self) -> None:
        try:
            for e in self.c.search("CN=Partitions," + self.d.config, "(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2))",
                                   ["dnsRoot", "nETBIOSName", "nCName"], L.ONELEVEL, 0):
                me = e.get("nCName").lower() == self.d.base.lower()
                self.row("forest domain", e.get("dnsRoot"), detail="%s%s" % (e.get("nETBIOSName"), " (this domain)" if me else ""))
        except L.LDAPError as e:
            core.debug("partitions: %s" % e)

    def trust(self, t, accounts) -> None:
        name, flat = t.get("trustPartner"), t.get("flatName")
        direction, ttype, attrs = t.int("trustDirection"), t.int("trustType"), t.int("trustAttributes")
        enc = t.int("msDS-SupportedEncryptionTypes")
        sid = L.sid_to_str(t.bytes("securityIdentifier")) if t.bytes("securityIdentifier") else ""
        if sid:
            self.partners[sid] = name
        kind = kind_of_trust(attrs, ttype)
        incoming = direction in (2, 3)  # this domain trusts the partner: partner accounts can authenticate here
        sidf = "n/a" if kind in ("realm", "intra-forest") or not incoming else \
            ("on" if (kind == "external" and attrs & QUARANTINED) or (kind == "forest" and not attrs & TREAT_AS_EXTERNAL) else
             "partial (SID history allowed)" if kind == "forest" else "off")
        selective = bool(attrs & CROSS_ORG)
        tgt = bool(attrs & ENABLE_TGT_DELEGATION)
        rc4 = attrs & USES_RC4 or not enc & ENC_AES
        age = None
        acct = accounts.get((flat or "").upper())
        if acct is not None:
            age = ad.age_days(acct.get("pwdLastSet"), self.now)
        if age is None:
            wc = L.filetime(t.get("whenChanged")) if t.get("whenChanged", "").isdigit() else gentime(t.get("whenChanged"))
            age = (self.now - wc).days if wc else None
        flags = [n for bit, n in ATTR_NAMES.items() if attrs & bit]
        detail = "%s trust; SID filtering %s; selective auth %s; encryption %s%s" % (
            kind, sidf, "on" if selective else ("off" if incoming and kind in ("external", "forest") else "n/a"), enc_names(enc),
            "; TGT delegation ENABLED" if tgt else "")
        self.row("trust", name, DIRECTION.get(direction, str(direction)), TYPE.get(ttype, str(ttype)), detail, flat_name=flat, sid=sid,
                 trust_kind=kind, attributes=flags, sid_filtering=sidf, selective_auth=selective, tgt_delegation=tgt,
                 encryption=enc_names(enc), password_age_days=age)
        ev = {"partner": name, "flat_name": flat, "sid": sid, "direction": DIRECTION.get(direction), "attributes": flags}
        ft = parse_ftinfo(t.bytes("msDS-TrustForestTrustInfo")) if t.bytes("msDS-TrustForestTrustInfo") else []
        for r in ft:
            self.row("forest trust " + r["type"], r["name"], detail="%s%s" % (
                r["status"], " (NetBIOS %s, %s)" % (r.get("netbios"), r.get("sid")) if r["type"] == "domain" else ""), partner=name)
        broad = [r["name"] for r in ft if r["type"] == "namespace" and r["status"] == "enabled" and "." not in r["name"].strip("*.")]
        if broad and incoming:
            self.find("trust-forest-broad-namespace", "Forest trust with %s routes a whole top-level namespace" % name, "low",
                      "The forest trust info for %s claims the single-label suffix(es) %s: every name under it is routed to and "
                      "authenticated by the partner forest, including names this organisation may own later." % (name, ", ".join(broad)),
                      "Disable the broad top-level name in the trust's name suffix routing (Active Directory Domains and Trusts > "
                      "Properties > Name Suffix Routing) and keep only the partner's own suffixes.", dict(ev, namespaces=broad))
        if ft:
            ev["forest_trust_info"] = [{k: v for k, v in r.items() if k != "flags"} for r in ft]
        where = "%s trust with %s (%s, %s)" % (kind, name, DIRECTION.get(direction, "?"), TYPE.get(ttype, "?"))
        if direction == 0:
            return
        if incoming and kind == "external" and sidf == "off":
            self.find("trust-sid-filtering-off", "SID filtering disabled on the external trust with %s" % name, "high",
                      "The %s does not have the QUARANTINED_DOMAIN attribute: SIDs in the SID history of %s accounts are accepted here, "
                      "so whoever administers %s can forge a ticket carrying this domain's Domain Admins (or any) SID." % (where, name, name),
                      "Enable SID filtering: netdom trust %s /domain:%s /quarantine:yes." % (self.d.dns, name), ev)
        if incoming and kind == "forest" and attrs & TREAT_AS_EXTERNAL:
            self.find("trust-sid-history-enabled", "SID history accepted over the forest trust with %s" % name, "high",
                      "The %s has TREAT_AS_EXTERNAL (netdom /enablesidhistory:yes): SIDs with RID >= 1000 from this forest in a %s "
                      "account's SID history are honoured, so an admin of %s can impersonate any non-built-in group here "
                      "(including custom admin groups)." % (where, name, name),
                      "Disable it once migrations are over: netdom trust %s /domain:%s /enablesidhistory:no." % (self.d.dns, name), ev)
        if tgt:
            self.find("trust-tgt-delegation", "TGT delegation enabled across the trust with %s" % name, "high",
                      "The %s has CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION: TGTs are forwarded to unconstrained-delegation hosts on the "
                      "other side, so coercing a DC here to authenticate to such a host hands over the DC's TGT." % where,
                      "netdom trust %s /domain:%s /EnableTGTDelegation:no (the post-2019 default)." % (self.d.dns, name), ev)
        if incoming and kind in ("external", "forest") and not selective:
            self.find("trust-no-selective-auth", "No selective authentication on the trust with %s" % name, "low",
                      "Every %s account counts as an Authenticated User here (%s): it can log on to any computer that allows "
                      "Authenticated Users and read the directory." % (name, where),
                      "Use selective authentication and grant 'Allowed to Authenticate' only on the servers the partner needs.", ev)
        if rc4 and kind != "intra-forest":
            self.find("trust-rc4", "Trust with %s uses RC4 keys" % name, "low",
                      "The %s supports %s: inter-realm tickets are RC4-encrypted, which is weaker and easier to crack offline when "
                      "the trust key is captured." % (where, enc_names(enc)),
                      "Enable AES on the trust (ksetup /setenctypeattr or the trust's 'supports AES' option) on both sides.",
                      {**ev, "msDS-SupportedEncryptionTypes": enc})
        if age is not None and age > self.args.stale_days:
            self.find("trust-stale", "Trust with %s has not rotated its password for %d days" % (name, age), "low",
                      "Trust passwords change every 30 days while both sides are reachable. %d days without a change suggests the "
                      "partner is gone or broken; the trust still lets its accounts in if it comes back (or is rebuilt by someone "
                      "else with that name)." % age, "Remove trusts that are no longer used.", {**ev, "password_age_days": age})
        if kind == "intra-forest":
            self.row("note", name, detail="intra-forest trust: no SID filtering by design — the forest, not the domain, is the security "
                                          "boundary; any domain admin of the forest can become Enterprise Admin")

    def foreign_members(self) -> None:
        try:
            fsps = self.c.search("CN=ForeignSecurityPrincipals," + self.d.base, "(objectClass=foreignSecurityPrincipal)",
                                 ["cn", "objectSid", "memberOf"], L.ONELEVEL, 0)
        except L.LDAPError as e:
            core.debug("FSPs: %s" % e)
            return
        tier0 = {}
        for name in ad.PRIVILEGED:
            dn = ad.group_dn(self.c, self.d, name)
            if dn:
                tier0[dn.lower()] = name
        for f in fsps:
            sid = L.sid_to_str(f.bytes("objectSid")) if f.bytes("objectSid") else f.get("cn")
            if not sid.startswith("S-1-5-21-"):
                continue  # well-known SIDs (Authenticated Users, Interactive ...) are stored as FSPs too
            dom = sid.rsplit("-", 1)[0]
            partner = self.partners.get(dom, "unknown domain %s" % dom)
            groups = f.all("memberOf")
            if not groups:
                continue
            priv = [tier0[g.lower()] for g in groups if g.lower() in tier0]
            self.row("foreign member", sid, detail="from %s, member of %s" % (partner, ", ".join(g.split(",")[0][3:] for g in groups)))
            if priv:
                self.find("trust-foreign-admin", "Account from %s in %s" % (partner, ", ".join(priv)), "high",
                          "Foreign principal %s (from %s) is a member of %s in %s: whoever controls that account in the other "
                          "domain is an administrator here, and the other domain's admins control the account." % (
                              sid, partner, ", ".join(priv), self.d.dns),
                          "Remove foreign principals from privileged groups; administer each domain with its own accounts.",
                          {"sid": sid, "partner": partner, "groups": priv})

    def sid_history(self) -> None:
        try:
            ents = self.c.search(self.d.base, "(sIDHistory=*)", ["sAMAccountName", "sIDHistory", "objectClass"])
        except L.LDAPError as e:
            core.debug("sIDHistory: %s" % e)
            return
        leftovers = []
        for e in ents:
            name = e.get("sAMAccountName") or e.dn
            for raw in e.raw("sIDHistory"):
                sid = L.sid_to_str(raw)
                same = sid.startswith(self.d.sid + "-")
                priv = (sid.startswith("S-1-5-21-") and rid(sid) in PRIV_RIDS) or sid in PRIV_BUILTIN
                what = SD.sid_name(sid, self.d.sid) if same else sid
                self.row("sid history", name, detail="%s%s" % (what, " (this domain!)" if same else " (from %s)" %
                                                                 self.partners.get(sid.rsplit("-", 1)[0], "another domain")))
                if same or priv:
                    self.find("trust-sid-history-privileged", "%s carries %s in its SID history" % (name, what if same else sid),
                              "critical" if same or sid in PRIV_BUILTIN else "high",
                              "%s has %s in sIDHistory%s. The SID is added to every ticket of the account, so it acts as that %s "
                              "without being a visible member — a well-known persistence technique (mimikatz misc::addsid)." % (
                                  name, sid, " — a SID of this very domain, which a genuine migration never produces" if same else
                                  " — a privileged SID of another domain (RID %d)" % rid(sid), "group or account"),
                              "Clear sIDHistory on the account (Get-ADUser ... | Set-ADUser -Remove @{sIDHistory=...}) and investigate "
                              "who set it.", {"account": name, "sid": sid, "same_domain": same})
                else:
                    leftovers.append("%s (%s)" % (name, sid))
        if leftovers:
            self.find("trust-sid-history", "%d account(s) still carry SID history" % len(leftovers), "low",
                      "Migration leftovers: %s. They keep access paths into the old domain's resources alive and widen what a stolen "
                      "account can reach." % ", ".join(leftovers[:20]),
                      "Clear sIDHistory once the migration is finished and resources are re-permissioned.", {"accounts": leftovers})


def gentime(v: str):
    try:
        return datetime.strptime(v[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def audit(host: str, args):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.run()
    except (L.LDAPError, struct.error) as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("trustaudit: an account is needed (-u / -p or -H)", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos"), ports=(389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))[:1]
    report = core.Report("trustaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 2, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("trustaudit: could not bind to LDAP on %s — use --debug" % ", ".join(hosts), False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("kind", "KIND"), ("name", "NAME"), ("direction", "DIRECTION"), ("type", "TYPE"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("trustaudit", "AD trusts (direction, type, SID filtering, selective auth, TGT delegation, encryption, "
                         "staleness), forest domains, foreign principals in privileged groups and SID history.", __version__,
                         epilog="examples:\n  trustaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  trustaudit 10.0.0.10 -u alice -H <NT hash> -d CORP -o trusts.json")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--stale-days", type=int, default=90, help="report trusts whose password is older than N days (default %(default)s)")
    p.set_defaults(timeout=15.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
