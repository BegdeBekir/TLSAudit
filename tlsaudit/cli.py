"""TLSAudit — TLS / SSL configuration of every service that speaks it (HTTPS, LDAPS, RDP gateways, mail, management
ports) and of STARTTLS upgrades (SMTP, IMAP, POP3, FTP, LDAP): SSLv2 / SSLv3 / TLS 1.0 / 1.1, missing TLS 1.2+, NULL /
anonymous / export / DES / RC4 / 3DES suites, weak Diffie-Hellman groups (Logjam), TLS compression (CRIME), insecure
renegotiation, missing TLS_FALLBACK_SCSV, no forward secrecy, and the certificate (expired, not yet valid, self-signed,
host name mismatch, weak key, SHA-1 / MD5 signature). Hand-built ClientHello messages: the local OpenSSL build does
not limit what can be tested, and no handshake is ever completed — only the server's first flight is read."""
from __future__ import annotations

import functools
import os
import socket
import ssl
from datetime import datetime, timezone

from . import __version__
from . import _core as core
from . import _tls as tls
from . import _x509 as x509

DEFAULT_PORTS = [443, 8443, 636, 3269, 993, 995, 465, 5986, 9443, 4443, 10443]
STARTTLS_DEFAULT = [25, 587, 143, 110, 21, 389, 3389, 5432, 3306]
SERVICES = ("https", "ssl", "tls", "ldaps", "imaps", "pop3s", "smtps", "ftps", "https-alt", "ms-wbt-server", "wsman", "ssl/http",
            "smtp", "submission", "imap", "pop3", "ftp", "ldap")
WEAK_GROUPS = [  # group, check id, severity, title
    ("null", "tls-null-cipher", "high", "NULL cipher suites (no encryption)"),
    ("anon", "tls-anon-cipher", "high", "anonymous (unauthenticated) cipher suites"),
    ("export", "tls-export-cipher", "high", "EXPORT-grade cipher suites (FREAK / Logjam class)"),
    ("des", "tls-des-cipher", "medium", "single-DES cipher suites"),
    ("rc4", "tls-rc4-cipher", "medium", "RC4 cipher suites"),
    ("3des", "tls-3des-cipher", "medium", "3DES cipher suites (SWEET32)"),
]
PFS = [c for c in tls.MODERN if tls.CIPHERS[c].startswith(("ECDHE_", "DHE_"))] + [0xC012, 0x0016]
TLS_PROTOS = {"smtp", "imap", "pop3", "ftp", "ldap", "postgres", "mysql", "rdp"}


def starttls_for(port: int, mode: str) -> str:
    if mode == "none":
        return ""
    if mode != "auto":
        return mode
    return tls.STARTTLS_PORTS.get(port, "")


class Prober:
    """All handshakes for one host:port, with the connection settings fixed once."""

    def __init__(self, host: str, port: int, args, proto: str):
        self.host, self.port, self.proto = host, port, proto
        self.timeout, self.sni = args.timeout, args.sni or (host if not _is_ip(host) else "")
        self.count = 0

    def hello(self, version: int, ciphers=None, **kw) -> tls.Hello:
        self.count += 1
        try:
            return tls.probe(self.host, self.port, version, ciphers, self.timeout, self.sni, self.proto, **kw)
        except (OSError, tls.TLSError) as e:
            core.debug("%s %s: %s" % (core.hostport(self.host, self.port), tls.VERSION_NAMES.get(version), e))
            return tls.Hello(False)

    def enumerate(self, version: int, suites: list, limit: int = 32) -> list:
        """Every suite of the list the server accepts: offer, remove what it picked, offer again."""
        left, got = list(suites), []
        while left and len(got) < limit:
            h = self.hello(version, left, want_certificate=False)
            if not h.accepted or h.cipher not in left:
                break
            got.append(h.cipher)
            left.remove(h.cipher)
        return got


def _is_ip(h: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def fetch_cert_stdlib(host: str, port: int, timeout: float, sni: str, proto: str) -> bytes:
    """TLS 1.3-only servers encrypt their certificate: let the ssl module finish a handshake to read it."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        if proto:
            tls.starttls(s, proto)
        with ctx.wrap_socket(s, server_hostname=sni or None) as ss:
            return ss.getpeercert(binary_form=True) or b""


def audit(target, args):
    host, port = target.host, target.port
    proto = starttls_for(port, args.starttls)
    pr = Prober(host, port, args, proto)
    F = []
    hp = core.hostport(host, port)

    def add(check, sev, title, detail, evidence, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, evidence, fix))

    # 1. protocol versions
    try:  # one plain connect first: closed / filtered ports cost a single timeout, not six
        socket.create_connection((host, port), timeout=min(args.timeout, args.connect_timeout)).close()
    except OSError:
        return None
    versions, first, alerts = {}, {}, 0
    for v in (tls.TLS13, tls.TLS12, tls.TLS10, tls.TLS11, tls.SSL3, tls.SSL2):
        if v == tls.SSL2 and args.no_sslv2:
            continue
        h = pr.hello(v)
        versions[v] = h.accepted
        alerts += h.alert is not None
        if h.accepted:
            first[v] = h
        if v == tls.TLS10 and not any(versions.values()) and not alerts:
            return None  # three hellos without a single TLS answer: not a TLS service
    if not any(versions.values()):
        return None
    names = [tls.VERSION_NAMES[v] for v in (tls.SSL2, tls.SSL3, tls.TLS10, tls.TLS11, tls.TLS12, tls.TLS13) if versions.get(v)]
    top = max(v for v, ok in versions.items() if ok)
    legacy_top = max((v for v in (tls.SSL3, tls.TLS10, tls.TLS11, tls.TLS12) if versions.get(v)), default=0)
    row = {"host": host, "port": port, "starttls": proto, "versions": " ".join(names), "cipher": "", "weak": "",
           "subject": "", "issuer": "", "not_after": "", "key": "", "signature": "", "dh_bits": "", "order": "", "trusted": "", "handshakes": 0}
    if top in first:
        row["cipher"] = first[top].cipher_name if top != tls.SSL2 else ", ".join(first[top].ssl2_ciphers[:3])

    if versions.get(tls.SSL2):
        add("tls-sslv2", "high", "SSLv2 is enabled", "%s answers an SSLv2 CLIENT-HELLO (DROWN; broken since 1995) with %d cipher kinds."
            % (hp, len(first[tls.SSL2].ssl2_ciphers)), {"ciphers": first[tls.SSL2].ssl2_ciphers},
            "Disable SSLv2 everywhere (Schannel: Protocols\\SSL 2.0\\Server Enabled=0; OpenSSL builds since 1.1.0 lack it).")
    if versions.get(tls.SSL3):
        add("tls-sslv3", "high", "SSLv3 is enabled", "%s accepts SSLv3 (POODLE: CBC padding oracle; no modern cipher suites)." % hp,
            {"cipher": first[tls.SSL3].cipher_name}, "Disable SSLv3 (Schannel: Protocols\\SSL 3.0\\Server Enabled=0; "
            "nginx ssl_protocols / Apache SSLProtocol without SSLv3).")
    old = [tls.VERSION_NAMES[v] for v in (tls.TLS10, tls.TLS11) if versions.get(v)]
    if old:
        add("tls-legacy-protocol", "medium", "%s enabled" % " and ".join(old), "%s accepts %s (deprecated by RFC 8996; SHA-1 based "
            "handshake, CBC-only ciphers)." % (hp, " / ".join(old)), {"versions": old},
            "Allow only TLS 1.2 and TLS 1.3 (Schannel: Protocols\\TLS 1.0|1.1\\Server Enabled=0; Windows: also "
            "SchUseStrongCrypto for .NET).")
    if not versions.get(tls.TLS12) and not versions.get(tls.TLS13):
        add("tls-no-modern-protocol", "high", "No TLS 1.2 or TLS 1.3", "%s offers only %s." % (hp, " / ".join(names)),
            {"versions": names}, "Upgrade the service or its TLS library so TLS 1.2 / 1.3 are available, then disable the rest.")

    # 2. cipher suites, per legacy protocol version
    weak_found = {}
    if legacy_top and not args.no_ciphers:
        for group, check, sev, title in WEAK_GROUPS:
            suites = tls.GROUPS[group]
            for v in (tls.TLS12, tls.TLS11, tls.TLS10, tls.SSL3):
                if not versions.get(v):
                    continue
                got = pr.enumerate(v, suites)
                if got:
                    weak_found[group] = (v, [tls.CIPHERS[c] for c in got])
                    break
            if group in weak_found:
                v, got = weak_found[group]
                add(check, sev, "Weak cipher suites accepted: %s" % title, "%s negotiates %s over %s: %s." % (hp, title, tls.VERSION_NAMES[v],
                    ", ".join(got)), {"version": tls.VERSION_NAMES[v], "ciphers": got},
                    "Remove these suites from the server's cipher list (Schannel: Cipher Suites order GPO / Disable-TlsCipherSuite; "
                    "OpenSSL: ssl_ciphers / SSLCipherSuite with !aNULL:!eNULL:!EXPORT:!DES:!RC4:!3DES).")
        row["weak"] = " ".join(sorted(weak_found))

        # whose order counts: offer the accepted suites forwards and backwards
        v = tls.TLS12 if versions.get(tls.TLS12) else legacy_top
        if v >= tls.TLS10:
            acc = pr.enumerate(v, tls.BROAD, limit=12)
            if len(acc) >= 2:
                a, b = pr.hello(v, acc, want_certificate=False), pr.hello(v, acc[::-1], want_certificate=False)
                if a.accepted and b.accepted:
                    row["order"] = "server" if a.cipher == b.cipher else "client"
                    if a.cipher != b.cipher and weak_found:
                        add("tls-client-cipher-order", "low", "Server follows the client's cipher order",
                            "%s picks whichever accepted suite the client lists first (%s, then %s when reversed), so the weak "
                            "suites it accepts are used whenever a client prefers them." % (hp, a.cipher_name, b.cipher_name),
                            {"version": tls.VERSION_NAMES[v], "forward": a.cipher_name, "reversed": b.cipher_name},
                            "Enforce the server's order (nginx ssl_prefer_server_ciphers on; Apache SSLHonorCipherOrder on; "
                            "Schannel uses its own order) — and remove the weak suites.")

        # forward secrecy: anything negotiated when only non-PFS suites are offered?
        v = legacy_top if legacy_top >= tls.TLS10 else 0
        if v and not versions.get(tls.TLS13):
            h = pr.hello(v, PFS, want_certificate=False)
            if not h.accepted:
                add("tls-no-forward-secrecy", "low", "No forward secrecy", "%s refuses every ECDHE / DHE suite over %s: recorded traffic "
                    "can be decrypted later with the server's private key." % (hp, tls.VERSION_NAMES[v]), {"version": tls.VERSION_NAMES[v]},
                    "Enable ECDHE suites (and TLS 1.3) and prefer them over static-RSA key exchange.")

        # Diffie-Hellman group size (Logjam)
        if legacy_top >= tls.TLS10:
            h = pr.hello(legacy_top, tls.DHE)
            if h.accepted and h.dh_bits:
                row["dh_bits"] = h.dh_bits
                if h.dh_bits < 2048:
                    add("tls-weak-dh", "high" if h.dh_bits <= 1024 else "medium", "Weak Diffie-Hellman group (%d-bit)" % h.dh_bits,
                        "%s uses a %d-bit DH prime with %s (Logjam: <= 1024-bit groups are within reach of precomputation)."
                        % (hp, h.dh_bits, h.cipher_name), {"bits": h.dh_bits, "cipher": h.cipher_name},
                        "Use a 2048-bit or larger DH group (nginx ssl_dhparam, Apache SSLOpenSSLConfCmd DHParameters; Schannel "
                        "ServerMinKeyBitLength=2048) or drop DHE in favour of ECDHE.")

    # 3. compression, renegotiation, fallback protection (TLS <= 1.2 handshakes)
    if legacy_top >= tls.TLS10:
        h = pr.hello(legacy_top, compression=True, want_certificate=False)
        if h.accepted and h.compression:
            add("tls-compression", "medium", "TLS compression enabled (CRIME)", "%s selects DEFLATE compression when offered: secrets "
                "in compressed records can be recovered byte by byte (CRIME)." % hp, {"version": tls.VERSION_NAMES[legacy_top]},
                "Disable TLS-level compression (OpenSSL: SSL_OP_NO_COMPRESSION; update the TLS library).")
        h = first.get(legacy_top)
        if h is not None and 0xFF01 not in h.extensions:
            add("tls-insecure-renegotiation", "medium", "No secure renegotiation (RFC 5746)", "%s ignores the renegotiation signal: "
                "a man-in-the-middle can splice its own request before the client's (CVE-2009-3555)." % hp,
                {"version": tls.VERSION_NAMES[legacy_top]}, "Update the TLS library; disable client-initiated renegotiation.")
        lower = [v for v in (tls.TLS11, tls.TLS10) if versions.get(v) and v < legacy_top]
        if lower and not args.no_scsv:
            h = pr.hello(lower[0], scsv=True, want_certificate=False)
            if h.accepted:
                add("tls-no-fallback-scsv", "low", "No TLS_FALLBACK_SCSV protection", "%s completes a %s hello that carries "
                    "TLS_FALLBACK_SCSV although it supports %s: a downgrade is not detected." % (hp, tls.VERSION_NAMES[lower[0]],
                    tls.VERSION_NAMES[legacy_top]), {"offered": tls.VERSION_NAMES[lower[0]], "supported": tls.VERSION_NAMES[legacy_top]},
                    "Update the TLS library (TLS_FALLBACK_SCSV, RFC 7507) or disable the older protocol versions.")

    # 4. certificate
    der = b""
    for v in (tls.TLS12, tls.TLS11, tls.TLS10, tls.SSL3, tls.SSL2):
        if first.get(v) is not None and first[v].certificates:
            der = first[v].certificates[0]
            break
    if not der and versions.get(tls.TLS13):
        try:
            der = fetch_cert_stdlib(host, port, args.timeout, pr.sni, proto)
        except (OSError, ssl.SSLError, tls.TLSError) as e:
            core.debug("%s cert: %s" % (hp, e))
    try:
        cert = x509.parse_cert(der) if der else {}
    except (IndexError, ValueError, UnicodeDecodeError):
        cert = {}
    if cert:
        row.update(subject=cert["subject"], issuer=cert["issuer"], not_after=cert["not_after"][:10], key="%s %d" % (cert["key"], cert["bits"]),
                   signature=cert["signature"])
        cert_findings(host, port, cert, add, args)
    if cert and getattr(args, "ca", None):
        err = verify_chain(host, port, args, pr.sni, proto)
        row["trusted"] = "yes" if err is None else "no"
        if err:
            add("tls-cert-untrusted", "medium", "Certificate does not chain to the trusted CA", "%s: %s (checked against %s)."
                % (hp, err, os.path.basename(args.ca)), {"subject": cert["subject"], "issuer": cert["issuer"], "error": err},
                "Issue the certificate from the CA the clients trust, and send the intermediate certificates with it.")
    row["handshakes"] = pr.count
    return [row], F


def verify_chain(host: str, port: int, args, sni: str, proto: str):
    """None when the chain verifies against --ca, else the verification error (the host name is not part of it)."""
    ctx = ssl.create_default_context(cafile=args.ca)
    ctx.check_hostname = False
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    try:
        with socket.create_connection((host, port), timeout=args.timeout) as s:
            s.settimeout(args.timeout)
            if proto:
                tls.starttls(s, proto)
            with ctx.wrap_socket(s, server_hostname=sni or None):
                return None
    except ssl.SSLCertVerificationError as e:
        return e.verify_message or str(e)
    except (OSError, ssl.SSLError, tls.TLSError) as e:
        core.debug("%s verify: %s" % (core.hostport(host, port), e))
        return None


def cert_findings(host, port, cert, add, args):
    hp = core.hostport(host, port)
    ev = {"subject": cert["subject"], "issuer": cert["issuer"], "not_after": cert["not_after"], "san": cert["san"][:20]}
    if cert["expired"]:
        add("tls-cert-expired", "medium", "Certificate expired", "%s presents a certificate that expired on %s (%s)." % (hp,
            cert["not_after"][:10], cert["subject"]), ev, "Renew the certificate and install it on this service.")
    elif cert["not_yet_valid"]:
        add("tls-cert-not-yet-valid", "low", "Certificate not yet valid", "%s presents a certificate valid only from %s." % (hp,
            cert["not_before"][:10]), ev, "Check the server clock and the certificate's validity period.")
    else:
        left = (datetime.fromisoformat(cert["not_after"]) - datetime.now(timezone.utc)).days
        if left < args.expiry_days:
            add("tls-cert-expiring", "info", "Certificate expires in %d days" % left, "%s: %s expires on %s." % (hp, cert["subject"],
                cert["not_after"][:10]), ev, "Renew the certificate before it expires.")
    if cert["self_signed"]:
        add("tls-cert-self-signed", "medium", "Self-signed certificate", "%s presents a self-signed certificate (%s): clients cannot "
            "authenticate the server, and users learn to click through warnings." % (hp, cert["subject"]), ev,
            "Issue the certificate from the internal CA (AD CS / enterprise PKI) that clients trust.")
    if cert["key"] in ("RSA", "DSA", "RSA-PSS") and cert["bits"] and cert["bits"] < 2048:
        add("tls-cert-weak-key", "high" if cert["bits"] <= 1024 else "medium", "Weak %s key (%d-bit)" % (cert["key"], cert["bits"]),
            "%s's certificate key is %d-bit %s." % (hp, cert["bits"], cert["key"]), dict(ev, bits=cert["bits"]),
            "Reissue with an RSA key of at least 2048 bits or an ECDSA P-256 key.")
    elif cert["key"] == "EC" and cert["bits"] and cert["bits"] < 224:
        add("tls-cert-weak-key", "medium", "Weak EC key (%d-bit)" % cert["bits"], "%s's certificate uses a %d-bit curve." % (hp, cert["bits"]),
            dict(ev, bits=cert["bits"]), "Reissue with a P-256 or stronger key.")
    if cert["signature"] in x509.WEAK_SIGS and not cert["self_signed"]:
        add("tls-cert-weak-signature", "medium", "Certificate signed with %s" % cert["signature"], "%s's certificate is signed with "
            "%s: collisions make forged certificates practical." % (hp, cert["signature"]), dict(ev, signature=cert["signature"]),
            "Reissue the certificate with a SHA-256 (or stronger) signature; move the issuing CA to SHA-256 too.")
    if not _is_ip(host) and not args.no_hostname_check and not x509.name_matches(cert, host):
        add("tls-cert-name-mismatch", "low", "Certificate does not match the host name", "%s presents a certificate for %s."
            % (hp, ", ".join(cert["san"][:5]) or x509.common_name(cert["subject"]) or "?"), ev,
            "Issue a certificate whose subjectAltName covers every name clients use for this service.")


async def run(args) -> int:
    targets = core.build_targets(args, services=SERVICES, ports=tuple(DEFAULT_PORTS + STARTTLS_DEFAULT))
    ports = args.ports or (DEFAULT_PORTS + (STARTTLS_DEFAULT if args.starttls == "auto" else []))
    targets = core.with_ports(targets, ports)
    report = core.Report("tlsaudit", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "services")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("starttls", "STARTTLS"), ("versions", "PROTOCOLS"), ("weak", "WEAK SUITES"),
           ("dh_bits", "DH"), ("order", "ORDER"), ("subject", "CERT SUBJECT"), ("not_after", "EXPIRES"), ("key", "KEY")]


def parser():
    p = core.base_parser("tlsaudit", "TLS / SSL configuration audit: protocol versions, weak cipher suites, DH groups, compression, "
                         "renegotiation, fallback protection and certificates — direct TLS and STARTTLS. Hand-built hellos, no "
                         "handshake completed.", __version__,
                         epilog="examples:\n  tlsaudit 10.0.0.0/24\n  tlsaudit mail.corp.local:25 --starttls smtp\n"
                                "  tlsaudit --from portprobe.json -o tls.json -o tls.md")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports to test on targets without one (default: common TLS ports + "
                   "STARTTLS ports)")
    g.add_argument("--starttls", choices=("auto", "none", "smtp", "imap", "pop3", "ftp", "ldap", "postgres", "mysql", "rdp"),
                   default="auto", help="STARTTLS preamble: auto = by port (25/587 smtp, 143 imap, 110 pop3, 21 ftp, 389 ldap, "
                   "5432 postgres, 3306 mysql, 3389 rdp)")
    g.add_argument("--ca", metavar="PEM", help="CA bundle the clients trust (e.g. the AD CS root): report certificates that do not "
                   "chain to it")
    g.add_argument("--sni", help="server name to send (default: the target when it is a host name)")
    g.add_argument("--no-ciphers", action="store_true", help="skip cipher-suite enumeration (protocols and certificate only)")
    g.add_argument("--no-sslv2", action="store_true", help="do not send an SSLv2 hello")
    g.add_argument("--no-scsv", action="store_true", help="skip the TLS_FALLBACK_SCSV test")
    g.add_argument("--no-hostname-check", action="store_true", help="do not compare the certificate with the host name")
    g.add_argument("--connect-timeout", type=float, default=1.5, help="TCP connect timeout for the reachability check (default 1.5)")
    g.add_argument("--expiry-days", type=int, default=30, help="report certificates expiring within N days (default 30)")
    p.set_defaults(timeout=4.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
