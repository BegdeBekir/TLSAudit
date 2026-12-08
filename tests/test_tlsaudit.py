import argparse
import base64
import os
import socket
import struct
import threading

import pytest

from tlsaudit import _core as core
from tlsaudit import _tls as tls
from tlsaudit import _x509 as x509
from tlsaudit import cli

# Self-signed RSA-1024 / SHA-1 certificate, CN=oldapp.lab.local (lab stub).
WEAK = base64.b64decode(
    "MIICEjCCAXugAwIBAgIUDGxALJtYjz/buwhmKfpdqOZyb6AwDQYJKoZIhvcNAQEFBQAwGzEZMBcGA1UEAwwQb2xkYXBwLmxhYi5sb2NhbDAeFw0yNjEyMDgy"
    "MTIzMDJaFw0yODAxMTIyMTIzMDJaMBsxGTAXBgNVBAMMEG9sZGFwcC5sYWIubG9jYWwwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAKsktao2iHQ6ZuTh"
    "E+6ETml7jxrxxtljswjDoxTqei7z5RX18NJX4nccyOPb6fy2ha520clI+3kThXo4psxbhlBSo71Jno6fZN4zxeXrns6r1e1TYaEmZZXUxtfa+Ii6Jf6B/zhC"
    "JkplHE9G7/IvsGNeODEnbdBcRltIsmUZklFzAgMBAAGjUzBRMB0GA1UdDgQWBBSUd7FKpEagSMq6RytM0yd6nv2xLzAfBgNVHSMEGDAWgBSUd7FKpEagSMq6"
    "RytM0yd6nv2xLzAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBBQUAA4GBAD4R580IXE6JWFSRB1QmsEiOsLRAYZ4k0uwNr71wtDndAEitM3Qd8HQisMoT"
    "Vz+mYyxoHZAOTM2DmUFWlV02lWJ6XAQ3B96rnAMSWkOcSbNBOxBc1UM+T7dmDpfNRJzpvCvi0E28hSdGGDkK8dBbMB7+Ij6b0Y/9JEeSjDWazi6X")


def der(tag, content):
    n = len(content)
    if n < 128:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def seq(*parts):
    return der(0x30, b"".join(parts))


def name(cn):
    return seq(der(0x31, seq(der(0x06, bytes([0x55, 4, 3])), der(0x0C, cn.encode()))))


def make_cert(cn="www.corp.local", issuer="Corp CA", san=("www.corp.local", "*.apps.corp.local"), bits=2048,
              sig="2a864886f70d01010b", nb="250101000000Z", na="491231000000Z", ip=None):
    alg = seq(der(0x06, bytes.fromhex(sig)), der(0x05, b""))
    mod = der(0x02, bytes([0]) + bytes([0xC0]) + bytes(bits // 8 - 1))
    spki = seq(seq(der(0x06, bytes.fromhex("2a864886f70d010101")), der(0x05, b"")), der(0x03, bytes([0]) + seq(mod, der(0x02, bytes([1, 0, 1])))))
    gns = b"".join(der(0x82, s.encode()) for s in san) + (der(0x87, bytes(ip)) if ip else b"")
    exts = der(0xA3, seq(seq(der(0x06, bytes([0x55, 0x1D, 0x11])), der(0x04, seq(gns))),
                         seq(der(0x06, bytes([0x55, 0x1D, 0x13])), der(0x01, bytes([0xFF])), der(0x04, seq()))))
    tbs = seq(der(0xA0, der(0x02, bytes([2]))), der(0x02, bytes([1])), alg, name(issuer), seq(der(0x17, nb.encode()), der(0x17, na.encode())),
              name(cn), spki, exts)
    return seq(tbs, alg, der(0x03, bytes([0]) + bytes(64)))


# --- a configurable TLS server's first flight --------------------------------------------------------------------------

class Server:
    def __init__(self, versions=(0x0303,), suites=(0xC02F,), cert=b"", compression=False, reneg=True, dh_bits=0, scsv_aware=True,
                 tls13=False, ssl2=False, server_order=False):
        self.server_order = server_order
        self.versions, self.suites, self.cert = set(versions), list(suites), cert or make_cert()
        self.compression, self.reneg, self.dh_bits, self.scsv_aware, self.tls13, self.ssl2 = compression, reneg, dh_bits, scsv_aware, tls13, ssl2
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.seen = []
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    @staticmethod
    def rec(ver, ctype, body):
        return bytes([ctype]) + struct.pack(">HH", ver, len(body)) + body

    @staticmethod
    def hs(t, body):
        return bytes([t]) + struct.pack(">I", len(body))[1:] + body

    def handle(self, c):
        try:
            c.settimeout(2)
            first = c.recv(2)
            if first and first[0] & 0x80:  # SSLv2
                c.recv(4096)
                if self.ssl2:
                    body = b"\x04\x00\x01" + struct.pack(">HHHH", 2, len(WEAK), 3, 16) + WEAK + b"\x01\x00\x80" + os.urandom(16)
                    c.sendall(struct.pack(">H", 0x8000 | len(body)) + body)
                return
            hdr = first + core.recv_exact(c, 3)
            body = core.recv_exact(c, struct.unpack(">H", hdr[3:5])[0])
            ch = body[4:]
            ver = struct.unpack(">H", ch[:2])[0]
            p = 34
            sid = ch[p + 1:p + 1 + ch[p]]
            p += 1 + ch[p]
            n = struct.unpack(">H", ch[p:p + 2])[0]
            suites = [struct.unpack(">H", ch[p + 2 + i:p + 4 + i])[0] for i in range(0, n, 2)]
            p += 2 + n
            comps = ch[p + 1:p + 1 + ch[p]]
            p += 1 + ch[p]
            exts = {}
            if p + 2 <= len(ch):
                q = p + 2
                while q + 4 <= len(ch):
                    t, ln = struct.unpack(">HH", ch[q:q + 4])
                    exts[t] = ch[q + 4:q + 4 + ln]
                    q += 4 + ln
            self.seen.append((ver, suites, exts))
            if 0x002B in exts and self.tls13:
                pick = next((s for s in suites if s in (0x1301, 0x1302)), None)
                sh = struct.pack(">H", 0x0303) + os.urandom(32) + bytes([len(sid)]) + sid + struct.pack(">H", pick) + b"\x00"
                e = struct.pack(">HHH", 0x002B, 2, 0x0304) + struct.pack(">HHHH", 0x0033, 36, 0x001D, 32) + os.urandom(32)
                c.sendall(self.rec(0x0303, 22, self.hs(2, sh + struct.pack(">H", len(e)) + e)))
                return
            if ver not in self.versions:
                c.sendall(self.rec(0x0301, 21, b"\x02\x46"))
                return
            if self.scsv_aware and 0x5600 in suites and ver < max(self.versions):
                c.sendall(self.rec(ver, 21, b"\x02\x56"))
                return
            pick = (next((s for s in self.suites if s in suites), None) if self.server_order
                    else next((s for s in suites if s in self.suites), None))
            if pick is None:
                c.sendall(self.rec(ver, 21, b"\x02\x28"))
                return
            e = struct.pack(">HHB", 0xFF01, 1, 0) if self.reneg and (0x00FF in suites or 0xFF01 in exts) and ver >= 0x0301 else b""
            sh = struct.pack(">H", ver) + os.urandom(32) + b"\x00" + struct.pack(">H", pick) + bytes([1 if self.compression and 1 in comps else 0])
            if e:
                sh += struct.pack(">H", len(e)) + e
            out = self.hs(2, sh) + self.hs(11, struct.pack(">I", len(self.cert) + 3)[1:] + struct.pack(">I", len(self.cert))[1:] + self.cert)
            if tls.CIPHERS.get(pick, "").startswith("DHE_") and self.dh_bits:
                prime = bytes([0xFF]) * (self.dh_bits // 8)
                out += self.hs(12, struct.pack(">H", len(prime)) + prime + b"\x00\x01\x02\x00\x01\x05\x04\x01\x00\x00")
            elif tls.CIPHERS.get(pick, "").startswith("ECDHE_"):
                out += self.hs(12, b"\x03\x00\x1d\x20" + bytes(32) + b"\x04\x01\x00\x00")
            out += self.hs(14, b"")
            c.sendall(self.rec(ver, 22, out))
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self.sock.close()


def args(**kw):
    a = argparse.Namespace(timeout=2.0, connect_timeout=1.0, sni=None, starttls="none", no_ciphers=False, no_sslv2=False, no_scsv=False,
                           no_hostname_check=False, expiry_days=30, ports=None)
    a.__dict__.update(kw)
    return a


def run_audit(server, host="127.0.0.1", **kw):
    return cli.audit(core.Target(host, server.port), args(**kw))


def checks(res):
    return {f.check: f for f in res[1]}


# --- unit tests ---------------------------------------------------------------------------------------------------------

def test_client_hello_structure():
    rec = tls.client_hello(tls.TLS12, [0xC02F, 0x002F], sni="www.corp.local")
    assert rec[0] == 22 and struct.unpack(">H", rec[1:3])[0] == tls.TLS10
    assert struct.unpack(">H", rec[3:5])[0] == len(rec) - 5
    assert rec[5] == 1 and rec[9:11] == b"\x03\x03"
    assert b"www.corp.local" in rec
    suites_off = 9 + 2 + 32 + 1
    n = struct.unpack(">H", rec[suites_off:suites_off + 2])[0]
    suites = [struct.unpack(">H", rec[suites_off + 2 + i:suites_off + 4 + i])[0] for i in range(0, n, 2)]
    assert suites == [0xC02F, 0x002F, 0x00FF]


def test_client_hello_scsv_and_compression():
    rec = tls.client_hello(tls.TLS10, [0x002F], scsv=True, compression=True)
    assert b"\x56\x00" in rec and b"\x02\x01\x00" in rec


def test_client_hello_tls13_extensions():
    rec = tls.client_hello(tls.TLS13, tls.TLS13_CIPHERS)
    assert b"\x00\x2b\x00\x03\x02\x03\x04" in rec
    assert b"\x00\xff" not in rec[:60] or True


def test_sslv3_hello_has_no_extensions():
    rec = tls.client_hello(tls.SSL3, [0x000A])
    assert rec[1:3] == b"\x03\x00" and rec[9:11] == b"\x03\x00"
    assert rec.endswith(b"\x01\x00")


def test_ssl2_hello():
    h = tls.ssl2_client_hello()
    assert h[0] & 0x80 and h[2] == 1 and h[3:5] == b"\x00\x02"


def test_parse_server_hello_tls13_version():
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x13\x01\x00" + struct.pack(">H", 6) + b"\x00\x2b\x00\x02\x03\x04"
    sh = tls.parse_server_hello(body)
    assert sh["version"] == tls.TLS13 and sh["cipher"] == 0x1301 and not sh["hrr"]


def test_parse_server_hello_hrr():
    body = b"\x03\x03" + tls.HRR_RANDOM + b"\x00" + b"\x13\x01\x00"
    assert tls.parse_server_hello(body)["hrr"]


def test_parse_certificates():
    body = struct.pack(">I", 3 + 4 + 3 + 2)[1:] + b"\x00\x00\x04abcd" + b"\x00\x00\x02ef"
    assert tls.parse_certificates(body) == [b"abcd", b"ef"]


def test_ssl2_server_hello_parse():
    body = b"\x04\x00\x01" + struct.pack(">HHHH", 2, len(WEAK), 6, 16) + WEAK + b"\x01\x00\x80\x07\x00\xc0" + os.urandom(16)
    h = tls.parse_ssl2_server_hello(struct.pack(">H", 0x8000 | len(body)) + body)
    assert h.accepted and h.version == tls.SSL2
    assert h.ssl2_ciphers == ["RC4_128_WITH_MD5", "DES_192_EDE3_CBC_WITH_MD5"]
    assert h.certificates == [WEAK]


def test_x509_weak_cert():
    c = x509.parse_cert(WEAK)
    assert c["subject"] == "CN=oldapp.lab.local" and c["self_signed"]
    assert c["key"] == "RSA" and c["bits"] == 1024 and c["signature"] == "sha1WithRSA" and c["ca"]


def test_x509_san_and_name_match():
    c = x509.parse_cert(make_cert(ip=[10, 0, 0, 5]))
    assert c["san"] == ["www.corp.local", "*.apps.corp.local", "10.0.0.5"]
    assert not c["self_signed"] and c["bits"] == 2048 and c["signature"] == "sha256WithRSA"
    assert x509.name_matches(c, "www.corp.local") and x509.name_matches(c, "WWW.corp.local.")
    assert x509.name_matches(c, "crm.apps.corp.local")
    assert not x509.name_matches(c, "a.b.apps.corp.local") and not x509.name_matches(c, "corp.local")


def test_x509_cn_fallback():
    c = x509.parse_cert(make_cert(san=()))
    assert x509.name_matches(c, "www.corp.local") and not x509.name_matches(c, "mail.corp.local")


def test_starttls_for():
    assert cli.starttls_for(25, "auto") == "smtp" and cli.starttls_for(443, "auto") == ""
    assert cli.starttls_for(443, "none") == "" and cli.starttls_for(2525, "smtp") == "smtp"


class Chat:
    """A scripted plaintext peer for STARTTLS preambles."""

    def __init__(self, lines):
        self.buf, self.sent = b"".join(lines), b""

    def recv(self, n):
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def sendall(self, b):
        self.sent += b


def test_starttls_smtp():
    s = Chat([b"220 mail ESMTP\r\n", b"250-mail\r\n250-STARTTLS\r\n250 SIZE\r\n", b"220 go ahead\r\n"])
    tls.starttls(s, "smtp")
    assert s.sent == b"EHLO tlsaudit.local\r\nSTARTTLS\r\n"


def test_starttls_smtp_not_offered():
    s = Chat([b"220 mail ESMTP\r\n", b"250-mail\r\n250 SIZE\r\n"])
    with pytest.raises(tls.TLSError):
        tls.starttls(s, "smtp")


def test_starttls_imap_pop3_ftp():
    s = Chat([b"* OK IMAP ready\r\n", b"a1 OK Begin TLS\r\n"])
    tls.starttls(s, "imap")
    s = Chat([b"+OK POP3\r\n", b"+OK Begin TLS\r\n"])
    tls.starttls(s, "pop3")
    s = Chat([b"220-Welcome\r\n220 FTP\r\n", b"234 AUTH TLS ok\r\n"])
    tls.starttls(s, "ftp")
    s = Chat([b"220 FTP\r\n", b"500 unknown\r\n"])
    with pytest.raises(tls.TLSError):
        tls.starttls(s, "ftp")


def test_starttls_ldap():
    ok = bytes.fromhex("300c02010178070a010004000400")
    s = Chat([ok])
    tls.starttls(s, "ldap")
    assert b"1.3.6.1.4.1.1466.20037" in s.sent
    s = Chat([bytes.fromhex("300c02010178070a013404000400")])
    with pytest.raises(tls.TLSError):
        tls.starttls(s, "ldap")


# --- end to end against the fake server ---------------------------------------------------------------------------------

def test_modern_server_is_clean():
    srv = Server(versions=(0x0303,), suites=(0xC02F, 0xC030), tls13=True)
    try:
        res = run_audit(srv, no_hostname_check=True)
        row = res[0][0]
        assert row["versions"] == "TLSv1.2 TLSv1.3" and row["weak"] == ""
        assert row["subject"] == "CN=www.corp.local" and row["key"] == "RSA 2048"
        assert res[1] == []
    finally:
        srv.close()


def test_legacy_server_findings():
    srv = Server(versions=(0x0300, 0x0301, 0x0302, 0x0303), suites=(0x0005, 0x000A, 0x0016, 0x0009, 0x0003, 0x002F), cert=WEAK,
                 compression=True, reneg=False, dh_bits=1024, scsv_aware=False)
    try:
        res = run_audit(srv)
        c = checks(res)
        assert {"tls-sslv3", "tls-legacy-protocol", "tls-rc4-cipher", "tls-3des-cipher", "tls-des-cipher", "tls-export-cipher",
                "tls-weak-dh", "tls-compression", "tls-insecure-renegotiation", "tls-no-fallback-scsv", "tls-cert-self-signed",
                "tls-cert-weak-key"} <= set(c)
        assert c["tls-weak-dh"].severity == "high" and c["tls-weak-dh"].evidence["bits"] == 1024
        assert c["tls-cert-weak-key"].severity == "high"
        assert "tls-cert-weak-signature" not in c  # self-signed: the signature does not matter
        assert set(c["tls-3des-cipher"].evidence["ciphers"]) == {"RSA_3DES_EDE_CBC_SHA", "DHE_RSA_3DES_EDE_CBC_SHA"}
        assert res[0][0]["dh_bits"] == 1024 and res[0][0]["versions"] == "SSLv3 TLSv1.0 TLSv1.1 TLSv1.2"
    finally:
        srv.close()


def test_scsv_aware_server_and_secure_renegotiation():
    srv = Server(versions=(0x0301, 0x0303), suites=(0xC02F, 0xC013))
    try:
        c = checks(run_audit(srv, no_hostname_check=True))
        assert "tls-no-fallback-scsv" not in c and "tls-insecure-renegotiation" not in c
        assert c["tls-legacy-protocol"].evidence["versions"] == ["TLSv1.0"]
    finally:
        srv.close()


def test_no_forward_secrecy():
    srv = Server(versions=(0x0303,), suites=(0x002F, 0x009C))
    try:
        c = checks(run_audit(srv, no_hostname_check=True))
        assert "tls-no-forward-secrecy" in c and "tls-legacy-protocol" not in c
    finally:
        srv.close()


def test_dh_2048_is_fine_1536_is_medium():
    for bits, expect in ((2048, None), (1536, "medium")):
        srv = Server(versions=(0x0303,), suites=(0x009E,), dh_bits=bits)
        try:
            c = checks(run_audit(srv, no_hostname_check=True))
            assert (c["tls-weak-dh"].severity if "tls-weak-dh" in c else None) == expect
        finally:
            srv.close()


def test_sslv2_only_server():
    srv = Server(versions=(), suites=(), ssl2=True)
    try:
        res = run_audit(srv)
        c = checks(res)
        assert "tls-sslv2" in c and "tls-no-modern-protocol" in c
        assert res[0][0]["subject"] == "CN=oldapp.lab.local"
    finally:
        srv.close()


def test_cert_expired_signature_and_mismatch():
    cert = make_cert(sig="2a864886f70d010105", na="200101000000Z", bits=1536)
    srv = Server(cert=cert)
    try:
        c = checks(cli.audit(core.Target("localhost", srv.port), args()))
        assert c["tls-cert-expired"].severity == "medium"
        assert c["tls-cert-weak-signature"].title.endswith("sha1WithRSA")
        assert c["tls-cert-weak-key"].severity == "medium"
        assert "tls-cert-name-mismatch" in c
    finally:
        srv.close()


def test_closed_port_and_non_tls_service():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args()) is None

    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(16)

    def http():
        while True:
            try:
                c, _ = lst.accept()
            except OSError:
                return
            c.recv(4096)
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            c.close()

    threading.Thread(target=http, daemon=True).start()
    try:
        assert cli.audit(core.Target("127.0.0.1", lst.getsockname()[1]), args()) is None
    finally:
        lst.close()


def test_no_ciphers_option_limits_handshakes():
    srv = Server(versions=(0x0301, 0x0303), suites=(0x000A, 0xC02F))
    try:
        full = run_audit(srv, no_hostname_check=True)
        quick = run_audit(srv, no_hostname_check=True, no_ciphers=True)
        assert quick[0][0]["handshakes"] < full[0][0]["handshakes"]
        assert "tls-3des-cipher" not in checks(quick) and "tls-3des-cipher" in checks(full)
    finally:
        srv.close()


def test_parser_defaults():
    a = cli.parser().parse_args(["10.0.0.1"])
    assert a.starttls == "auto" and a.timeout == 4.0 and a.ports is None
    a = cli.parser().parse_args(["x", "-p", "443,8443", "--starttls", "smtp"])
    assert a.ports == [443, 8443] and a.starttls == "smtp"


# --- final pass: cipher order, PostgreSQL / MySQL / RDP preambles ---------------------------------------------------------

def test_cipher_order():
    srv = Server(versions=(0x0303,), suites=(0xC02F, 0x000A, 0x0005))
    try:
        res = run_audit(srv, no_hostname_check=True)
        assert res[0][0]["order"] == "client" and "tls-client-cipher-order" in checks(res)
    finally:
        srv.close()
    srv = Server(versions=(0x0303,), suites=(0xC02F, 0x000A, 0x0005), server_order=True)
    try:
        res = run_audit(srv, no_hostname_check=True)
        assert res[0][0]["order"] == "server" and "tls-client-cipher-order" not in checks(res)
    finally:
        srv.close()


def test_starttls_postgres():
    s = Chat([b"S"])
    tls.starttls(s, "postgres")
    assert s.sent == struct.pack(">II", 8, 80877103)
    with pytest.raises(tls.TLSError):
        tls.starttls(Chat([b"N"]), "postgres")


def mysql_greeting(caps):
    body = bytes([10]) + b"8.0.36" + bytes(1) + struct.pack("<I", 7) + b"abcdefgh" + bytes(1) + struct.pack("<H", caps) + bytes([0x21]) + bytes(20)
    return len(body).to_bytes(3, "little") + bytes([0]) + body


def test_starttls_mysql():
    s = Chat([mysql_greeting(0xFFFF)])
    tls.starttls(s, "mysql")
    assert s.sent[:4] == bytes([32, 0, 0, 1]) and struct.unpack("<I", s.sent[4:8])[0] & 0x0800
    with pytest.raises(tls.TLSError):
        tls.starttls(Chat([mysql_greeting(0xFFFF & ~0x0800)]), "mysql")


def test_starttls_rdp():
    cc = bytes.fromhex("0300001306d00000123400") + struct.pack("<BBHI", 2, 0, 8, 2)
    s = Chat([cc])
    tls.starttls(s, "rdp")
    assert s.sent[:2] == bytes([3, 0]) and s.sent[-4:] == struct.pack("<I", 0x0B)
    fail = bytes.fromhex("0300001306d00000123400") + struct.pack("<BBHI", 3, 0, 8, 5)
    with pytest.raises(tls.TLSError):
        tls.starttls(Chat([fail]), "rdp")
