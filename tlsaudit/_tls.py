"""Raw TLS / SSL handshakes without OpenSSL: hand-built ClientHello messages for SSLv2, SSLv3, TLS 1.0 - 1.3 with any cipher
list, a parser for the server's first flight (ServerHello, Certificate, alerts), and STARTTLS preambles (SMTP, IMAP, POP3,
FTP, LDAP). The local OpenSSL build no longer limits what can be tested (SSLv3, export / NULL / RC4 suites)."""
from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

SSL2, SSL3, TLS10, TLS11, TLS12, TLS13 = 0x0002, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304
VERSION_NAMES = {SSL2: "SSLv2", SSL3: "SSLv3", TLS10: "TLSv1.0", TLS11: "TLSv1.1", TLS12: "TLSv1.2", TLS13: "TLSv1.3"}
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure", 42: "bad_certificate",
          47: "illegal_parameter", 50: "decode_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
          86: "inappropriate_fallback", 90: "user_canceled", 109: "missing_extension", 112: "unrecognized_name"}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

CIPHERS = {
    # name, key exchange / class
    0x0001: "RSA_NULL_MD5", 0x0002: "RSA_NULL_SHA", 0x003B: "RSA_NULL_SHA256", 0xC006: "ECDHE_ECDSA_NULL_SHA", 0xC010: "ECDHE_RSA_NULL_SHA",
    0xC001: "ECDH_ECDSA_NULL_SHA", 0xC00B: "ECDH_RSA_NULL_SHA", 0xC015: "ECDH_anon_NULL_SHA", 0x002C: "PSK_NULL_SHA",
    0x0003: "RSA_EXPORT_RC4_40_MD5", 0x0006: "RSA_EXPORT_RC2_CBC_40_MD5", 0x0008: "RSA_EXPORT_DES40_CBC_SHA",
    0x000B: "DH_DSS_EXPORT_DES40_CBC_SHA", 0x000E: "DH_RSA_EXPORT_DES40_CBC_SHA", 0x0011: "DHE_DSS_EXPORT_DES40_CBC_SHA",
    0x0014: "DHE_RSA_EXPORT_DES40_CBC_SHA", 0x0017: "DH_anon_EXPORT_RC4_40_MD5", 0x0019: "DH_anon_EXPORT_DES40_CBC_SHA",
    0x0062: "RSA_EXPORT1024_DES_CBC_SHA", 0x0064: "RSA_EXPORT1024_RC4_56_SHA",
    0x0018: "DH_anon_RC4_128_MD5", 0x001A: "DH_anon_DES_CBC_SHA", 0x001B: "DH_anon_3DES_EDE_CBC_SHA", 0x0034: "DH_anon_AES_128_CBC_SHA",
    0x003A: "DH_anon_AES_256_CBC_SHA", 0x006C: "DH_anon_AES_128_CBC_SHA256", 0x006D: "DH_anon_AES_256_CBC_SHA256",
    0x00A6: "DH_anon_AES_128_GCM_SHA256", 0x00A7: "DH_anon_AES_256_GCM_SHA384", 0xC016: "ECDH_anon_RC4_128_SHA",
    0xC017: "ECDH_anon_3DES_EDE_CBC_SHA", 0xC018: "ECDH_anon_AES_128_CBC_SHA", 0xC019: "ECDH_anon_AES_256_CBC_SHA",
    0x0004: "RSA_RC4_128_MD5", 0x0005: "RSA_RC4_128_SHA", 0xC007: "ECDHE_ECDSA_RC4_128_SHA", 0xC011: "ECDHE_RSA_RC4_128_SHA",
    0xC002: "ECDH_ECDSA_RC4_128_SHA", 0xC00C: "ECDH_RSA_RC4_128_SHA",
    0x0009: "RSA_DES_CBC_SHA", 0x0012: "DHE_DSS_DES_CBC_SHA", 0x0015: "DHE_RSA_DES_CBC_SHA",
    0x000A: "RSA_3DES_EDE_CBC_SHA", 0x0013: "DHE_DSS_3DES_EDE_CBC_SHA", 0x0016: "DHE_RSA_3DES_EDE_CBC_SHA",
    0xC008: "ECDHE_ECDSA_3DES_EDE_CBC_SHA", 0xC012: "ECDHE_RSA_3DES_EDE_CBC_SHA", 0xC003: "ECDH_ECDSA_3DES_EDE_CBC_SHA",
    0xC00D: "ECDH_RSA_3DES_EDE_CBC_SHA",
    0x002F: "RSA_AES_128_CBC_SHA", 0x0035: "RSA_AES_256_CBC_SHA", 0x003C: "RSA_AES_128_CBC_SHA256", 0x003D: "RSA_AES_256_CBC_SHA256",
    0x009C: "RSA_AES_128_GCM_SHA256", 0x009D: "RSA_AES_256_GCM_SHA384", 0x0041: "RSA_CAMELLIA_128_CBC_SHA", 0x0084: "RSA_CAMELLIA_256_CBC_SHA",
    0x0033: "DHE_RSA_AES_128_CBC_SHA", 0x0039: "DHE_RSA_AES_256_CBC_SHA", 0x0067: "DHE_RSA_AES_128_CBC_SHA256",
    0x006B: "DHE_RSA_AES_256_CBC_SHA256", 0x009E: "DHE_RSA_AES_128_GCM_SHA256", 0x009F: "DHE_RSA_AES_256_GCM_SHA384",
    0xC009: "ECDHE_ECDSA_AES_128_CBC_SHA", 0xC00A: "ECDHE_ECDSA_AES_256_CBC_SHA", 0xC013: "ECDHE_RSA_AES_128_CBC_SHA",
    0xC014: "ECDHE_RSA_AES_256_CBC_SHA", 0xC023: "ECDHE_ECDSA_AES_128_CBC_SHA256", 0xC024: "ECDHE_ECDSA_AES_256_CBC_SHA384",
    0xC027: "ECDHE_RSA_AES_128_CBC_SHA256", 0xC028: "ECDHE_RSA_AES_256_CBC_SHA384", 0xC02B: "ECDHE_ECDSA_AES_128_GCM_SHA256",
    0xC02C: "ECDHE_ECDSA_AES_256_GCM_SHA384", 0xC02F: "ECDHE_RSA_AES_128_GCM_SHA256", 0xC030: "ECDHE_RSA_AES_256_GCM_SHA384",
    0xCCA8: "ECDHE_RSA_CHACHA20_POLY1305", 0xCCA9: "ECDHE_ECDSA_CHACHA20_POLY1305", 0xCCAA: "DHE_RSA_CHACHA20_POLY1305",
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}
CURVES = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448", 0x0015: "secp224r1",
          0x0013: "secp192r1", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072"}
DHE = [0x009E, 0x009F, 0xCCAA, 0x0067, 0x006B, 0x0033, 0x0039, 0x0016, 0x0015, 0x0013, 0x0012]
GROUPS = {
    "null": [0x0001, 0x0002, 0x003B, 0xC006, 0xC010, 0xC001, 0xC00B, 0xC015, 0x002C],
    "export": [0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017, 0x0019, 0x0062, 0x0064],
    "anon": [0x0018, 0x001A, 0x001B, 0x0034, 0x003A, 0x006C, 0x006D, 0x00A6, 0x00A7, 0xC016, 0xC017, 0xC018, 0xC019],
    "rc4": [0x0004, 0x0005, 0xC007, 0xC011, 0xC002, 0xC00C],
    "des": [0x0009, 0x0012, 0x0015],
    "3des": [0x000A, 0x0013, 0x0016, 0xC008, 0xC012, 0xC003, 0xC00D],
}
MODERN = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F, 0xCCAA, 0xC023, 0xC027, 0xC024, 0xC028, 0xC009, 0xC013,
          0xC00A, 0xC014, 0x0067, 0x006B, 0x0033, 0x0039, 0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x0041, 0x0084]
BROAD = MODERN + GROUPS["3des"] + GROUPS["rc4"] + GROUPS["des"]
TLS13_CIPHERS = [0x1301, 0x1302, 0x1303]
SSL2_CIPHERS = {0x010080: "RC4_128_WITH_MD5", 0x020080: "RC4_128_EXPORT40_WITH_MD5", 0x030080: "RC2_128_CBC_WITH_MD5",
                0x040080: "RC2_128_CBC_EXPORT40_WITH_MD5", 0x050080: "IDEA_128_CBC_WITH_MD5", 0x060040: "DES_64_CBC_WITH_MD5",
                0x0700C0: "DES_192_EDE3_CBC_WITH_MD5"}


class TLSError(Exception):
    pass


@dataclass
class Hello:
    """What the server's first flight said."""
    accepted: bool
    version: int = 0
    cipher: int = 0
    compression: int = 0
    extensions: dict = field(default_factory=dict)
    certificates: list = field(default_factory=list)   # DER, leaf first (TLS <= 1.2 only: 1.3 encrypts them)
    alert: Optional[int] = None
    hrr: bool = False
    ssl2_ciphers: list = field(default_factory=list)
    dh_bits: int = 0        # DHE: size of the server's prime (ServerKeyExchange)
    curve: int = 0          # ECDHE: named group the server picked

    @property
    def version_name(self) -> str:
        return VERSION_NAMES.get(self.version, hex(self.version))

    @property
    def cipher_name(self) -> str:
        return CIPHERS.get(self.cipher, "0x%04X" % self.cipher)

    @property
    def alert_name(self) -> str:
        return ALERTS.get(self.alert, str(self.alert)) if self.alert is not None else ""


# --- building -----------------------------------------------------------------------------------------------------------

def _ext(t: int, body: bytes) -> bytes:
    return struct.pack(">HH", t, len(body)) + body


def client_hello(version: int, ciphers: list, sni: str = "", compression: bool = False, scsv: bool = False) -> bytes:
    """A complete TLS record carrying a ClientHello. version: SSL3 .. TLS13 (TLS 1.3 uses supported_versions + key_share)."""
    legacy = min(version, TLS12)
    suites = list(ciphers) + ([0x5600] if scsv else []) + [0x00FF] if version < TLS13 else list(ciphers)
    body = struct.pack(">H", legacy) + os.urandom(32)
    sid = os.urandom(32) if version == TLS13 else b""
    body += bytes([len(sid)]) + sid
    cs = b"".join(struct.pack(">H", c) for c in suites)
    body += struct.pack(">H", len(cs)) + cs
    comp = b"\x01\x00" if compression else b"\x00"
    body += bytes([len(comp)]) + comp
    exts = b""
    if version >= TLS10:
        if sni:
            name = sni.encode("idna") if any(ord(c) > 127 for c in sni) else sni.encode()
            exts += _ext(0x0000, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name)
        groups = [0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]
        exts += _ext(0x000A, struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups))
        exts += _ext(0x000B, b"\x01\x00")
        if version >= TLS12:
            sigs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201]
            exts += _ext(0x000D, struct.pack(">H", 2 * len(sigs)) + b"".join(struct.pack(">H", s) for s in sigs))
        exts += _ext(0x000F, b"\x01")  # heartbeat: peer_allowed_to_send (only to see whether the server echoes it)
        if version == TLS13:
            exts += _ext(0x002B, b"\x02\x03\x04")
            ks = struct.pack(">HH", 0x001D, 32) + os.urandom(32)
            exts += _ext(0x0033, struct.pack(">H", len(ks)) + ks)
            exts += _ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes
    if exts:
        body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16" + struct.pack(">HH", TLS10 if version >= TLS10 else SSL3, len(hs)) + hs


def ssl2_client_hello() -> bytes:
    specs = b"".join(c.to_bytes(3, "big") for c in SSL2_CIPHERS)
    challenge = os.urandom(16)
    body = b"\x01" + struct.pack(">HHHH", SSL2, len(specs), 0, len(challenge)) + specs + challenge
    return struct.pack(">H", 0x8000 | len(body)) + body


# --- parsing ------------------------------------------------------------------------------------------------------------

def parse_server_hello(body: bytes) -> dict:
    p = 0
    version = struct.unpack(">H", body[p:p + 2])[0]
    random = body[p + 2:p + 34]
    p += 34
    sl = body[p]
    p += 1 + sl
    cipher = struct.unpack(">H", body[p:p + 2])[0]
    comp = body[p + 2]
    p += 3
    exts = {}
    if p + 2 <= len(body):
        end = p + 2 + struct.unpack(">H", body[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            t, n = struct.unpack(">HH", body[p:p + 4])
            exts[t] = body[p + 4:p + 4 + n]
            p += 4 + n
    if 0x002B in exts and len(exts[0x002B]) == 2:
        version = struct.unpack(">H", exts[0x002B])[0]
    return {"version": version, "cipher": cipher, "compression": comp, "extensions": exts, "hrr": random == HRR_RANDOM}


def parse_certificates(body: bytes) -> list:
    if len(body) < 3:
        return []
    total = int.from_bytes(body[:3], "big")
    out, p = [], 3
    while p + 3 <= min(len(body), 3 + total):
        n = int.from_bytes(body[p:p + 3], "big")
        out.append(body[p + 3:p + 3 + n])
        p += 3 + n
    return out


def _recv_exact(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise TLSError("connection closed")
        buf += chunk
    return buf


def read_flight(s, want_certificate: bool = True, max_bytes: int = 1 << 20) -> Hello:
    """Reads records until ServerHelloDone (TLS <= 1.2), a TLS 1.3 ServerHello, an alert or EOF."""
    hs_buf, total = b"", 0
    hello = Hello(False)
    while total < max_bytes:
        try:
            hdr = _recv_exact(s, 5)
        except (TLSError, OSError):
            break
        ctype, ver, n = hdr[0], struct.unpack(">H", hdr[1:3])[0], struct.unpack(">H", hdr[3:5])[0]
        if ctype == 0x80 or ctype & 0x80:  # SSLv2 framing (a v2 server answering)
            raise TLSError("SSLv2 answer to a TLS hello")
        try:
            data = _recv_exact(s, n)
        except (TLSError, OSError):
            break
        total += n
        if ctype == 21:
            hello.alert = data[1] if len(data) >= 2 else None
            return hello
        if ctype != 22:
            if hello.accepted:
                return hello
            continue
        hs_buf += data
        while len(hs_buf) >= 4:
            mtype, mlen = hs_buf[0], int.from_bytes(hs_buf[1:4], "big")
            if len(hs_buf) < 4 + mlen:
                break
            body, hs_buf = hs_buf[4:4 + mlen], hs_buf[4 + mlen:]
            if mtype == 2:
                sh = parse_server_hello(body)
                hello.accepted, hello.version, hello.cipher = True, sh["version"], sh["cipher"]
                hello.compression, hello.extensions, hello.hrr = sh["compression"], sh["extensions"], sh["hrr"]
                if hello.version == TLS13 or not want_certificate:
                    return hello
            elif mtype == 11:
                hello.certificates = parse_certificates(body)
            elif mtype == 12 and len(body) >= 3:
                name = CIPHERS.get(hello.cipher, "")
                if name.startswith(("DHE_", "DH_anon")):
                    hello.dh_bits = len(body[2:2 + struct.unpack(">H", body[:2])[0]].lstrip(bytes(1))) * 8
                elif name.startswith(("ECDHE_", "ECDH_anon")) and body[0] == 3:
                    hello.curve = struct.unpack(">H", body[1:3])[0]
            elif mtype == 14:
                return hello
    return hello


def parse_ssl2_server_hello(data: bytes) -> Hello:
    if len(data) < 13 or not data[0] & 0x80 or data[2] != 4:
        return Hello(False)
    cert_len, specs_len = struct.unpack(">HH", data[7:11])
    p = 13 + cert_len
    specs = [int.from_bytes(data[p + i:p + i + 3], "big") for i in range(0, specs_len, 3)]
    cert = data[13:13 + cert_len]
    return Hello(True, SSL2, ssl2_ciphers=[SSL2_CIPHERS.get(c, hex(c)) for c in specs], certificates=[cert] if cert else [])


# --- STARTTLS -----------------------------------------------------------------------------------------------------------

def _line(s, limit: int = 8192) -> bytes:
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < limit:
        c = s.recv(1)
        if not c:
            break
        buf += c
    return buf


def _smtp_reply(s) -> bytes:
    out = b""
    while True:
        line = _line(s)
        out += line
        if len(line) < 4 or line[3:4] != b"-":
            return out


def starttls(s, proto: str) -> None:
    """Runs the plaintext preamble that upgrades the connection; raises TLSError when the server refuses."""
    if proto == "smtp":
        if not _smtp_reply(s).startswith(b"220"):
            raise TLSError("no SMTP greeting")
        s.sendall(b"EHLO tlsaudit.local\r\n")
        if b"STARTTLS" not in _smtp_reply(s).upper():
            raise TLSError("STARTTLS not offered")
        s.sendall(b"STARTTLS\r\n")
        if not _smtp_reply(s).startswith(b"220"):
            raise TLSError("STARTTLS refused")
    elif proto == "imap":
        _line(s)
        s.sendall(b"a1 STARTTLS\r\n")
        while True:
            line = _line(s)
            if not line:
                raise TLSError("closed")
            if line.startswith(b"a1 "):
                if b"OK" not in line.upper():
                    raise TLSError("STARTTLS refused")
                return
    elif proto == "pop3":
        _line(s)
        s.sendall(b"STLS\r\n")
        if not _line(s).startswith(b"+OK"):
            raise TLSError("STLS refused")
    elif proto == "ftp":
        while True:
            line = _line(s)
            if not line or (line[:3].isdigit() and line[3:4] == b" "):
                break
        s.sendall(b"AUTH TLS\r\n")
        if not _line(s).startswith(b"234"):
            raise TLSError("AUTH TLS refused")
    elif proto == "ldap":
        oid = b"1.3.6.1.4.1.1466.20037"
        ext = b"\x77" + bytes([len(oid) + 2]) + b"\x80" + bytes([len(oid)]) + oid
        msg = b"\x02\x01\x01" + ext
        s.sendall(b"\x30" + bytes([len(msg)]) + msg)
        resp = s.recv(4096)
        if b"\x0a\x01\x00" not in resp[:20]:  # resultCode success
            raise TLSError("StartTLS refused")
    elif proto == "postgres":
        s.sendall(struct.pack(">II", 8, 80877103))           # SSLRequest
        if s.recv(1) != b"S":
            raise TLSError("PostgreSQL refused SSL")
    elif proto == "mysql":
        hdr = _recvn(s, 4)
        n = int.from_bytes(hdr[:3], "little")
        greet = _recvn(s, n)
        if not greet or greet[0] == 0xFF:
            raise TLSError("MySQL refused the connection")
        if greet[0] != 10:
            raise TLSError("not a MySQL v10 handshake")
        i = greet.index(b"\x00", 1) + 1 + 4 + 9              # version string, thread id, auth-plugin-data part 1 + filler
        caps = struct.unpack_from("<H", greet, i)[0]
        if not caps & 0x0800:
            raise TLSError("MySQL server without SSL support")
        body = struct.pack("<IIB", 0x0800 | 0x0200 | 0x8000 | 0x80000, 1 << 24, 0x21) + bytes(23)
        s.sendall(len(body).to_bytes(3, "little") + bytes([hdr[3] + 1]) + body)
    elif proto == "rdp":
        neg = struct.pack("<BBHI", 1, 0, 8, 0x0B)             # RDP_NEG_REQ: TLS | CredSSP | CredSSP-EX (all start with TLS)
        x224 = struct.pack(">BBHHB", 6 + len(neg), 0xE0, 0, 0, 0) + neg
        s.sendall(struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224)
        resp = s.recv(64)
        if len(resp) < 19 or resp[5] != 0xD0 or resp[11] != 2 or struct.unpack("<I", resp[15:19])[0] not in (1, 2, 8):
            raise TLSError("RDP did not select a TLS-based security protocol")
    elif proto:
        raise TLSError("unknown STARTTLS protocol %s" % proto)


def _recvn(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            break
        buf += c
    return buf


STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 21: "ftp", 389: "ldap", 5432: "postgres", 3306: "mysql",
                  3389: "rdp"}


def probe(host: str, port: int, version: int, ciphers=None, timeout: float = 5.0, sni: str = "", starttls_proto: str = "",
          compression: bool = False, want_certificate: bool = True, scsv: bool = False) -> Hello:
    """One handshake attempt: returns what the server answered. Raises OSError when the port is unreachable."""
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        s.settimeout(timeout)
        if starttls_proto:
            starttls(s, starttls_proto)
        if version == SSL2:
            s.sendall(ssl2_client_hello())
            try:
                data = s.recv(16384)
            except OSError:
                return Hello(False)
            return parse_ssl2_server_hello(data)
        if ciphers is None:
            ciphers = TLS13_CIPHERS if version == TLS13 else BROAD
        s.sendall(client_hello(version, ciphers, sni, compression, scsv))
        try:
            h = read_flight(s, want_certificate)
        except TLSError:
            return Hello(False)
        if h.accepted and version < TLS13 and h.version != version:
            h.accepted = False  # the server answered with another version: this one is not supported
        if h.accepted and version == TLS13 and h.version != TLS13:
            h.accepted = False
        return h
    finally:
        s.close()
