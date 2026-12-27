#!/usr/bin/env python3
"""Writes the root certificate store that ships with the system (libs/roots) from a PEM bundle.

This is developer tooling: nothing here runs in the OS build. The store holds, for each root, only what
a verifier needs (subject, validity, public key, path length), in the form that tls::x509::RootStore reads:
one DER SEQUENCE per root, sorted, so that the same bundle always gives the same bytes.

Usage: make-root-store.py BUNDLE OUT_DIR ORIGIN

BUNDLE is a file of PEM certificates, all of them trusted to issue certificates for servers. ORIGIN says
in one line where it comes from (source, date, licence). OUT_DIR gets roots.der and roots.txt, a list of
what is in the store and what was left out, for people to read and for the tests in libs/roots.

A root is left out only for a key that libs/tls cannot verify with. Anything that would need a rule the
store cannot express (name constraints, an extended key usage without servers, a certificate that is not a
CA) stops the script: that needs a decision, not a default.
"""

import base64
import hashlib
import re
import sys

OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_EC = bytes.fromhex("2a8648ce3d0201")
OID_ED25519 = bytes.fromhex("2b6570")
CURVES = {bytes.fromhex("2a8648ce3d030107"): "P-256", bytes.fromhex("2b81040022"): "P-384", bytes.fromhex("2b81040023"): "P-521"}
BASIC_CONSTRAINTS, KEY_USAGE, EXT_KEY_USAGE, NAME_CONSTRAINTS = (bytes.fromhex(h) for h in ("551d13", "551d0f", "551d25", "551d1e"))
# Extensions that change nothing for a root: key identifiers, policies, CRL and authority information.
HARMLESS = {bytes.fromhex(h) for h in ("551d0e", "551d23", "551d20", "551d1f", "551d11", "551d12", "2b06010505070101", "2b0601040182371501", "2b0601040182371502")}
SERVER_AUTH = {bytes.fromhex("2b06010505070301"), bytes.fromhex("551d2500")}


def elements(data):
    """Splits DER into (tag, contents, whole element)."""
    out, at = [], 0
    while at < len(data):
        tag, n, body = data[at], data[at + 1], at + 2
        if n >= 0x80:
            count = n & 0x7F
            n = int.from_bytes(data[body : body + count], "big")
            body += count
        if body + n > len(data):
            raise ValueError("truncated DER")
        out.append((tag, data[body : body + n], data[at : body + n]))
        at = body + n
    return out


def sequence(*parts):
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 0x80 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    return b"\x30" + size + body


def common_name(name):
    """The most telling attribute of a Name: its CN, else its OU, else its O."""
    found = {}
    for _, rdn, _ in elements(name):
        for _, attribute, _ in elements(rdn):
            oid, value = elements(attribute)[:2]
            found[oid[1]] = value[1].decode("utf-16-be" if value[0] == 0x1E else "utf-8", "replace")
    for oid in ("550403", "55040b", "55040a"):
        if bytes.fromhex(oid) in found:
            return found[bytes.fromhex(oid)]
    return "(no name)"


def key_kind(spki):
    """(description, whether libs/tls can verify with it)"""
    algorithm, bits = elements(spki)
    parts = elements(algorithm[1])
    if parts[0][1] == OID_EC:
        curve = CURVES.get(parts[1][1], "unknown curve")
        return "EC " + curve, curve in ("P-256", "P-384")
    if parts[0][1] == OID_ED25519:
        return "Ed25519", True
    if parts[0][1] != OID_RSA:
        return "unknown key", False
    n, e = (int.from_bytes(v[1], "big") for v in elements(elements(bits[1][1:])[0][1]))
    return f"RSA {n.bit_length()}", n.bit_length() in (2048, 3072, 4096) and e < 1 << 32


def root(der):
    """(store entry, name, last day, key, usable) of one certificate."""
    tbs = elements(elements(elements(der)[0][1])[0][1])
    if tbs[0][2] != bytes.fromhex("a003020102"):
        raise ValueError("not an X.509 v3 certificate")
    _, _, _, _, validity, subject, spki = tbs[:7]
    name = common_name(subject[1])
    path_len, is_ca = b"", False
    for field in tbs[7:]:
        if field[0] != 0xA3:
            raise ValueError(f"{name}: unique identifiers")
        for _, extension, _ in elements(elements(field[1])[0][1]):
            parts = elements(extension)
            oid, value = parts[0][1], elements(parts[-1][1])[0]
            if oid == BASIC_CONSTRAINTS:
                inner = elements(value[1])
                is_ca = bool(inner) and inner[0][2] == b"\x01\x01\xff"
                path_len = inner[1][2] if len(inner) > 1 else b""
            elif oid == KEY_USAGE:
                if not value[1][1] & 0x04:
                    raise ValueError(f"{name}: may not sign certificates")
            elif oid == EXT_KEY_USAGE:
                if not SERVER_AUTH & {o[1] for o in elements(value[1])}:
                    raise ValueError(f"{name}: not for servers")
            elif oid == NAME_CONSTRAINTS:
                raise ValueError(f"{name}: name constraints")
            elif oid not in HARMLESS and len(parts) == 3:
                raise ValueError(f"{name}: unknown critical extension {oid.hex()}")
    if not is_ca:
        raise ValueError(f"{name}: not a CA")
    until = elements(validity[1])[1]
    year = until[1].decode()
    if until[0] == 0x17:
        year = ("19" if year[0] >= "5" else "20") + year
    kind, usable = key_kind(spki[1])
    last = f"{year[:4]}-{year[4:6]}-{year[6:8]}"
    return sequence(subject[2], validity[2], spki[2], path_len), name, last, kind, usable


def main():
    if len(sys.argv) != 4 or "\n" in sys.argv[3]:
        sys.exit(__doc__)
    bundle, out_dir, origin = sys.argv[1:]
    with open(bundle, "rb") as f:
        data = f.read()
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", data, re.S)
    if not blocks:
        sys.exit("make-root-store: no certificate in " + bundle)
    store, kept, dropped = [], [], []
    for block in blocks:
        der = base64.b64decode(b"".join(block.split()), validate=True)
        entry, name, last, kind, usable = root(der)
        line = f"{hashlib.sha256(der).hexdigest()}  {last}  {kind:<8}  {name}\n"
        if usable:
            store.append(entry)
        (kept if usable else dropped).append(line)
    if len(set(store)) != len(store):
        sys.exit("make-root-store: the same root twice")
    store.sort()
    kept.sort(key=lambda s: s[78:])
    dropped.sort(key=lambda s: s[78:])
    with open(f"{out_dir}/roots.der", "wb") as f:
        f.write(b"".join(store))
    with open(f"{out_dir}/roots.txt", "w", encoding="utf-8") as f:
        f.write("# Written by scripts/make-root-store.py: the contents of roots.der. Do not edit.\n")
        f.write(f"# Origin: {origin}\n# SHA-256 of the bundle: {hashlib.sha256(data).hexdigest()}\n")
        f.write("# Columns: SHA-256 of the certificate, last day of its validity, key, name.\n")
        f.write(f"\n[in the store: {len(kept)}]\n" + "".join(kept))
        f.write(f"\n[left out, no verifier for the key: {len(dropped)}]\n" + "".join(dropped))
    print(f"make-root-store: {len(kept)} roots, {sum(map(len, store))} bytes, {len(dropped)} left out")


main()
