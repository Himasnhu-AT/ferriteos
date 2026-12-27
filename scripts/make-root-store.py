#!/usr/bin/env python3
"""Writes the root certificate store that ships with the system (libs/roots) from a PEM bundle.

This is developer tooling: nothing here runs in the OS build, and it needs only Python 3. The store holds,
for each root, what a verifier needs (subject, validity, public key, path length), in the form that
tls::x509::RootStore reads: one DER SEQUENCE per root, sorted, so that a bundle always gives the same bytes.

Usage: make-root-store.py BUNDLE OUT_DIR [YYYY-MM-DD]

  scripts/make-root-store.py cacert.pem libs/roots

BUNDLE is Mozilla's list of roots for servers as PEM, as https://curl.se/docs/caextract.html publishes it
(MPL 2.0). Its date is read from the line "Certificate data from Mozilla as of: ..." in it; give it as the
third argument if the bundle has no such line. OUT_DIR gets
  roots.der  the store
  roots.txt  what is in it and what was left out, with date, checksum and licence, for people and for tests
  roots.day  the date, in days since 1970: a clock that shows an earlier one is wrong

A root is left out only for a key that libs/tls cannot verify with. Anything that would need a rule the
store cannot express (name constraints, an extended key usage without servers, a certificate that is not a
CA) stops the script: that needs a decision, not a default. Rules that Mozilla keeps outside the certificates
(no trust in what a root issued after some date) are not in a PEM bundle and so not in the store.
"""

import base64
import collections
import datetime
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


def bundle_date(data, given):
    """The date of Mozilla's list: the one given, or the one the bundle names."""
    if given:
        return datetime.date.fromisoformat(given)
    m = re.search(rb"Certificate data from Mozilla as of: \w+ (\w+) +(\d+) [\d:]+ (\d{4})", data)
    if not m:
        sys.exit("make-root-store: the bundle does not name its date: give it as the third argument")
    month, day, year = (g.decode() for g in m.groups())
    return datetime.datetime.strptime(f"{year} {month} {day}", "%Y %b %d").date()


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    bundle, out_dir = sys.argv[1:3]
    with open(bundle, "rb") as f:
        data = f.read()
    date = bundle_date(data, sys.argv[3] if len(sys.argv) == 4 else None)
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", data, re.S)
    if not blocks:
        sys.exit("make-root-store: no certificate in the bundle")
    store, kept, dropped, kinds = [], [], [], collections.Counter()
    for block in blocks:
        der = base64.b64decode(b"".join(block.split()), validate=True)
        entry, name, last, kind, usable = root(der)
        line = f"{hashlib.sha256(der).hexdigest()}  {last}  {kind:<8}  {name}\n"
        kinds[kind] += 1
        if usable:
            store.append(entry)
        (kept if usable else dropped).append(line)
    if len(set(store)) != len(store):
        sys.exit("make-root-store: the same root twice")
    store.sort()
    kept.sort(key=lambda s: (s[78:], s))
    dropped.sort(key=lambda s: (s[78:], s))
    checksum = hashlib.sha256(data).hexdigest()
    with open(f"{out_dir}/roots.der", "wb") as f:
        f.write(b"".join(store))
    with open(f"{out_dir}/roots.day", "w", encoding="ascii") as f:
        f.write(f"{(date - datetime.date(1970, 1, 1)).days}\n")
    with open(f"{out_dir}/roots.txt", "w", encoding="utf-8") as f:
        f.write(f"""# Written by scripts/make-root-store.py: the contents of roots.der. Do not edit.
# Origin: Mozilla's CA certificate list (certdata.txt of NSS) of {date}, as a PEM bundle with the SHA-256
# {checksum}
# This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL
# was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
# Columns: SHA-256 of the certificate, last day of its validity, key, name.

[in the store: {len(kept)}]
{"".join(kept)}
[left out, no verifier for the key: {len(dropped)}]
{"".join(dropped)}""")
    print(f"input:    {len(data)} bytes, SHA-256 {checksum}, list of {date}")
    print("keys:     " + ", ".join(f"{n} x {kind}" for kind, n in sorted(kinds.items())))
    print(f"store:    {len(kept)} roots, {sum(map(len, store))} bytes")
    print(f"left out: {len(dropped)}")
    print("".join("  " + line for line in dropped), end="")


main()
