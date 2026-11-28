#!/usr/bin/env python3
"""
Verify a PGP 2.x (version 2/3 packet, RSA + MD5) detached signature without GnuPG.

GnuPG 2.x ignores version 2/3 public keys ("obsolete version"), so it reports "No public key"
for e4m202s.zip.sig. This script parses the old-format packets itself and checks the
PKCS#1 v1.5 RSA/MD5 signature (RFC 4880 section 5.2.2 and 5.5.2).

usage: verify_pgp2_sig.py <armored-public-key> <detached-sig> <signed-file>
"""
import base64, hashlib, sys


def dearmor(data):
    if not data.lstrip().startswith(b"-----BEGIN"):
        return data
    lines = data.strip().splitlines()
    body = []
    for line in lines[1:]:
        if line.startswith(b"-----END"):
            break
        if b":" in line or not line.strip():      # armor headers / blank separator
            body = []
            continue
        if line.startswith(b"="):                 # CRC-24 line
            break
        body.append(line)
    return base64.b64decode(b"".join(body))


def packets(data):
    i = 0
    while i < len(data):
        ctb = data[i]
        if not ctb & 0x80 or ctb & 0x40:
            raise ValueError("only old-format packets are expected here")
        tag, ltype = (ctb >> 2) & 0xF, ctb & 3
        n = {0: 1, 1: 2, 2: 4}[ltype]
        length = int.from_bytes(data[i + 1:i + 1 + n], "big")
        yield tag, data[i + 1 + n:i + 1 + n + length]
        i += 1 + n + length


def mpi(buf, pos):
    bits = int.from_bytes(buf[pos:pos + 2], "big")
    n = (bits + 7) // 8
    return int.from_bytes(buf[pos + 2:pos + 2 + n], "big"), pos + 2 + n


def main(key_path, sig_path, data_path):
    key = next(p for t, p in packets(dearmor(open(key_path, "rb").read())) if t == 6)
    assert key[0] in (2, 3) and key[7] == 1, "expected a v2/v3 RSA key"
    n, pos = mpi(key, 8)
    e, _ = mpi(key, pos)
    keyid = n & (2**64 - 1)

    sig = next(p for t, p in packets(dearmor(open(sig_path, "rb").read())) if t == 2)
    assert sig[0] in (2, 3) and sig[1] == 5
    hashed, issuer, pkalgo, halgo, left16 = sig[2:7], int.from_bytes(sig[7:15], "big"), sig[15], sig[16], sig[17:19]
    s, _ = mpi(sig, 19)
    assert pkalgo == 1 and halgo == 1, "expected RSA + MD5"

    digest = hashlib.md5(open(data_path, "rb").read() + hashed).digest()
    k = (n.bit_length() + 7) // 8
    em = pow(s, e, n).to_bytes(k, "big")
    prefix = bytes.fromhex("3020300c06082a864886f70d020505000410")     # DigestInfo for MD5
    want = b"\x00\x01" + b"\xff" * (k - 3 - len(prefix) - 16) + b"\x00" + prefix + digest

    print(f"key: RSA {n.bit_length()} bits, e={e}, key id {keyid:016X}; signature issuer {issuer:016X}")
    print(f"signature created (unix time): {int.from_bytes(hashed[1:5], 'big')}, hash: MD5")
    ok = issuer == keyid and digest[:2] == left16 and em == want
    print("GOOD signature" if ok else "BAD signature")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
