#!/usr/bin/env python3
"""
Behavioural source-vs-binary check for the shipped TrueCrypt 7.1a Linux console binary.

The SHIPPED binary (from truecrypt-7.1a-linux-console-x64.tar.gz) creates volumes and changes a
password; every byte it writes is then interpreted with code built from the 7.1a SOURCE tarball
(tc_oracle: PBKDF2, AES, XTS). If the binary derived keys, laid out headers, or encrypted data
differently from the published source, these checks fail.

What this can show: the binary's on-disk format matches the source, and the header areas the
source says are zero really are zero under the header key (no extra data stored there).
What it cannot show: that the 64-byte salts and the regions the source fills with data encrypted
under a discarded random key (hidden-header slots, and free space after a non-quick format)
carry no covert information, or anything about
code paths not exercised here (mounting, GUI, Windows, macOS).

WARNING: this executes an archived, unmaintained binary. Run only in a disposable environment.

usage: binary_vs_source.py /path/to/tc_oracle /path/to/shipped/truecrypt [workdir]
"""
import math
import os
import struct
import subprocess
import sys
import tempfile
import zlib

ORACLE, SHIPPED = sys.argv[1], sys.argv[2]
WORK = sys.argv[3] if len(sys.argv) > 3 else tempfile.mkdtemp()
GROUP = 131072          # primary + hidden header slots; same size again at the end for the backups
HDR = 65536
SIZE = 2 * 1024 * 1024


def shipped(*args):
    r = subprocess.run([SHIPPED, "--text", "--non-interactive", *args], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=300)
    if r.returncode:
        raise RuntimeError(r.stdout.decode(errors="replace")[-400:])


def oracle(*args, data=None):
    return subprocess.run([ORACLE, *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def entropy(b):
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    return -sum(c / len(b) * math.log2(c / len(b)) for c in counts if c)


def open_header(raw, password, prf):
    """Decrypt one 64 KiB header with source-built code. Returns dict or None."""
    salt = raw[:64]
    hk = bytes.fromhex(oracle("kdf", prf, password.encode().hex(), salt.hex(), "64").decode().strip())
    d = oracle("xts-buf", "aes", hk[:32].hex(), hk[32:].hex(), "0", data=raw[64:])
    if d[:4] != b"TRUE":
        return None
    f = lambda off, fmt: struct.unpack_from(fmt, d, off - 64)[0]
    return dict(
        salt=salt, version=f(68, ">H"), key_crc_ok=f(72, ">I") == zlib.crc32(d[192:448]),
        hdr_crc_ok=f(252, ">I") == zlib.crc32(d[:188]), volume_size=f(100, ">Q"),
        area_start=f(108, ">Q"), area_len=f(116, ">Q"), sector=f(128, ">I"),
        master=d[192:224], secondary=d[224:256],
        unused_key_area_zero=not any(d[256:448]), reserved_zero=not any(d[448:]),
        reserved_len=len(d) - 448)


def check_volume(path, password, prf, results, label, quick=False):
    raw = open(path, "rb").read()
    ok = lambda name, cond: results.append((label, name, bool(cond)))
    pri = open_header(raw[:HDR], password, prf)
    bak = open_header(raw[-GROUP:-GROUP + HDR], password, prf)
    ok("primary header decrypts with source KDF + XTS", pri)
    ok("backup header decrypts with source KDF + XTS", bak)
    if not (pri and bak):
        return
    ok("header and key-area CRC-32s valid (both headers)", pri["hdr_crc_ok"] and pri["key_crc_ok"] and bak["hdr_crc_ok"] and bak["key_crc_ok"])
    ok("backup header holds the same master keys, different salt",
       pri["master"] == bak["master"] and pri["secondary"] == bak["secondary"] and pri["salt"] != bak["salt"])
    ok("layout fields as in source (start 128 KiB, 512-byte sectors, sizes consistent)",
       pri["area_start"] == GROUP and pri["sector"] == 512 and pri["volume_size"] == pri["area_len"] == len(raw) - 2 * GROUP)
    ok(f"reserved header area ({pri['reserved_len']} bytes) is all zero under the header key (primary and backup)",
       pri["reserved_zero"] and bak["reserved_zero"])
    ok("unused part of the key area is zero", pri["unused_key_area_zero"] and bak["unused_key_area_zero"])

    # Data area: decrypt with the master keys taken from the header, using source-built XTS.
    area = raw[GROUP:len(raw) - GROUP]
    plain = oracle("xts-dec", "aes", pri["master"].hex(), pri["secondary"].hex(), str(GROUP // 512), data=area)
    ok("data area decrypts to a FAT file system with the header's master keys",
       plain[510:512] == b"\x55\xaa" and b"FAT" in plain[:90])
    # Extent of the FAT structures (boot sector, FATs, root directory) from the decrypted BPB.
    rsvd, nfats, root, fatsz = struct.unpack_from("<H", plain, 14)[0], plain[16], struct.unpack_from("<H", plain, 17)[0], struct.unpack_from("<H", plain, 22)[0]
    fs_end = (rsvd + nfats * fatsz + (root * 32 + 511) // 512) * 512
    rest_raw, rest_plain = area[fs_end:], plain[fs_end:]
    if quick:
        # Source (Main/TextUserInterface.cpp): --quick is forced off for file-hosted volumes, so free
        # space must still be overwritten, exactly as without the flag.
        ok("--quick is ignored for a file container, as the source specifies (free space overwritten)",
           any(rest_raw) and entropy(rest_raw) > 7.9)
    else:
        # Source (Core/VolumeCreator.cpp): free space is zeros encrypted under a discarded random key.
        results.append((label, f"  (info) free space: {len(rest_raw)} bytes, entropy {entropy(rest_raw):.3f} bits/byte, "
                               f"not zero under the master keys ({'as source says' if any(rest_plain) else 'UNEXPECTED'}); not interpretable", None))
    results.append((label, f"  (info) hidden-header slots entropy {entropy(raw[HDR:GROUP]):.3f}/{entropy(raw[-HDR:]):.3f} bits/byte; not interpretable", None))
    return pri


def main():
    os.makedirs(WORK, exist_ok=True)
    rnd = os.path.join(WORK, "rnd")
    open(rnd, "wb").write(os.urandom(4096))
    results = []
    for prf, name, quick in (("ripemd160", "RIPEMD-160", False), ("sha512", "SHA-512", False),
                             ("whirlpool", "Whirlpool", False), ("ripemd160", "RIPEMD-160", True)):
        tag = name + ("/quick" if quick else "")
        vol = os.path.join(WORK, f"vol_{prf}{'_quick' if quick else ''}.tc")
        if os.path.exists(vol):
            os.remove(vol)
        shipped("--create", vol, "--volume-type=normal", f"--size={SIZE}", "--encryption=AES", f"--hash={name}",
                "--filesystem=FAT", "--password=audit-pw-1", "--keyfiles=", f"--random-source={rnd}",
                *(["--quick"] if quick else []))
        before = check_volume(vol, "audit-pw-1", prf, results, f"create/{tag}", quick)

        # The shipped binary now has to decrypt and re-encrypt the header itself.
        shipped("--change", vol, "--password=audit-pw-1", "--keyfiles=", "--new-password=audit-pw-2",
                "--new-keyfiles=", f"--random-source={rnd}")
        raw = open(vol, "rb").read()
        old_still = open_header(raw[:HDR], "audit-pw-1", prf)
        after = check_volume(vol, "audit-pw-2", prf, results, f"change-password/{tag}", quick)
        results.append((f"change-password/{tag}", "old password no longer opens the header; master keys unchanged",
                        old_still is None and before and after and before["master"] == after["master"]))

    width = max(len(l) for l, _, _ in results)
    failed = 0
    for label, name, okv in results:
        if okv is None:
            print(f"{label:{width}}  {name}")
        else:
            failed += not okv
            print(f"{label:{width}}  {'PASS' if okv else 'FAIL'}  {name}")
    checks = sum(1 for r in results if r[2] is not None)
    print(f"\n{checks - failed}/{checks} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
