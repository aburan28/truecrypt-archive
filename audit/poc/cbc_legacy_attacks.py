#!/usr/bin/env python3
"""
Keyless attacks on TrueCrypt's legacy CBC sector mode (the only mode in 1.0-4.0, still mountable
and writable up to 7.1a).

    sector IV   = ivSeed[0..]  XOR sectorNumber        (secret seed, but XORed with a public counter)
    whitening   = CRC32(seed' XOR sectorNumber) terms  (CRC32 is affine over GF(2))

Because both per-sector values are "secret XOR public-linear", the *difference* between any two
sectors is public. The attacker below never sees a key; the victim is the unmodified 7.1a code
behind tc_oracle (EncryptionModeCBC).

Experiments (each with fresh random keys and random sector numbers per trial):
  E1 watermark    related plaintexts in two sectors -> ciphertexts differ by a constant the
                  attacker predicts without the key (control: unrelated plaintexts never match)
  E2 relocation   ciphertext moved from sector m to sector n decrypts to the same plaintext,
                  except for a known XOR in the first cipher block
  E3 bit-flip     flipping ciphertext bit k of block i flips plaintext bit k of block i+1

usage: cbc_legacy_attacks.py /path/to/tc_oracle [trials] [seed]
"""
import random
import struct
import subprocess
import sys
import zlib

ORACLE = sys.argv[1]
TRIALS = int(sys.argv[2]) if len(sys.argv) > 2 else 200
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
rng = random.Random(SEED)

CIPHERS = {"aes": (32, 16), "blowfish": (56, 8)}  # name -> (key bytes, block bytes)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


class Victim:
    """Holds the secret keys; only encrypt/decrypt-at-sector is exposed."""

    def __init__(self, cipher):
        self.cipher = cipher
        self._key = rng.randbytes(CIPHERS[cipher][0]).hex()
        self._seed = rng.randbytes(32).hex()

    def _run(self, op, sector, data):
        return subprocess.run([ORACLE, op, self.cipher, self._key, self._seed, str(sector)],
                              input=data, stdout=subprocess.PIPE, check=True).stdout

    def write(self, sector, plaintext):
        return self._run("cbc-enc", sector, plaintext)

    def read(self, sector, ciphertext):
        return self._run("cbc-dec", sector, ciphertext)


# ---- attacker-side public computations (no key material) ---------------------------------

def crc_lin(x):
    """Linear part of the 4-byte CRC32 used for whitening: crc(a^x) = crc(a) ^ crc_lin(x)."""
    return zlib.crc32(struct.pack("<I", x)) ^ zlib.crc32(b"\0\0\0\0")


def whitening_delta(n, m):
    d = n ^ m
    w = crc_lin(d & 0xFFFFFFFF) ^ crc_lin(d >> 32)
    return struct.pack("<II", w, w)  # 8 bytes, repeated over every 8 bytes of the sector


def iv_delta(n, m, block):
    return struct.pack("<Q", n ^ m) * (block // 8)


def predicted_ct_delta(n, m):
    return whitening_delta(n, m) * 64


def rand_sector_pair():
    hi = rng.choice([20, 31, 40, 63])  # also exercise sector numbers above 2^32
    n, m = rng.getrandbits(hi), rng.getrandbits(hi)
    return (n, m) if n != m else (n, m + 1)


def run():
    results = {}
    for cipher, (_, block) in CIPHERS.items():
        e1 = e1_ctrl = e2 = e3 = 0
        for _ in range(TRIALS):
            v = Victim(cipher)
            n, m = rand_sector_pair()

            # E1: watermark. Victim stores attacker-influenced data (e.g. a downloaded file).
            p_n = rng.randbytes(512)
            p_m = xor(p_n[:block], iv_delta(n, m, block)) + p_n[block:]
            c_n, c_m = v.write(n, p_n), v.write(m, p_m)
            e1 += xor(c_n, c_m) == predicted_ct_delta(n, m)
            # control: independent plaintext in sector m
            e1_ctrl += xor(c_n, v.write(m, rng.randbytes(512))) == predicted_ct_delta(n, m)

            # E2: relocate sector m's ciphertext to sector n.
            secret = rng.randbytes(512)
            c_src = v.write(m, secret)
            forged = xor(c_src, predicted_ct_delta(n, m))
            got = v.read(n, forged)
            e2 += got == xor(secret[:block], iv_delta(n, m, block)) + secret[block:]

            # E3: CBC bit flip.
            i, bit = rng.randrange(0, 512 // block - 1), rng.randrange(block * 8)
            mask = bytearray(512)
            mask[i * block + bit // 8] = 1 << (bit % 8)
            got = v.read(m, xor(c_src, mask))
            diff = xor(got, secret)
            nxt = bytearray(512)
            nxt[(i + 1) * block + bit // 8] = 1 << (bit % 8)
            # block i is garbled, block i+1 has exactly the chosen bit flipped, the rest untouched
            want_rest = diff[: i * block] + diff[(i + 1) * block:]
            e3 += want_rest == bytes(nxt[: i * block] + nxt[(i + 1) * block:])
        results[cipher] = (e1, e1_ctrl, e2, e3)

    print(f"trials per cipher: {TRIALS}, rng seed: {SEED}")
    print(f"{'cipher':10} {'E1 watermark':>14} {'E1 control':>12} {'E2 relocation':>15} {'E3 bit-flip':>13}")
    for cipher, (e1, c, e2, e3) in results.items():
        print(f"{cipher:10} {e1:>10}/{TRIALS} {c:>8}/{TRIALS} {e2:>11}/{TRIALS} {e3:>9}/{TRIALS}")
    ok = all(r == (TRIALS, 0, TRIALS, TRIALS) for r in results.values())
    print("RESULT:", "all attacks succeed deterministically; control never matches" if ok else "UNEXPECTED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(run())
