#!/usr/bin/env python3
"""
XTS (5.0+) properties that follow from the lack of authentication, measured on the unmodified
7.1a EncryptionModeXTS via tc_oracle. Not implementation bugs: design limits of the format.

  X1 block-granular malleability  flipping one ciphertext bit changes exactly one 16-byte
                                  plaintext block (to unpredictable garbage); no error is raised
  X2 rollback                     an old ciphertext of a sector is accepted at the same sector
  X3 same-position determinism    same plaintext block at the same position -> same ciphertext,
                                  so an observer of two snapshots sees which 16-byte blocks changed
  control                         the same plaintext at a different sector encrypts differently

usage: xts_properties.py /path/to/tc_oracle [trials] [seed]
"""
import random, subprocess, sys

ORACLE = sys.argv[1]
TRIALS = int(sys.argv[2]) if len(sys.argv) > 2 else 200
rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)


def tc(op, k1, k2, sector, data):
    return subprocess.run([ORACLE, op, "aes", k1, k2, str(sector)], input=data, stdout=subprocess.PIPE, check=True).stdout


x1 = x2 = x3 = ctrl = 0
for _ in range(TRIALS):
    k1, k2 = rng.randbytes(32).hex(), rng.randbytes(32).hex()
    n = rng.getrandbits(40)
    p_old, p_new = rng.randbytes(512), bytearray(rng.randbytes(512))
    c_old = tc("xts-enc", k1, k2, n, p_old)

    blk, bit = rng.randrange(32), rng.randrange(128)
    c = bytearray(c_old)
    c[blk * 16 + bit // 8] ^= 1 << (bit % 8)
    got = tc("xts-dec", k1, k2, n, bytes(c))
    changed = {i for i in range(32) if got[i * 16:i * 16 + 16] != p_old[i * 16:i * 16 + 16]}
    x1 += changed == {blk}

    keep = rng.randrange(32)                      # victim rewrites the sector, one block unchanged
    p_new[keep * 16:keep * 16 + 16] = p_old[keep * 16:keep * 16 + 16]
    c_new = tc("xts-enc", k1, k2, n, bytes(p_new))
    same = {i for i in range(32) if c_new[i * 16:i * 16 + 16] == c_old[i * 16:i * 16 + 16]}
    x3 += same == {keep}
    x2 += tc("xts-dec", k1, k2, n, c_old) == p_old  # attacker restores the old ciphertext
    ctrl += tc("xts-enc", k1, k2, n + 1, p_old) == c_old

print(f"trials: {TRIALS}")
print(f"X1 one-bit flip garbles exactly one block : {x1}/{TRIALS}")
print(f"X2 rollback to old sector accepted        : {x2}/{TRIALS}")
print(f"X3 unchanged block identifiable           : {x3}/{TRIALS}")
print(f"control: same plaintext, other sector, same ciphertext : {ctrl}/{TRIALS}")
sys.exit(0 if (x1, x2, x3, ctrl) == (TRIALS, TRIALS, TRIALS, 0) else 1)
