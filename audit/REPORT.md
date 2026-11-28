# TrueCrypt 1.0 – 7.2: vulnerability assessment of the archived releases

Scope: every TrueCrypt release whose source is in this archive — 1.0, 1.0a, 2.0, 2.1, 2.1a, 3.0a, 3.1, 3.1a,
4.0, 4.1, 4.2, 4.2a, 4.3, 4.3a, 5.0, 5.0a, 5.1, 5.1a, 6.0, 6.0a, 6.1, 6.1a, 6.2, 6.2a, 6.3, 6.3a, 7.0,
7.0a, 7.1, 7.1a, 7.2 (31 Windows trees, 23 Unix trees from 4.0 on), plus the shipped binaries and
the two ancestor programs (sections 4 and 5). Emphasis is on cryptography.

**Bottom line.** No release is safe to keep using. The on-disk cryptography of 5.0+ (XTS) has no
known practical break, but every release has a weak password-hashing work factor, no data
authentication, and unpatched local privilege-escalation bugs in the Windows driver. Volumes
created by 1.0 – 4.0 use a CBC construction that is broken in ways shown below, and 7.1a still
mounts and writes them. 7.2 changes nothing cryptographically; it only removes the ability to
create volumes.

## How to read the confidence labels

| Label | Meaning |
|---|---|
| **Demonstrated** | Reproduced here against the unmodified 7.1a code compiled from this archive (`audit/poc/`). |
| **Read** | Confirmed by reading the source; version range established by grep/diff over all trees. Not executed. |
| **Re-verified** | Found by one source review and then confirmed by a second, independent review instructed to refute it. Corrections from the second review are applied. |
| **Reviewed** | Found by a single delegated source review; the quoted lines were re-read, the rest was not independently re-derived. |
| **Not verified** | Known from the literature or depends on OS behaviour that cannot be seen in source. |

Nothing in the Windows driver or boot loader was executed: there was no Windows kernel test
environment, so those findings are source-level only. The second review confirmed 13 of the 19
claims it was given and corrected 6 in part; it refuted none.

## 1. Cryptographic findings

### C1. Legacy CBC sector mode leaks and is malleable without the key — **Demonstrated**

- **Affected:** volumes created by 1.0 – 4.0 (the only mode), still creatable for some ciphers up to
  4.3a, and still mounted read/write by every later release up to 7.1a (7.2 reads them).
- **Cause:** per-sector IV = `ivSeed XOR sectorNumber`, and the per-sector "whitening" value is a
  CRC-32 of `seed XOR sectorNumber` (`Common/Crypto.c`, `InitSectorIVAndWhitening`; 1.0:
  `Common/VOLUMES.C:36-52`). CRC-32 is affine, so the *difference* of IV and whitening between any
  two sectors is a public function of the two sector numbers.
- **Measured** (`cbc_legacy_attacks.py`, 200 trials per cipher, fresh random keys and sector numbers
  each trial, attacker never given a key):

| Experiment | AES-256 | Blowfish | Control |
|---|---|---|---|
| Watermark: related plaintexts in two sectors give ciphertexts differing by a constant the attacker predicts | 200/200 | 200/200 | unrelated plaintext matched 0/200 |
| Relocation: ciphertext moved to another sector decrypts to the same data (known XOR in first block only) | 200/200 | 200/200 | — |
| Bit-flip: flipping ciphertext bit *k* of block *i* flips plaintext bit *k* of block *i+1* | 200/200 | 200/200 | — |

- **Impact:** an observer can prove a planted file is present in a volume (including a hidden one),
  and anyone with write access can move sectors around or flip chosen plaintext bits undetected.

### C2. 64-bit block ciphers — **Read**

Blowfish, CAST5, Triple-DES (and IDEA in 1.x) were offered for volume creation in the early releases
and remain mountable through 7.1a (`Common/Crypto.c:49-51,74-78` in 7.1a, marked
"Deprecated/legacy"). In CBC, ciphertext-block collisions are expected after about 2^32 blocks
(32 GiB) and each collision reveals the XOR of two plaintext blocks. 4.1 – 4.3a also run LRW over
GF(2^64) for these ciphers, with the same bound.

### C3. Password hashing is far too cheap in every release — **Demonstrated (cost), Read (parameters)**

| Releases | PRF and iterations |
|---|---|
| 1.0 – 2.0 | PBKDF2-HMAC-SHA-1, 2000 |
| 2.1 – 4.3a | SHA-1 or RIPEMD-160, 2000 (Whirlpool 1000 from 4.0) |
| 5.0 – 7.2 | RIPEMD-160 2000, SHA-512 1000, Whirlpool 1000 (SHA-1 2000 mount-only) |
| 5.0 – 7.2, system encryption | RIPEMD-160 **1000** only (`Common/Pkcs5.c`, `bBoot ? 1000 : 2000`) |

Measured on one 2.1 GHz Xeon core, three runs of 2 s each, TrueCrypt's own 7.1a code deriving its
full 192-byte header key:

| PRF | Derivations per second per core |
|---|---|
| RIPEMD-160, 2000 | 42 – 46 |
| RIPEMD-160, 1000 (pre-boot) | 90 – 93 |
| SHA-1, 2000 | 81 – 84 |
| Whirlpool, 1000 | 110 – 128 |
| SHA-512, 1000 | 181 – 202 |

An attacker does not pay that price. Only the first 64 bytes are needed to test AES-XTS, and an
ordinary optimised PBKDF2 (OpenSSL, same core) did 2077 SHA-512 guesses per second — about 10 times
TrueCrypt's own rate — before any GPU is involved. The salt is 64 bytes and random, so there are no
precomputation attacks; the weakness is purely the work factor. Passwords are also capped at 64
bytes.

### C4. Keyfiles are mixed with CRC-32, not a hash — **Demonstrated**

- **Affected:** 4.0 – 7.2 (keyfiles were introduced in 4.0; algorithm unchanged).
- **Cause:** each keyfile byte updates a CRC-32 register whose bytes are added mod 256 into a
  64-byte pool, and the pool is added to the password (`Volume/Keyfile.cpp:60-80`,
  `Common/Keyfiles.c`). The pool is therefore solvable with linear algebra mod 256.
- **Measured** (`keyfile_forgery.py`, 25 trials, verified by the real `Keyfile::ApplyListToPassword`):

| Forgery | Result | Control |
|---|---|---|
| "Null" keyfile (8 KiB) that adds nothing to the password | 25/25 | random file matched 0/25 |
| File that cancels a known keyfile when placed beside it | 25/25 | |
| Different file interchangeable with a given keyfile (224 – 301 KiB) | 25/25 | |

- **Impact:** a keyfile adds at most 64 bytes of secret and none if it can be read. Someone who can
  read a keyfile directory once and write to it later can silently reduce a volume created or
  re-keyed afterwards to password-only protection. A supplied "keyfile" can be worthless without
  the user being able to tell.

### C5. No authentication of data or header — **Demonstrated (properties), by design**

- **Affected:** all releases.
- **Measured on XTS** (`xts_properties.py`, 200 trials): one flipped ciphertext bit garbles exactly
  one 16-byte block with no error (200/200); an old sector image is accepted on rollback
  (200/200); an unchanged 16-byte block is identifiable between two snapshots (200/200).
- The header is protected only by an encrypted magic value and CRC-32s. There is no MAC, so
  tampering is detected only by chance, and a replaced header (for example an older one with a
  password the attacker knows) is accepted.

### C6. LRW mode (4.1 – 4.3a volumes) — **Not verified**

LRW leaks its tweak key if that key is ever stored as plaintext inside the volume it protects, a
known property that led to its replacement by XTS in 5.0. LRW volumes remain mountable through
7.1a.

### C7. Random number generation — **Read**

- **1.0 – 2.1a:** the Windows RNG never calls the OS CSPRNG. Keys depend only on mouse/keyboard
  events and system statistics hashed into a pool (`Common/RANDOM.C`).
- **3.0a – 7.2:** `CryptAcquireContext` is called without `CRYPT_VERIFYCONTEXT`; if it fails the
  code sets `CryptoAPIAvailable = FALSE` and continues silently with the weaker sources
  (`Common/Random.c:101-105` in 7.1a).
- **Unix 5.0 – 7.2:** reads `/dev/urandom` and treats failure as fatal, but does not check for short
  reads (`Core/RandomNumberGenerator.cpp`) — **Reviewed**, no practical impact found.

### C8. Smaller cryptographic and key-handling issues

| Issue | Affected | Confidence |
|---|---|---|
| Table-based AES, Twofish, Serpent: cache-timing side channel for co-located attackers (AES-NI only from 7.0) | all | Not verified |
| Decrypted header (contains master keys) left on the stack; only `keyInfo` and `dk` are wiped (`Common/Volumes.c:553-554`, 7.1a) | 1.0 – 7.2 | Re-verified |
| Master keys in non-paged RAM; hibernation and crash dumps only encrypted from 7.0, and only with system encryption | all | Reviewed |
| Driver password cache is global, not per user; a second user's empty-password mount tries the first user's cached passwords | 1.0 – 7.2 | Reviewed |
| Linux/macOS-created volumes store the reserved header area as zeros encrypted under the header key; Windows uses a discarded random key. Distinguishes the creating OS for someone who has the password | 6.0 – 7.1a | Re-verified in source; Demonstrated on the shipped 7.1a Linux binary (section 4) |
| Release signatures: both TrueCrypt signing keys are 1024-bit DSA; 100 of 170 signatures use SHA-1 (69 SHA-256, 1 MD5). All 170 verify: 169 with GnuPG, and `e4m202s.zip.sig` with `verify_pgp2_sig.py`, because GnuPG 2.x ignores its obsolete PGP 2.x RSA key (1024-bit, MD5) | archive | Demonstrated |

## 2. Implementation findings

### Windows kernel driver

| ID | Finding | Affected | Severity | Confidence |
|---|---|---|---|---|
| W1 | **Kernel stack overflow via password length.** The mount request's caller-supplied password length reaches `memcpy` into the 64-byte `keyInfo.userKey` field of a stack-local structure (`crypto_loadkey`; 5.1a `Common/Crypto.c:697-701`, called from `Volumes.c:135`). **4.0 – 5.1a:** no length check at all. **6.0 – 6.1:** the main password is checked, but the hidden-volume-protection password is not; reaching it requires supplying a valid volume. **1.0 – 3.1a:** `strlen` on a buffer that need not be terminated overruns by at most about 10 bytes, staying inside the same structure. Fixed in 6.1a | 4.0 – 6.1 (minor in 1.0 – 3.1a) | High | Re-verified |
| W2 | CVE-2015-7358: drive-letter symbolic link checked and created in the caller's namespace only (`Ntdriver.c:2881-2899`, 7.1a). 3.0a – 5.1a create the link with no availability check; in 1.0 – 2.1a the link is created from user mode | 3.0a – 7.2 | High | Re-verified; Windows namespace semantics not verified |
| W3 | CVE-2015-7359: token impersonation level never checked in `IsVolumeAccessibleByCurrentUser` (`Ntdriver.c:3227-3242`), so another user's volumes can be listed and force-dismounted | 6.1 – 7.2 | Medium | Re-verified; abuse depends on OS token behaviour |
| W4 | No per-user access control: any caller can list and dismount everyone's volumes | 1.0 – 6.0a | Medium | Re-verified |
| W5 | Uninitialised kernel pool returned by the mounted-volumes request (about 13 KB) | 1.0 – 6.0a | Medium | Re-verified; depends on the I/O manager not zeroing the buffer |
| W6 | Missing NUL-termination checks on request strings (to 5.1a) and missing input-size checks (to 6.0a) | 1.0 – 6.0a | Medium | Re-verified |
| W7 | Kernel pointer disclosed to any user by `GET_SYSTEM_DRIVE_DUMP_CONFIG` (`Ntdriver.c:1504-1519`) | 7.0 – 7.2 | Low | Read |
| W8 | The open-test request opens caller-supplied paths from kernel context without an access check (file-existence and first-sector oracle) | 1.0 – 7.2 | Low | Re-verified |
| W9 | `IOCTL_DISK_VERIFY`: no size check (1.0 – 5.0), pointer-sized check (5.0a – 6.0a), signed offset check and caller-controlled allocation (6.1 – 7.2) | 1.0 – 7.2 | Low | Re-verified |
| W10 | Pool memory leaked on every per-user access check (token buffer never freed) | 6.1 – 6.3a | Low | Reviewed |

W2 and W3 are the two publicly known flaws fixed in VeraCrypt 1.15; they are present in 7.1a and
7.2, the last TrueCrypt releases.

### Pre-boot loader (5.0 – 7.2)

| ID | Finding | Affected | Confidence |
|---|---|---|---|
| B1 | Typed password left in the BIOS keyboard buffer (no clearing code exists in 5.0) | 5.0 | Re-verified |
| B2 | Boot loader has no integrity check (5.0, 5.0a) or only an additive checksum stored beside it (5.1 – 7.2). Anyone with brief physical access can replace it and capture the password | 5.0 – 7.2 | Re-verified; design limit |
| B3 | Extended-partition chain walk can loop forever on a self-referencing entry and hang pre-boot (`BootDiskIo.cpp:415-446`) | 5.0 – 7.2 | Re-verified |
| B4 | Primary partitions listed after an extended entry are skipped | 5.0 – 7.0 | Reviewed |

### Linux and macOS

| ID | Finding | Affected | Severity | Confidence |
|---|---|---|---|---|
| U1 | Setuid-root install runs `mount`, `losetup`, `dmsetup` through the caller's `PATH` | 4.0 – 4.1 | High (local root) | Re-verified |
| U2 | Setuid-root binary mounts user-supplied volumes with user-chosen options and without `nosuid` | 4.0 – 4.2a | High (local root) | Re-verified |
| U3 | 4.3 adds `nosuid` but not `nodev`. The 4.3 Ubuntu packages in this archive install the binary setuid root by default (mode 4755, section 4); source installs of 4.0 – 4.3 offer it as an option. 4.3a refuses to run setuid and uses `sudo` | 4.3 | Medium | Re-verified; package mode Demonstrated |
| U8 | Fixed-size option buffer overflow in the setuid-root CLI (mostly non-attacker-controlled bytes) | 4.2 – 4.2a | Low | Reviewed |
| U4 | Root-side deserialiser: unbounded length, and a wide-string length that is not a multiple of 4 writes past the heap buffer (`Platform/Serializer.cpp:122-156`) | 5.0 – 7.2 | Medium | Read |
| U5 | Root service builds a shell command from a caller-supplied device string (`Core/Unix/CoreUnix.cpp:57`) and performs unvalidated `chown` | 5.0 – 7.2 | Medium | Read |
| U6 | Volumes are mounted without `nosuid`/`nodev` | 5.0 – 7.2 | Low | Re-verified |
| U7 | Administrator password not wiped after elevation | 5.0 – 6.0a (partly to 7.2) | Low | Re-verified |

U4 and U5 cross a privilege boundary only where `sudo` is configured to let a user run
`truecrypt` without otherwise being root-equivalent.

## 3. Which release has what

| Release | Sector mode for new volumes | Legacy CBC mountable | KDF iterations | Keyfile forgery | W1 stack overflow | CVE-2015-7358 | CVE-2015-7359 |
|---|---|---|---|---|---|---|---|
| 1.0 – 2.1a | CBC + CRC whitening | yes (native) | 2000 | n/a | minor overrun | n/a (link made in user mode) | n/a (no per-user checks) |
| 3.0a – 3.1a | CBC + CRC whitening | yes (native) | 2000 | n/a | minor overrun | yes | n/a |
| 4.0 | CBC + CRC whitening | yes (native) | 1000/2000 | yes | yes | yes | n/a |
| 4.1 – 4.3a | LRW | yes | 1000/2000 | yes | yes | yes | n/a |
| 5.0 – 5.1a | XTS | yes | 1000/2000 | yes | yes | yes | n/a |
| 6.0 – 6.1 | XTS | yes | 1000/2000 | yes | via hidden-protection password | yes | 6.1: yes |
| 6.1a – 6.3a | XTS | yes | 1000/2000 | yes | fixed | yes | yes |
| 7.0 – 7.1a | XTS | yes | 1000/2000 | yes | fixed | yes | yes |
| 7.2 | none (decrypt only) | yes | 1000/2000 | yes | fixed | yes | yes |

7.1a and 7.2 share identical `Crypto/`, `Common/Crypto.c`, `Common/Volumes.c`, `Common/Random.c`
and driver files except `DriveFilter.c` (checked with `diff`).

## 4. The shipped binaries

Static checks read file headers only. One binary was executed, in a disposable container, with the
user's explicit approval.

### Does the binary do what the source says? — **Demonstrated** for 7.1a Linux, narrow scope

The shipped 7.1a Linux console binary (x64) created four volumes (RIPEMD-160, SHA-512, Whirlpool,
and one with `--quick`) and changed the password on each. Everything it wrote was then decoded
with code built from the 7.1a source tarball (`binary_vs_source.py`). **70 of 70 checks passed:**

- Primary and backup headers decrypt with the source's PBKDF2 and XTS; all CRC-32s are valid.
- Layout fields match the source; the backup header holds the same master keys under a new salt.
- The 65,024-byte reserved header area is all zeros under the header key, so nothing else is
  stored there (this also demonstrates the Linux/Windows difference in C8).
- The data area decrypts to a FAT file system with the header's master keys.
- After a password change the old password no longer works and the master keys are unchanged.
- `--quick` is ignored for a file container, as the source specifies.

What this does not establish: three regions are indistinguishable from random by design and
cannot be interpreted — the 64-byte salts, the hidden-volume header slots, and free space after
formatting (the source encrypts it under a discarded key). Covert data there cannot be excluded
this way. Mounting, the GUI, and the Windows and macOS binaries were not exercised.

### Hardening of the shipped binaries — **Demonstrated** (headers only)

| Platform | Coverage | Result |
|---|---|---|
| Windows (`pe_survey.py`) | 166 PE files, 34 releases | No executable in any release opts into ASLR, including 7.1a and 7.2. DEP opt-in from 6.0. Authenticode signatures from 4.3 (presence only; chain not validated) |
| Linux (`elf_survey.sh`) | 43 of 97 packages (RPM-based ones not unpacked) | No binary is position-independent or has RELRO. 7.0 – 7.2 ship with an executable stack. Stack protector from 4.3/5.0 on. 4.3 Ubuntu packages are setuid root |
| macOS | 0 of 23 disk images | Not examined |

The executable stack is consistent with assembly objects that lack a non-executable-stack note
(no `.asm` file in the tree has one); the cause was not confirmed.

### 3.0, which has no source in the archive — **Not verified**

The 3.0 and 3.0a drivers match on 38,954 of about 40,000 instructions (97%), with 311 differing
regions, the largest 269 instructions. The 3.0a findings very likely apply to 3.0, but the
differing regions were not reverse-engineered.

## 5. Ancestors: E4M 2.02 and Scramdisk for Linux 0.8 — **Reviewed**

Single delegated source review; two of the claims below were re-read and hold (the E4M header
parser copy, and the Scramdisk setuid `system()` call). Nothing was built or run.

| Program | Finding | Severity |
|---|---|---|
| E4M | Only 64-bit block ciphers; single DES selectable | High |
| E4M | Header parser copies a length taken from the unauthenticated volume header into an 11-byte stack field before validating it; reachable from the kernel mount path with a crafted volume (`VOLUMES1.C:623-656`) | High |
| E4M | Unbounded password length and path concatenation in the driver; no access control on driver requests | High |
| E4M | Key derivation: 1000 iterations (E4M format) or a home-made 200-iteration scheme (SFS format); 16-bit password check; 20-byte salt | High |
| E4M | RNG returns raw pool state, no OS generator; plaintext password cache in the driver | Medium |
| Scramdisk | Passphrase hashed once, with no salt and no iterations | High |
| Scramdisk | Tools installed setuid root: `sdmount` mounts a user-built container anywhere without `nosuid`; `sdcreate` passes a user-supplied command to `system()` as root (`sdcreate.cpp:191-199`, `Makefile:80-84`) | Critical |
| Scramdisk | Kernel module uses caller-supplied pointers without `copy_from_user` | High |
| Scramdisk | Per-sector IV is an affine function of the sector number; several 64-bit block ciphers | Medium |

**What TrueCrypt 1.0 inherited from E4M:** the unbounded password `strlen` (W1), the driver's
missing access control (W4) and string checks (W6), the plaintext password cache, the RNG output
stage, 64-bit-only ciphers, and the Windows 9x driver's unchecked copies. **What it fixed:** the
legacy formats and their header parser, the 16-bit check (replaced by a magic value plus CRC-32),
the salt (64 bytes) and iteration count (2000), and single DES. **What it changed for the worse:**
E4M's sector mode mixed the whole sector's plaintext into the IV; TrueCrypt 1.0 replaced that with
the public-difference IV and whitening broken in C1.

## 6. Recommendations

1. Treat every TrueCrypt release as end-of-life. Migrate data to a maintained tool (VeraCrypt can
   convert TrueCrypt volumes; LUKS2 and BitLocker are alternatives).
2. Volumes created by 1.0 – 4.3a (CBC or LRW, or any 64-bit cipher): mount once, read-only, on an
   offline machine, and copy the data out. Do not keep writing to them.
3. Until migration: use a long random passphrase (the work factor gives little help), do not rely
   on keyfiles for secrecy, and do not install the Windows driver on multi-user machines.
4. Do not install 4.0 – 4.3 on Linux with the setuid option.

## 7. What was not done

- No Windows kernel or pre-boot code was executed; W1 – W10 and B1 – B4 are untested at runtime.
- Source-to-binary agreement was tested only for the 7.1a Linux console binary, and only for
  volume creation and password change. No binary was rebuilt for a byte-for-byte comparison.
- The 3.0 binaries were compared with 3.0a but not reverse-engineered; macOS images and RPM-based
  Linux packages were not unpacked.
- The E4M and Scramdisk review (section 5) was not independently repeated.
- The 7.2 Unix tree has no volume-creation code, so creation-path findings stop at 7.1a.
- GPU cracking rates were not measured; only the single-core figures above are from this work.
- CVE identifiers for the Linux setuid issues (U1 – U3) were not matched from source alone.

## 8. Reproducing the measurements

Requires `gcc`, `g++`, `nasm`, `python3`. The build extracts `TrueCrypt 7.1a Source.tar.gz` from
this archive into a temporary directory and compiles its `Volume/`, `Platform/`, `Crypto/` and
`Common/` code unmodified; the only additions are a type-only PKCS#11 header stub and three
never-called security-token stubs. Hardware AES is disabled so results do not depend on the CPU.

```sh
ORACLE=$(audit/poc/build.sh | tail -1)
python3 audit/poc/cbc_legacy_attacks.py "$ORACLE" 200 1   # C1
python3 audit/poc/keyfile_forgery.py   "$ORACLE" 25 1    # C4
python3 audit/poc/xts_properties.py    "$ORACLE" 200 1   # C5
"$ORACLE" kdf-bench 2                                    # C3
python3 audit/poc/verify_pgp2_sig.py e4m_public_pgp_key.asc e4m202s.zip.sig e4m202s.zip
python3 audit/poc/pe_survey.py .                         # section 4, Windows
sh audit/poc/elf_survey.sh .                             # section 4, Linux
```

`binary_vs_source.py <oracle> <shipped-truecrypt-binary>` (section 4) executes the archived 7.1a
Linux binary and needs the FUSE 2 runtime library; run it only in a disposable environment.

The last two script arguments are the trial count and RNG seed; each script exits non-zero if any
experiment or control deviates from the table above.
