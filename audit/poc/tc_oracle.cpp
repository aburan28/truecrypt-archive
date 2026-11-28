/*
 Victim-side oracle for the audit PoCs.

 Everything cryptographic here is the UNMODIFIED TrueCrypt 7.1a code from
 "TrueCrypt 7.1a Source.tar.gz" (Volume/, Platform/, Crypto/, Common/); this file only
 parses arguments and calls into it. The attacker side lives in the Python scripts and never
 sees the keys that are passed to this process.

   tc_oracle cbc-enc|cbc-dec|xts-enc|xts-dec <cipher> <key-hex> <modekey-hex> <first-sector>
         cipher: aes | blowfish.  512-byte sectors are read from stdin, written to stdout.
         cbc: modekey = 32-byte IV/whitening seed.  xts: modekey = secondary key.
   tc_oracle xts-buf <cipher> <key-hex> <modekey-hex> 0
         decrypts stdin as ONE buffer (EncryptionMode::Decrypt), the way volume headers are processed
   tc_oracle kdf <ripemd160|sha512|whirlpool|sha1> <password-hex> <salt-hex> <length>
         header key derivation with the release's own iteration count; prints hex
   tc_oracle keyfile <password-hex|-> <keyfile>...
         prints the effective password after Keyfile::ApplyListToPassword, as hex
   tc_oracle kdf-bench <seconds-per-prf>
         single-thread header-key derivations per second for every PRF / iteration count
*/
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>
#include "Platform/Platform.h"
#include "Volume/Cipher.h"
#include "Volume/EncryptionModeCBC.h"
#include "Volume/EncryptionModeXTS.h"
#include "Volume/Keyfile.h"
#include "Volume/Pkcs5Kdf.h"
#include "Volume/VolumePassword.h"

using namespace TrueCrypt;
using namespace std;

static vector <byte> Unhex (const string &s)
{
	vector <byte> v;
	if (s == "-") return v;
	for (size_t i = 0; i + 1 < s.size(); i += 2)
		v.push_back ((byte) strtoul (s.substr (i, 2).c_str(), NULL, 16));
	return v;
}

static void PrintHex (const byte *p, size_t n)
{
	for (size_t i = 0; i < n; i++) printf ("%02x", p[i]);
	printf ("\n");
}

static double Now ()
{
	struct timespec ts;
	clock_gettime (CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static int SectorCmd (int argc, char **argv)
{
	if (argc != 6) return 2;
	string cmd = argv[1], cipherName = argv[2];
	vector <byte> key = Unhex (argv[3]), modeKey = Unhex (argv[4]);
	uint64 firstSector = strtoull (argv[5], NULL, 10);

	shared_ptr <TrueCrypt::Cipher> cipher;
	if (cipherName == "aes") cipher.reset (new CipherAES);
	else if (cipherName == "blowfish") cipher.reset (new CipherBlowfish);
	else return 2;
	if (key.size() != cipher->GetKeySize()) { fprintf (stderr, "key must be %d bytes\n", (int) cipher->GetKeySize()); return 2; }
	cipher->SetKey (ConstBufferPtr (&key[0], key.size()));

	CipherList ciphers;
	ciphers.push_back (cipher);

	shared_ptr <EncryptionMode> mode;
	if (cmd.compare (0, 3, "cbc") == 0) mode.reset (new EncryptionModeCBC);
	else mode.reset (new EncryptionModeXTS);
	mode->SetCiphers (ciphers);
	mode->SetKey (ConstBufferPtr (&modeKey[0], modeKey.size()));

	vector <byte> data;
	byte buf[4096];
	size_t n;
	while ((n = fread (buf, 1, sizeof (buf), stdin)) > 0)
		data.insert (data.end(), buf, buf + n);
	if (data.empty() || data.size() % (cmd == "xts-buf" ? 16 : 512)) { fprintf (stderr, "need whole 512-byte sectors (16-byte blocks for xts-buf)\n"); return 2; }

	if (cmd == "xts-buf")
		mode->Decrypt (&data[0], data.size());
	else if (cmd.find ("enc") != string::npos)
		mode->EncryptSectorsCurrentThread (&data[0], firstSector, data.size() / 512, 512);
	else
		mode->DecryptSectorsCurrentThread (&data[0], firstSector, data.size() / 512, 512);

	fwrite (&data[0], 1, data.size(), stdout);
	return 0;
}

static int KeyfileCmd (int argc, char **argv)
{
	if (argc < 4) return 2;
	vector <byte> pw = Unhex (argv[2]);
	shared_ptr <VolumePassword> password (pw.empty() ? new VolumePassword : new VolumePassword (&pw[0], pw.size()));
	shared_ptr <KeyfileList> keyfiles (new KeyfileList);
	for (int i = 3; i < argc; i++)
		keyfiles->push_back (make_shared <Keyfile> (FilesystemPath (string (argv[i]))));

	shared_ptr <VolumePassword> eff = Keyfile::ApplyListToPassword (keyfiles, password);
	PrintHex (eff->DataPtr(), eff->Size());
	return 0;
}

static int KdfCmd (int argc, char **argv)
{
	if (argc != 6) return 2;
	string prf = argv[2];
	vector <byte> pw = Unhex (argv[3]), salt = Unhex (argv[4]);
	shared_ptr <Pkcs5Kdf> kdf;
	if (prf == "ripemd160") kdf.reset (new Pkcs5HmacRipemd160);
	else if (prf == "sha512") kdf.reset (new Pkcs5HmacSha512);
	else if (prf == "whirlpool") kdf.reset (new Pkcs5HmacWhirlpool);
	else if (prf == "sha1") kdf.reset (new Pkcs5HmacSha1);
	else return 2;
	SecureBuffer dk (atoi (argv[5]));
	kdf->DeriveKey (dk, VolumePassword (&pw[0], pw.size()), ConstBufferPtr (&salt[0], salt.size()));
	PrintHex (dk.Ptr(), dk.Size());
	return 0;
}

static int KdfBench (int argc, char **argv)
{
	double seconds = argc > 2 ? atof (argv[2]) : 2.0;
	VolumePassword password ("correct horse battery staple", 28);
	byte salt[64];
	memset (salt, 0x5a, sizeof (salt));

	Pkcs5KdfList kdfs = Pkcs5Kdf::GetAvailableAlgorithms();
	kdfs.push_back (shared_ptr <Pkcs5Kdf> (new Pkcs5HmacRipemd160_1000));	// system-encryption (pre-boot) variant

	foreach_ref (const Pkcs5Kdf &kdf, kdfs)
	{
		// TrueCrypt derives the maximum header key material for every attempt (cascade + XTS = 192 bytes)
		SecureBuffer dk (192);
		uint64 count = 0;
		double start = Now(), t;
		do { kdf.DeriveKey (dk, password, ConstBufferPtr (salt, sizeof (salt))); count++; } while ((t = Now() - start) < seconds);
		printf ("%-22ls iterations=%-5d %9.1f derivations/s/core\n", kdf.GetName().c_str(), kdf.GetIterationCount(), count / t);
	}
	return 0;
}

int main (int argc, char **argv)
{
	try
	{
		TrueCrypt::Cipher::EnableHwSupport (false);	// portable C AES only: host-independent results
		string cmd = argc > 1 ? argv[1] : "";
		int r = 2;
		if (cmd == "keyfile") r = KeyfileCmd (argc, argv);
		else if (cmd == "kdf-bench") r = KdfBench (argc, argv);
		else if (cmd == "kdf") r = KdfCmd (argc, argv);
		else if (cmd.size() == 7) r = SectorCmd (argc, argv);
		if (r == 2) fprintf (stderr, "usage: see header of tc_oracle.cpp\n");
		return r;
	}
	catch (exception &e)
	{
		fprintf (stderr, "exception: %s\n", e.what());
		return 1;
	}
}
