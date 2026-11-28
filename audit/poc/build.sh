#!/bin/sh
# Builds tc_oracle against the unmodified TrueCrypt 7.1a sources from this archive.
# Usage: audit/poc/build.sh [build-dir]      (default: a fresh temp dir; prints the binary path)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ARCHIVE=$(cd "$HERE/../.." && pwd)
B=${1:-$(mktemp -d)}
mkdir -p "$B/src" "$B/obj" "$B/stub"
tar xzf "$ARCHIVE/TrueCrypt 7.1a Source.tar.gz" -C "$B/src" --strip-components=1
T="$B/src"

# Keyfile.cpp includes the PKCS#11 SDK header for security-token keyfiles. Only type names are
# needed to compile; no token code is exercised by the PoCs.
cat > "$B/stub/pkcs11.h" <<'EOF'
typedef unsigned long CK_ULONG, CK_RV, CK_SLOT_ID, CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_OBJECT_CLASS, CK_ATTRIBUTE_TYPE, CK_USER_TYPE, CK_FLAGS, CK_STATE;
typedef void *CK_FUNCTION_LIST_PTR, *CK_VOID_PTR; typedef unsigned char CK_BYTE, CK_UTF8CHAR; typedef CK_BYTE *CK_BYTE_PTR;
struct CK_VERSION { CK_BYTE major, minor; }; struct CK_SLOT_INFO { int x; }; struct CK_TOKEN_INFO { int x; };
struct CK_SESSION_INFO { int x; }; struct CK_ATTRIBUTE { int x; }; struct CK_INFO { int x; };
EOF

DEFS="-D_FILE_OFFSET_BITS=64 -DTC_UNIX -DTC_LINUX -DTC_ARCH_X64 -DTC_NO_GUI -I$T -I$T/Crypto -I$B/stub"
CXXF="-O2 -w -fno-strict-aliasing -fpermissive -std=gnu++98 -include typeinfo $DEFS"   # -O2 -fno-strict-aliasing as upstream
CF="-O2 -w -fno-strict-aliasing -fcommon $DEFS"

# Portable C cipher implementations; the AES-NI glue is assembled as upstream does (needs nasm) because
# Cipher.cpp references it, but tc_oracle disables hardware AES so results do not depend on the host CPU.
nasm -Ox -D __GNUC__ -f elf64 -o "$B/obj/A_Aes_hw_cpu.o" "$T/Crypto/Aes_hw_cpu.asm"
for f in Common/Crc.c Common/Endian.c Common/GfMul.c Common/Pkcs5.c \
         Crypto/Aescrypt.c Crypto/Aeskey.c Crypto/Aestab.c Crypto/Blowfish.c Crypto/Cast.c Crypto/Des.c \
         Crypto/Serpent.c Crypto/Twofish.c Crypto/Rmd160.c Crypto/Sha1.c Crypto/Sha2.c Crypto/Whirlpool.c; do
	gcc -c $CF "$T/$f" -o "$B/obj/C_$(basename "$f" .c).o"
done
for f in "$T"/Volume/*.cpp "$T"/Platform/*.cpp "$T"/Platform/Unix/*.cpp; do
	g++ -c $CXXF "$f" -o "$B/obj/$(echo "${f#$T/}" | tr '/' '_' | sed 's/\.cpp$/.o/')"
done
# Stubs for the security-token entry points referenced by Keyfile.cpp (never reached: no token paths are used).
cat > "$B/obj/stubs.cpp" <<'EOF'
#include "Platform/Platform.h"
#include "Common/SecurityToken.h"
namespace TrueCrypt {
	bool SecurityToken::IsKeyfilePathValid (const wstring &) { return false; }
	void SecurityToken::GetKeyfileData (const SecurityTokenKeyfile &, vector <byte> &) { throw NotApplicable (SRC_POS); }
	SecurityTokenKeyfile::SecurityTokenKeyfile (const SecurityTokenKeyfilePath &) { throw NotApplicable (SRC_POS); }
}
EOF
g++ -c $CXXF "$B/obj/stubs.cpp" -o "$B/obj/stubs.o"
g++ $CXXF "$HERE/tc_oracle.cpp" "$B"/obj/*.o -lpthread -o "$B/tc_oracle"
echo "$B/tc_oracle"
