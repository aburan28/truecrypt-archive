#!/bin/sh
# Static hardening survey of the Linux binaries shipped in this archive. Nothing is executed.
# Unpacks each Linux tarball (.deb via ar, or the 6.3a+ self-extracting setup script) into a temp
# dir and reports for every ELF file: PIE, GNU_STACK flags, RELRO, stack-protector, and mode bits.
# usage: elf_survey.sh <archive-dir>
set -u
A=$(cd "$1" && pwd); W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
printf '%-44s %-22s %-4s %-5s %-7s %-6s %s\n' package file PIE stack RELRO canary mode
for t in "$A"/truecrypt-*-x86.tar.gz "$A"/truecrypt-*-x64.tar.gz "$A"/TrueCrypt-7.2-Linux-*.tar.gz; do
	[ -f "$t" ] || continue
	d="$W/$(basename "$t" .tar.gz)"; mkdir -p "$d/x" "$d/root"; tar xzf "$t" -C "$d/x" 2>/dev/null
	find "$d/x" -type f | while read -r f; do
		case "$f" in
		*.deb) (cd "$d/root" && ar x "$f" 2>/dev/null && for dt in data.tar.*; do tar xf "$dt" 2>/dev/null; done) ;;
		*setup*) n=$(grep -a -m1 '^PACKAGE_START=' "$f" | cut -d= -f2)
			[ -n "$n" ] && tail -n +"$n" "$f" | tar xzf - -C "$d/root" 2>/dev/null ;;
		esac
	done
	find "$d/root" "$d/x" -type f | while read -r f; do
		head -c 4 "$f" | grep -q ELF || continue
		ph=$(readelf -lW "$f" 2>/dev/null)
		pie=no; readelf -hW "$f" | grep -q 'Type:.*DYN' && pie=yes
		stack=$(echo "$ph" | awk '/GNU_STACK/{print $(NF-1)}'); [ -z "$stack" ] && stack=none
		relro=no; echo "$ph" | grep -q GNU_RELRO && relro=partial
		readelf -dW "$f" 2>/dev/null | grep -q BIND_NOW && [ "$relro" = partial ] && relro=full
		canary=no; readelf -sW "$f" 2>/dev/null | grep -q __stack_chk_fail && canary=yes
		printf '%-44s %-22s %-4s %-5s %-7s %-6s %s\n' "$(basename "$t" .tar.gz)" "$(basename "$f")" "$pie" "$stack" "$relro" "$canary" "$(stat -c %a "$f")"
	done
done
