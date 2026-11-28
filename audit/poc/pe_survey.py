#!/usr/bin/env python3
"""
Static survey of the Windows binaries shipped in this archive. Nothing is executed.

For each release it unpacks the distribution (plain zip for 1.0-4.3a, TrueCrypt's self-extracting
"TCINSTRT" installer format for 5.0+, as defined in Setup/SelfExtract.c) and reports, per PE file:
  ASLR  IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE     DEP   IMAGE_DLLCHARACTERISTICS_NX_COMPAT
  SEH   SafeSEH table present (32-bit images; needs a load-config directory)
  SIG   Authenticode signature present (certificate table; presence only, chain not validated)
Kernel drivers (.sys) are not subject to the user-mode ASLR/DEP opt-in flags; for them only SIG is meaningful.
Stack-cookie (/GS) use is not reported: it cannot be read reliably from headers.

usage: pe_survey.py <archive-dir> [--extract-to DIR]
"""
import glob, io, os, re, struct, sys, zipfile, zlib


def pe_info(data):
    if data[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        return None
    machine, nsect, tstamp = struct.unpack_from("<HHI", data, pe + 4)
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    pe32p = magic == 0x20B
    linker = f"{data[opt + 2]}.{data[opt + 3]}"
    dllchar = struct.unpack_from("<H", data, opt + 70)[0]
    dd = opt + (112 if pe32p else 96)
    ndirs = struct.unpack_from("<I", data, dd - 4)[0]
    dirs = [struct.unpack_from("<II", data, dd + 8 * i) for i in range(min(ndirs, 16))]
    sects = []
    so = opt + struct.unpack_from("<H", data, pe + 20)[0]
    for i in range(nsect):
        name, vsz, va, rsz, raw = struct.unpack_from("<8sIIII", data, so + 40 * i)
        sects.append((va, max(vsz, rsz), raw))

    def rva2off(rva):
        for va, sz, raw in sects:
            if va <= rva < va + sz:
                return rva - va + raw
        return None

    gs = seh = False
    if len(dirs) > 10 and dirs[10][0]:
        off = rva2off(dirs[10][0])
        if off is not None:
            size = struct.unpack_from("<I", data, off)[0]
            if pe32p:
                gs = size >= 96 and struct.unpack_from("<Q", data, off + 88)[0] != 0
            else:
                gs = size >= 64 and struct.unpack_from("<I", data, off + 60)[0] != 0
                seh = size >= 72 and struct.unpack_from("<I", data, off + 64)[0] != 0
    return dict(arch="x64" if pe32p else "x86", year=1970 + tstamp // 31556952, linker=linker,
                aslr=bool(dllchar & 0x40), dep=bool(dllchar & 0x100), seh=seh, gs=gs,
                sig=len(dirs) > 4 and dirs[4][1] > 0)


def unpack_tcinstrt(data):
    """Files inside a TrueCrypt 5.0+ self-extracting installer (Setup/SelfExtract.c)."""
    start = data.rfind(b"TCINSTRT")
    if start < 0:
        return {}
    pos = start + 8
    ulen, clen = struct.unpack_from(">II", data, pos)
    try:
        raw = zlib.decompress(data[pos + 8:pos + 8 + clen], -15)
    except zlib.error:
        return {}
    files, p = {}, 0
    while p + 10 <= min(len(raw), ulen):
        nlen = struct.unpack_from(">H", raw, p)[0]
        name = raw[p + 2:p + 2 + nlen].decode("latin1")
        crc, flen = struct.unpack_from(">II", raw, p + 2 + nlen)
        body = raw[p + 10 + nlen:p + 10 + nlen + flen]
        if zlib.crc32(body) != crc:
            raise ValueError(f"CRC mismatch for {name}")
        files[name] = body
        p += 10 + nlen + flen
    return files


def version_key(v):
    m = re.match(r"(\d+)\.(\d+)([a-z]?)(?:-(\d+))?", v)
    return (int(m[1]), int(m[2]), m[3], int(m[4] or 0))


def collect(archive):
    out = {}
    for path in glob.glob(os.path.join(archive, "truecrypt-*.zip")):
        v = re.match(r"truecrypt-([0-9.a-z]+)\.zip$", os.path.basename(path))
        if not v or "source" in path:
            continue
        with zipfile.ZipFile(path) as z:
            out[v[1]] = {n: z.read(n) for n in z.namelist() if n.lower().endswith((".exe", ".sys", ".vxd", ".dll"))}
    for path in glob.glob(os.path.join(archive, "TrueCrypt Setup *.exe")) + glob.glob(os.path.join(archive, "TrueCrypt-7.2.exe")):
        v = re.search(r"(\d+\.\d+[a-z]?(?:-\d+)?)\.exe$", path)[1]
        data = open(path, "rb").read()
        files = {"<installer>": data}
        files.update({n: b for n, b in unpack_tcinstrt(data).items() if n.lower().endswith((".exe", ".sys", ".dll"))})
        out[v] = files
    return out


def main():
    archive = sys.argv[1]
    dest = sys.argv[sys.argv.index("--extract-to") + 1] if "--extract-to" in sys.argv else None
    yn = lambda b: "yes" if b else "no"
    print(f"{'release':9} {'file':34} {'arch':4} {'built':5} {'link':5} {'ASLR':4} {'DEP':4} {'SEH':4} {'SIG':4}")
    for v, files in sorted(collect(archive).items(), key=lambda kv: version_key(kv[0])):
        for name, data in sorted(files.items()):
            if dest:
                p = os.path.join(dest, v, name.replace("<", "").replace(">", "").replace("/", "_"))
                os.makedirs(os.path.dirname(p), exist_ok=True)
                open(p, "wb").write(data)
            i = pe_info(data)
            if not i:
                print(f"{v:9} {os.path.basename(name)[:34]:34} (not a PE image)")
                continue
            print(f"{v:9} {os.path.basename(name)[:34]:34} {i['arch']:4} {i['year']:<5} {i['linker']:5} "
                  f"{yn(i['aslr']):4} {yn(i['dep']):4} {yn(i['seh']):4} {yn(i['sig']):4}")


if __name__ == "__main__":
    main()
