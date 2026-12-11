#!/usr/bin/env python3
"""Independent minidump manifest oracle.

Parses the subset of the minidump binary format needed for the forensic
acceptance gate *without* using any Breakpad code:
  - header + stream directory
  - system info stream (OS/CPU text)
  - module list (order, code file name, debug identifier presence)
  - thread list (count) and exception stream (thread id, exception code)

The output is one JSON object per dump (the manifest), consumed by
verify_oracle.py to cross-check minidump_forensics report lines.

Usage: oracle_manifest.py <dump-dir> <output-jsonl>
"""
import json
import os
import struct
import sys

MD_HEADER_SIGNATURE = 0x504D444D
MD_THREAD_LIST_STREAM = 3
MD_MODULE_LIST_STREAM = 4
MD_EXCEPTION_STREAM = 6
MD_SYSTEM_INFO_STREAM = 7
MD_CVINFOELF_SIGNATURE = 0x4270454C
MD_CVINFOPDB70_SIGNATURE = 0x53445352
MD_CVINFOPDB20_SIGNATURE = 0x3031424E


class Reader:
    def __init__(self, data):
        self.d = data

    def u16(self, off):
        return struct.unpack_from("<H", self.d, off)[0]

    def u32(self, off):
        return struct.unpack_from("<I", self.d, off)[0]

    def u64(self, off):
        return struct.unpack_from("<Q", self.d, off)[0]

    def utf16(self, rva):
        length_bytes = self.u32(rva)
        raw = self.d[rva + 4:rva + 4 + length_bytes]
        return raw.decode("utf-16-le", errors="replace")


# MDRawSystemInfo processor architecture -> text, mirroring
# MinidumpSystemInfo::GetCPU exactly.
CPU_NAMES = {
    0: "x86",
    1: "mips",
    5: "arm",
    6: "ppc",
    9: "x86-64",
    11: "ppc64",
    12: "arm64",
}
# platform_id -> GetOS text, mirroring MinidumpSystemInfo::GetOS.
OS_NAMES = {
    0x8101: "mac",
    0x8102: "ios",
    2: "windows",
    0x8201: "linux",
    0x8202: "solaris",
    0x8203: "android",
    0x8204: "ps3",
    0x8205: "nacl",
    0x8206: "fuchsia",
}


def parse(path):
    with open(path, "rb") as f:
        d = f.read()
    r = Reader(d)
    if len(d) < 32 or r.u32(0) != MD_HEADER_SIGNATURE:
        return {"path": path, "status": "unreadable", "error": "bad header"}

    stream_count = r.u32(8)
    directory_rva = r.u32(12)
    streams = {}
    for i in range(stream_count):
        ent = directory_rva + i * 12
        stype = r.u32(ent)
        dsize = r.u32(ent + 4)
        srva = r.u32(ent + 8)
        # First occurrence wins, matching Minidump's stream_map behavior.
        streams.setdefault(stype, (srva, dsize))

    manifest = {"path": path, "status": "ok"}

    # System info.
    if MD_SYSTEM_INFO_STREAM in streams:
        off, _ = streams[MD_SYSTEM_INFO_STREAM]
        arch = r.u16(off)
        platform = r.u32(off + 20)
        manifest["os"] = OS_NAMES.get(platform, "")
        manifest["cpu"] = CPU_NAMES.get(arch, "")
    else:
        manifest["os"] = ""
        manifest["cpu"] = ""

    # On-disk MDRawModule entries are 108 bytes in this corpus (the synth
    # writer emits through misc_record; the two trailing reserved64 fields
    # are absent).  The stride is derived from the stream length rather
    # than assumed so both layouts parse correctly.
    modules = []
    if MD_MODULE_LIST_STREAM in streams:
        off, size = streams[MD_MODULE_LIST_STREAM]
        count = r.u32(off)
        stride = (size - 4) // count if count else 0
        base = off + 4
        for i in range(count):
            m = base + i * stride
            name_rva = r.u32(m + 0x14)
            name = r.utf16(name_rva)
            cv_size = r.u32(m + 0x4C)
            cv_rva = r.u32(m + 0x50)
            has_debug_id = False
            if cv_size >= 4 and cv_rva != 0:
                sig = r.u32(cv_rva)
                if sig == MD_CVINFOPDB70_SIGNATURE:
                    has_debug_id = cv_size >= 25  # header + guid + age
                elif sig == MD_CVINFOELF_SIGNATURE:
                    has_debug_id = cv_size > 4  # at least one build-id byte
                elif sig == MD_CVINFOPDB20_SIGNATURE:
                    has_debug_id = cv_size >= 16
            modules.append({"index": i, "code_file": name,
                            "has_debug_identifier": has_debug_id})
    manifest["modules"] = len(modules)
    manifest["missing"] = [m["index"] for m in modules
                           if not m["has_debug_identifier"]]
    manifest["module_names"] = [m["code_file"] for m in modules]

    # Threads: count only (MDRawThreadList starts with a count).
    if MD_THREAD_LIST_STREAM in streams:
        off, _ = streams[MD_THREAD_LIST_STREAM]
        manifest["threads"] = r.u32(off)
    else:
        manifest["threads"] = 0

    # Exception: thread_id at offset 0, exception code at offset 8.
    if MD_EXCEPTION_STREAM in streams:
        off, size = streams[MD_EXCEPTION_STREAM]
        if size >= 168:
            manifest["exception_thread_id"] = r.u32(off)
            manifest["exception_code"] = r.u32(off + 8)
        else:
            manifest["exception_thread_id"] = None
    else:
        manifest["exception_thread_id"] = None

    return manifest


def main():
    dump_dir, out_path = sys.argv[1], sys.argv[2]
    names = sorted(n for n in os.listdir(dump_dir) if n.endswith(".dmp"))
    with open(out_path, "w") as out:
        for name in names:
            full = os.path.join(dump_dir, name)
            out.write(json.dumps(parse(full), sort_keys=True) + "\n")
    print("oracle: wrote %d manifests to %s" % (len(names), out_path))


if __name__ == "__main__":
    main()
