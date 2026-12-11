#!/usr/bin/env python3
"""Cross-check minidump_forensics JSONL output against the independent
oracle manifest.  Verifies gate 1: modules, debug identifiers, thread
counts and gap decisions agree on every dump.

Usage: verify_oracle.py <oracle.jsonl> <forensics.jsonl>
Exits non-zero with a diagnostic on the first mismatch.
"""
import json
import sys


def load(path):
    rows = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                row = json.loads(line)
                rows[row["path"]] = row
    return rows


def main():
    oracle = load(sys.argv[1])
    report = load(sys.argv[2])
    if len(oracle) != len(report):
        print("COUNT MISMATCH oracle=%d report=%d" %
              (len(oracle), len(report)))
        return 1

    checked = 0
    for path, o in oracle.items():
        r = report.get(path)
        if r is None:
            print("MISSING report row for", path)
            return 1
        if o["status"] == "unreadable":
            if r["status"] != "unreadable":
                print("STATUS mismatch for", path)
                return 1
            continue
        if r["status"] != "ok":
            print("expected ok, got", r["status"], "for", path)
            return 1

        # Module count and order.
        if r["modules"] != o["modules"]:
            print("MODULE COUNT mismatch", path, r["modules"], o["modules"])
            return 1
        # Thread count.
        if r["threads"] != o["threads"]:
            print("THREAD COUNT mismatch", path, r["threads"], o["threads"])
            return 1
        # OS/CPU.
        if r.get("os") != o["os"] or r.get("cpu") != o["cpu"]:
            print("OS/CPU mismatch", path, r.get("os"), r.get("cpu"),
                  o["os"], o["cpu"])
            return 1
        # Exception thread identity.
        if o["exception_thread_id"] is None:
            if r["exception"] is not None:
                print("unexpected exception in", path)
                return 1
        else:
            if r["exception"] is None or \
                    r["exception"]["thread_id"] != o["exception_thread_id"]:
                print("EXCEPTION THREAD mismatch", path)
                return 1
        # Gap decisions and module order/names.
        gaps = [g["index"] for g in r["missing_symbols"]]
        if gaps != o["missing"]:
            print("GAP mismatch", path, gaps, o["missing"])
            return 1
        if r["missing_count"] != len(o["missing"]):
            print("GAP COUNT mismatch", path)
            return 1
        names = [g["code_file"] for g in r["missing_symbols"]]
        expected_names = [o["module_names"][i] for i in o["missing"]]
        if names != expected_names:
            print("GAP NAME/ORDER mismatch", path, names, expected_names)
            return 1
        checked += 1

    print("verify_oracle: %d dumps, all fields match" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
