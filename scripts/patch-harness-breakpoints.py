#!/usr/bin/env python3
"""
patch-harness-breakpoints.py
Byte-patches the prebuilt enroll.exe/identify.exe breakpoint tables so that,
when the harness is run with SANDBOX_BREAKPOINTS=1, its diagnostics hooks fire
in the calibration-relevant paths of the vendor DLL.

The stock breakpoint table in src/enroll.exe (and identify.exe) contains:

    entry1: addr 0x180017531  handler print_regs        (IdentifyUserStorageOnFlash)
    entry2: addr 0x1800D8C24  handler handle_export_in
    entry3: addr 0x1800D8C34  handler handle_export_out

This patcher repoints entry2 and entry3 at the two most diagnostic
instrumentation sites for the "empty scan-program calibration table" problem:

    entry2: addr 0x1800666B0  handler print_regs   (sensor-type args, src/hello.cc: "sets the sensor type from arg0+0x10")
    entry3: addr 0x180087540  handler print_regs   (hack_timeslot_table_for_regwrite_8000203c)

Handlers are kept as VA pointers already resolved inside the binary:
print_regs is the handler used by entry1, so its pointer is copied from there.
Name pointers are also copied from entry1 so the printed labels (if any) stay
valid — they were licensed diagnostics strings; distinct labels are not
required for the register/state dumps the hooks perform.

Only the eight-byte address members of entry2/entry3 change; the name and
handler pointers are copied from entry1, so the patch is exactly 4 * 8 bytes.
Run WITHOUT this patcher: default behavior is fully unchanged (the stock
array stays intact and SANDBOX_BREAKPOINTS remains unset).
"""

import struct
import sys
import os

# stock table member offsets (file offsets in src/enroll.exe)
TABLE_ENTRY1 = 0x10320
TABLE_ENTRY2 = TABLE_ENTRY1 + 0x20
TABLE_ENTRY3 = TABLE_ENTRY1 + 0x40
STRIDE = 0x20

NEW_ADDR_ENTRY2 = 0x1800666B0  # sensor type detection (arg0+0x10 sets sensor type)
NEW_ADDR_ENTRY3 = 0x180087540  # hack_timeslot_table_for_regwrite_8000203c

EXPECTED_ENTRY2_ADDR = 0x1800D8C24
EXPECTED_ENTRY3_ADDR = 0x1800D8C34


def patch_harness(input_path, output_path=None):
    if output_path is None:
        output_path = input_path
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    n1, a1, h1 = struct.unpack_from("<QQQ", data, TABLE_ENTRY1)
    n2, a2, h2 = struct.unpack_from("<QQQ", data, TABLE_ENTRY2)
    n3, a3, h3 = struct.unpack_from("<QQQ", data, TABLE_ENTRY3)

    if a1 != 0x180017531:
        print("Error: entry1 address mismatch (expected 0x180017531, "
              f"got 0x{a1:x}). Is this the reference enroll.exe?",
              file=sys.stderr)
        return False

    looks_patched = (a2 == NEW_ADDR_ENTRY2 and a3 == NEW_ADDR_ENTRY3)
    if looks_patched:
        print("Harness already patched; nothing to do.")
        return True

    if a2 != EXPECTED_ENTRY2_ADDR or a3 != EXPECTED_ENTRY3_ADDR:
        print(f"Error: entry2/entry3 addresses unexpected "
              f"(0x{a2:x}/0x{a3:x}). Is this an unmodified reference build?",
              file=sys.stderr)
        return False

    # copy name/handler pointers from entry1 (its handler = print_regs)
    struct.pack_into("<QQQ", data, TABLE_ENTRY2, n1, NEW_ADDR_ENTRY2, h1)
    struct.pack_into("<QQQ", data, TABLE_ENTRY3, n1, NEW_ADDR_ENTRY3, h1)

    with open(output_path, "wb") as f:
        f.write(data)
    print(f"Successfully patched {output_path}:")
    print(f"  entry2 -> 0x{NEW_ADDR_ENTRY2:x} (sensor-type print_regs)")
    print(f"  entry3 -> 0x{NEW_ADDR_ENTRY3:x} (timeslot-table print_regs)")
    return True


def main():
    if len(sys.argv) < 2:
        print("Usage: patch-harness-breakpoints.py <enroll.exe> [output-path]")
        sys.exit(1)

    inp = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else inp
    ok = patch_harness(inp, out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
