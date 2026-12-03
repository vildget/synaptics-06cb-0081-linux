#!/usr/bin/env python3
"""
patch-driver.py
Applies the UMDF adapter null-dereference patches to synaWudfBioUsb.dll.

Fix details:
Under Wine UMDF emulation, calling adapter/interface dispatch through object
pointers that are only populated on real UMDF causes null pointer dereference
crashes in two distinct places:

Site 1 - first initialization (adapter dispatch), offset 0x1a84c:
  8b 8c 24 10 03 00 00    mov  ecx, dword ptr [rsp + 0x310]
  48 8b 89 c0 01 00 00    mov  rcx, qword ptr [rcx + 0x1c0]

  Patched code:
  85 c0                   test eax, eax
  0f 84 0e 07 00 00       je   +0x70e  (jump to safe cleanup)
  48 89 c1                mov  rcx, rax
  90 90 90                nop; nop; nop

Site 2 - second initialization after the sensor re-enumerates (power/idle
callback dispatch), group of three identical vtable dispatch sequences; the
crashed one in the field is the first, at RVA 0x33479 (page fault on read of
0x0 while `[rsp + 0x100] -> +0x1c0` chain, reported at 0x180033479):
  48 8b 84 24 00 01 00 00    mov  rax, qword ptr [rsp + 0x100]
  48 8b 80 c0 01 00 00       mov  rax, qword ptr [rax + 0x1c0]
  48 8b 8c 24 00 01 00 00    mov  rcx, qword ptr [rsp + 0x100]
  48 8b 89 c0 01 00 00       mov  rcx, qword ptr [rcx + 0x1c0]
  48 8b 00                   mov  rax, qword ptr [rax]       ; <- crash
  8b 54 24 48                mov  edx, dword ptr [rsp + 0x48]
  ff 50 10                   call qword ptr [rax + 0x10]
  89 44 24 44                mov  dword ptr [rsp + 0x44], eax

  On real Windows the virtual call succeeds (eax = S_OK) and the following
  compare against 0x80098007 fails, so the code leaves through the epilogue.
  Under emulation the object is gone on the second initialization pass, so we
  stamp S_OK and NOP-pad the group. The compare/branch bytes after the group
  are preserved, so the control flow stays identical to the real-device path.

  The 44-byte group is followed by an anchoring `cmp/jne` sequence used to
  locate the first occurrence unambiguously (the same dispatch group also
  appears twice more in the same function, reached only after this one).
"""

import sys
import os
import hashlib

ORIG_PATTERN = bytes.fromhex("8b8c2410030000488b89c0010000")
PATCH_PATTERN = bytes.fromhex("85c00f840e0700004889c1909090")
EXPECTED_OFFSET = 0x1a84c

# Site 2: 44-byte dispatch group followed by its 14-byte cmp/jne anchor.
# Attempt history:
# 1) head-early "S_OK via stored eax" patched Create-Enrollment success but
#    SKIPPED the function's own session-slot creation, so every later
#    UpdateEnrollment saw an empty slot and failed with
#    WINBIO_E_INVALID_DEVICE_STATE (0x8009800F).
# 2) "xor eax,eax then continue body" crashed inside the continued body's
#    keypair path (call-to-nil).
# 3) CURRENT: emulate the "session slot creation requested" branch. Store
#    0x80098007 into [rsp+0x44]; the function's own compare then succeeds and
#    runs the slot-creation state machine (the anchor's branch), which is the
#    code that must execute so UpdateEnrollment later finds a live slot.
SITE2_GROUP = bytes.fromhex(
    "488b842400010000"      # mov  rax, [rsp+0x100]
    "488b80c0010000"        # mov  rax, [rax+0x1c0]
    "488b8c2400010000"      # mov  rcx, [rsp+0x100]
    "488b89c0010000"        # mov  rcx, [rcx+0x1c0]
    "488b00"                # mov  rax, [rax]           <- crashes
    "8b542448"              # mov  edx, [rsp+0x48]
    "ff5010"                # call qword ptr [rax+0x10]
    "89442444"              # mov  [rsp+0x44], eax
)
SITE2_ANCHOR = bytes.fromhex(
    "817c244407800980"      # cmp  dword ptr [rsp+0x44], 0x80098007
    "0f8517010000"          # jne  cleanup (+0x117)
)
SITE2_SEARCH = SITE2_GROUP + SITE2_ANCHOR
# Prior (superseded) variants that must also be UPGRADED when found:
SITE2_PATCH_V1 = bytes.fromhex("c744244400000000") + b"\x90" * 36   # head S_OK (=0) + nops
SITE2_PATCH_V2 = (
    bytes.fromhex("488b842400010000")        # mov  rax, [rsp+0x100]
    + bytes.fromhex("488b80c0010000")        # mov  rax, [rax+0x1c0]
    + bytes.fromhex("488b8c2400010000")      # mov  rcx, [rsp+0x100]
    + bytes.fromhex("488b89c0010000")        # mov  rcx, [rcx+0x1c0]
    + bytes.fromhex("31c0")                  # xor  eax, eax
    + bytes.fromhex("89442444")              # mov  [rsp+0x44], eax
    + b"\x90" * 8
)
# mov dword ptr [rsp+0x44], 0x80098007 (little-endian 07 80 09 80)
# Keep the two harmless context loads (stack-layout parity), then store the
# slot-creation request code 0x80098007 into [rsp+0x44] directly; no vtable
# call is performed (rax would be stale/NULL at that point).
# mov dword ptr [rsp+0x44], 0x80098007
SITE2_PATCH = (
    bytes.fromhex("488b842400010000")        # mov  rax, [rsp+0x100]  (8)
    + bytes.fromhex("488b80c0010000")        # mov  rax, [rax+0x1c0]  (7)
    + bytes.fromhex("488b8c2400010000")      # mov  rcx, [rsp+0x100]  (8)
    + bytes.fromhex("488b89c0010000")        # mov  rcx, [rcx+0x1c0]  (7)
    + bytes.fromhex("c744244407800980")      # mov [rsp+0x44], 0x80098007 (8)
    + b"\x90" * 6                            # pad to 44 bytes
)
assert len(SITE2_PATCH) == len(SITE2_GROUP), (
    len(SITE2_PATCH), len(SITE2_GROUP))
EXPECTED_OFFSET_SITE2 = 0x3285b


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _apply_patch(data, name, search, patch, group_len=None, done_marker=None):
    """Patch one site. search/anchor identifies the site; patch replaces the
    first group_len bytes of the match (defaults to len(patch))."""
    if group_len is None:
        group_len = len(patch)
    if done_marker is None:
        done_marker = patch[:group_len]

    assert len(data) >= len(search), f"file too small for {name}"
    hits = [i for i in range(len(data) - len(search) + 1)
            if bytes(data[i:i + len(search)]) == search]
    if done_marker:
        done_hits = [i for i in range(len(data) - len(done_marker) + 1)
                     if bytes(data[i:i + len(done_marker)]) == done_marker]
    else:
        done_hits = []

    if done_hits and not hits:
        # already patched; done_hits could match pre-existing identical data,
        # so only count it as "done" when the site was patched at a valid place
        # (i.e. search region no longer matches anywhere).
        print(f"{name}: already patched at 0x{done_hits[0]:x}, skipping.")
        return True

    if not hits:
        print(f"Error: {name} pattern not found. Is this Lenovo driver "
              "5.5.2731.1050?", file=sys.stderr)
        return False

    offset = hits[0]
    if len(hits) > 1:
        print(f"Note: {name} pattern occurs {len(hits)} times; patching the "
              f"first at 0x{offset:x}.", file=sys.stderr)

    print(f"Applying {name} patch at offset 0x{offset:x}...")
    data[offset:offset + group_len] = patch
    return True


def patch_dll(input_path, output_path=None):
    if output_path is None:
        output_path = input_path

    if not os.path.exists(input_path):
        print(f"Error: Input file '{input_path}' not found.", file=sys.stderr)
        return False

    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    ok = True

    # Site 1 (patch replaces the full original pattern; no anchor tail).
    site1_search_done = [i for i in range(len(data) - len(PATCH_PATTERN) + 1)
                         if bytes(data[i:i + len(PATCH_PATTERN)]) == PATCH_PATTERN]
    if not site1_search_done:
        ok = _apply_patch(data, "site 1 (adapter dispatch)",
                          ORIG_PATTERN, PATCH_PATTERN) and ok
    else:
        print(f"Site 1 (adapter dispatch): already patched at "
              f"0x{site1_search_done[0]:x}, skipping.")

    # Site 2: search uses group + anchor; replace only the 44-byte group.
    # Upgrade path: prior superseded variants may be present instead of an
    # untouched original group — replace those with the current variant too.
    site2_cur = [i for i in range(len(data) - len(SITE2_SEARCH) + 1)
                 if bytes(data[i:i + len(SITE2_SEARCH)]) == SITE2_SEARCH]
    stale_variants = []
    anchor = SITE2_ANCHOR
    for variant in (SITE2_PATCH_V1, SITE2_PATCH_V2):
        marker = variant[:8]
        start = 0
        while True:
            i = data.find(marker, start)
            if i < 0:
                break
            start = i + 1
            if len(variant) == len(SITE2_GROUP):
                # v2: variant occupies the whole group
                if i + len(variant) + len(anchor) <= len(data) and \
                        bytes(data[i + len(variant):i + len(variant) + len(anchor)]) == anchor:
                    stale_variants.append(i)
            else:
                # v1: variant starts at the group start (anchor follows it)
                if i + len(variant) + len(anchor) <= len(data) and \
                        bytes(data[i + len(variant):i + len(variant) + len(anchor)]) == anchor:
                    stale_variants.append(i)
    # dedupe & keep in order
    stale_variants = sorted(set(stale_variants))
    if not site2_cur and stale_variants:
        off = stale_variants[0]
        print(f"site 2: upgrading stale variant at 0x{off:x} to the current patch.")
        data[off:off + len(SITE2_GROUP)] = SITE2_PATCH
        ok = True and ok
    else:
        ok = _apply_patch(data, "site 2 (re-init dispatch)", SITE2_SEARCH,
                          SITE2_PATCH, group_len=len(SITE2_GROUP)) and ok

    if not ok:
        return False

    with open(output_path, "wb") as f:
        f.write(data)

    print(f"Successfully patched: {output_path}")
    print(f"SHA-256: {sha256_file(output_path)}")
    return True


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path-to-synaWudfBioUsb.dll> [output-path]")
        sys.exit(1)

    inp = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else inp
    success = patch_dll(inp, out)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
