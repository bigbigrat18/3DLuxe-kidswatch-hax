#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
#
# hxdump_win.py - Windows SPTI dumper for HX3302B (349C:3301 "Generic Mass-Storage")
#
# Windows port of the USB flash-read method from:
#   https://github.com/andrewspode/hx3302b-x9s-camera  (tools/usb_flash_read.py, MIT)
# The 72-byte copy-and-send stub and the 0xCC vendor-command layout are from that
# project (Copyright (c) 2026 Andrew Spode, MIT). This file reimplements the Linux
# SG_IO transport on top of the Windows SCSI Pass-Through (SPTI) IOCTL.
#
# IMPORTANT: those 0xCC addresses come from ONE camera firmware build
# (3030B-20A1-20A1 V1.1). This watch runs a DIFFERENT build. Run the staged
# subcommands IN ORDER and stop the moment one says STOP. Reading never touches
# flash; the only write is 72 bytes into SRAM. Worst realistic case of a wrong
# address is the watch hanging - unplug, power-cycle, replug.
#
# Run elevated (admin), pure stdlib:
#   py -3 -I tools\hxdump_win.py find
#   py -3 -I tools\hxdump_win.py inquiry   <N>
#   py -3 -I tools\hxdump_win.py probe     <N>
#   py -3 -I tools\hxdump_win.py installstub <N>
#   py -3 -I tools\hxdump_win.py flashpeek <N>
#   py -3 -I tools\hxdump_win.py dump      <N> out.bin [offset] [length]
# where <N> is the PhysicalDrive number of the watch (find prints it).

import sys, ctypes
from ctypes import wintypes

VERSION = "hxdump_win 0.3"

# ---- 0xCC profile (from andrewspode/hx3302b-x9s-camera, camera build) ----
CC_READ_SENDER    = 0x06024868   # generic sender: sends N bytes from <source>. RAM ok, XIP-flash -> zeros
CC_WRITE_RECEIVER = 0x060248D8   # receiver: copies data-out payload to <dest>
CC_RESPONSE_BUFFER= 0x8040
CC_READ_STUB      = 0x81F0       # SRAM address we stage the 72-byte stub at
CC_STUB_MAX_READ  = 0x100        # 256 bytes/read through the stub
NO_FILL_CALLBACK  = 0xFFFFFFFF
FLASH_BASE        = 0x06000000
CC_READ_STUB_BYTES = bytes.fromhex(
    "f4ff219c008001d4049001d40800048624004386041823e20490b2e0048070e0084801d438009184"
    "a1ce8105049092e0048070e00400418600000186080021850c00219c84718001"
)

# ---- Windows SPTI plumbing ----
IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x0004D014
SCSI_IOCTL_DATA_OUT = 0
SCSI_IOCTL_DATA_IN  = 1
GENERIC_READ  = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_RW = 0x00000003
OPEN_EXISTING = 3
INVALID_HANDLE = wintypes.HANDLE(-1).value

class SCSI_PASS_THROUGH_DIRECT(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("ScsiStatus", ctypes.c_ubyte),
        ("PathId", ctypes.c_ubyte),
        ("TargetId", ctypes.c_ubyte),
        ("Lun", ctypes.c_ubyte),
        ("CdbLength", ctypes.c_ubyte),
        ("SenseInfoLength", ctypes.c_ubyte),
        ("DataIn", ctypes.c_ubyte),
        ("DataTransferLength", ctypes.c_ulong),
        ("TimeOutValue", ctypes.c_ulong),
        ("DataBuffer", ctypes.c_void_p),
        ("SenseInfoOffset", ctypes.c_ulong),
        ("Cdb", ctypes.c_ubyte * 16),
    ]

class SPTD_WB(ctypes.Structure):
    _fields_ = [
        ("sptd", SCSI_PASS_THROUGH_DIRECT),
        ("sense", ctypes.c_ubyte * 64),
    ]

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
# Declare signatures so 64-bit handles/pointers are not truncated to 32-bit ints.
k32.CreateFileW.restype = wintypes.HANDLE
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                            wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k32.DeviceIoControl.restype = wintypes.BOOL
k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                wintypes.LPVOID, wintypes.DWORD,
                                ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
k32.CloseHandle.restype = wintypes.BOOL
k32.CloseHandle.argtypes = [wintypes.HANDLE]

def open_drive(n):
    h = k32.CreateFileW(r"\\.\PhysicalDrive%d" % n, GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_RW, None, OPEN_EXISTING, 0, None)
    if not h or h == INVALID_HANDLE:
        err = ctypes.get_last_error()
        raise OSError("CreateFile PhysicalDrive%d failed (err %d)%s" %
                      (n, err, " - Access denied; run PowerShell as Administrator." if err == 5 else ""))
    return h

def spti(h, cdb, data_in, xfer_len, data_out=None, timeout_s=15):
    buf = ctypes.create_string_buffer(xfer_len if xfer_len else 1)
    if data_in == SCSI_IOCTL_DATA_OUT and data_out:
        ctypes.memmove(buf, data_out, len(data_out))
    w = SPTD_WB()
    w.sptd.Length = ctypes.sizeof(SCSI_PASS_THROUGH_DIRECT)
    w.sptd.CdbLength = len(cdb)
    w.sptd.SenseInfoLength = 64
    w.sptd.DataIn = data_in
    w.sptd.DataTransferLength = xfer_len
    w.sptd.TimeOutValue = timeout_s
    w.sptd.DataBuffer = ctypes.cast(buf, ctypes.c_void_p) if xfer_len else None
    w.sptd.SenseInfoOffset = SPTD_WB.sense.offset
    for i, b in enumerate(cdb):
        w.sptd.Cdb[i] = b
    ret = wintypes.DWORD(0)
    ok = k32.DeviceIoControl(h, IOCTL_SCSI_PASS_THROUGH_DIRECT,
                             ctypes.byref(w), ctypes.sizeof(w),
                             ctypes.byref(w), ctypes.sizeof(w),
                             ctypes.byref(ret), None)
    if not ok:
        raise OSError("DeviceIoControl failed (err %d)" % ctypes.get_last_error())
    if w.sptd.ScsiStatus != 0:
        sense = bytes(w.sense)
        raise RuntimeError("SCSI status 0x%02x, sense=%s" % (w.sptd.ScsiStatus, sense[:18].hex()))
    return bytes(buf.raw[:xfer_len])

# ---- 0xCC helpers (byte-identical CDBs to the original tool) ----
def cc_cdb(target, source):
    return ([0xCC]
            + list(target.to_bytes(4, "little"))
            + list(source.to_bytes(4, "little"))
            + list(NO_FILL_CALLBACK.to_bytes(4, "little"))
            + [0, 0, 0])

def cc_read(h, source, length, target=CC_READ_SENDER):
    if not 1 <= length <= 0xFFFF:
        raise ValueError("0xCC reads are 1..65535 bytes")
    if target == CC_READ_STUB and length > CC_STUB_MAX_READ:
        raise ValueError("stub reads are <= 256 bytes")
    return spti(h, cc_cdb(target, source), SCSI_IOCTL_DATA_IN, length)

def cc_write(h, dest, data):
    if not 1 <= len(data) <= 0xFFFF:
        raise ValueError("0xCC writes are 1..65535 bytes")
    spti(h, cc_cdb(CC_WRITE_RECEIVER, dest), SCSI_IOCTL_DATA_OUT, len(data), data)

def inquiry(h):
    data = spti(h, [0x12, 0, 0, 0, 96, 0], SCSI_IOCTL_DATA_IN, 96)
    vendor = data[8:36].decode("latin-1", "replace") if len(data) >= 36 else ""
    return data, vendor

def is_watch(vendor):
    return ("Generic Mass-Storage" in vendor) or ("Beacon" in vendor) or ("Mass-Storage" in vendor)

def guard_watch(h):
    _, vendor = inquiry(h)
    if not is_watch(vendor):
        raise SystemExit("REFUSING: that drive's INQUIRY is %r, not the watch. "
                         "Run `find` and use the right PhysicalDrive number." % vendor)
    return vendor

def classify(block):
    if len(block) == 0:
        return "empty"
    if all(b == 0 for b in block): return "all-zero"
    if all(b == 0xFF for b in block): return "all-FF"
    distinct = len(set(block))
    return "real(%d distinct bytes)" % distinct if distinct > 8 else "flat(%d distinct)" % distinct

# ---- subcommands ----
def cmd_find():
    print("[%s] Scanning PhysicalDrive0..15 for the watch (INQUIRY is harmless to all disks)..." % VERSION)
    hit = None
    denied = False
    for n in range(16):
        try:
            h = open_drive(n)
        except OSError as e:
            if "err 5" in str(e):
                denied = True
            continue
        try:
            _, vendor = inquiry(h)
            tag = "  <-- WATCH" if is_watch(vendor) else ""
            print("  PhysicalDrive%-2d  INQUIRY vendor/product: %r%s" % (n, vendor.strip(), tag))
            if is_watch(vendor) and hit is None:
                hit = n
        except Exception as e:
            print("  PhysicalDrive%-2d  (inquiry failed: %s)" % (n, e))
        finally:
            k32.CloseHandle(h)
    if hit is None:
        if denied:
            print("\nSome drives were Access Denied -> you're not elevated. "
                  "Close this and reopen PowerShell with 'Run as administrator'.")
        else:
            print("\nNo 'Generic Mass-Storage' drive found. Is the watch plugged in and showing as a disk?")
    else:
        print("\n==> Use PhysicalDrive%d for the other commands." % hit)

def cmd_inquiry(n):
    h = open_drive(n)
    try:
        data, vendor = inquiry(h)
        print("INQUIRY raw:", data.hex())
        print("vendor/product:", repr(vendor))
        print("-> watch stack" if is_watch(vendor) else "-> NOT the watch; pick another drive")
    finally:
        k32.CloseHandle(h)

def cmd_probe(n):
    h = open_drive(n)
    try:
        vendor = guard_watch(h)
        print("Device OK: %r" % vendor.strip())
        print("\n[1/2] First live 0xCC: read 256 bytes of RAM at 0x02000000 via the sender...")
        try:
            ram = cc_read(h, 0x02000000, 256)
        except Exception as e:
            print("  -> call failed/hung: %s" % e)
            print("  STOP. The sender address is wrong for this firmware. Power-cycle the watch.")
            return
        print("  first 64 bytes:", ram[:64].hex())
        print("  classification:", classify(ram))
        ram_real = classify(ram).startswith("real")
        print("\n[2/2] Read 256 bytes of FLASH at 0x06000000 via the sender (expected: all-zero on a match)...")
        try:
            fl = cc_read(h, FLASH_BASE, 256)
            print("  first 64 bytes:", fl[:64].hex())
            print("  classification:", classify(fl))
        except Exception as e:
            print("  -> call failed: %s" % e)
            fl = b""
        print("\n==== VERDICT ====")
        if ram_real and classify(fl) in ("all-zero", "empty"):
            print("MATCH-LIKE: sender reads RAM but not XIP flash, exactly like the camera build.")
            print("Addresses line up. Safe to continue -> run `installstub`.")
        elif ram_real:
            print("PARTIAL: RAM read works (sender addr good). Flash-via-sender wasn't all-zero")
            print("(%s). Unusual but not fatal. Paste this output to Claude before continuing." % classify(fl))
        else:
            print("NO MATCH: RAM read didn't return real data (%s)." % classify(ram))
            print("The camera's addresses probably don't fit this firmware. STOP and tell Claude.")
    finally:
        k32.CloseHandle(h)

def install_stub(h):
    stub = CC_READ_STUB_BYTES
    if CC_READ_STUB + len(stub) > 0x8244:
        raise ValueError("stub would overrun SRAM window")
    if CC_READ_STUB < CC_RESPONSE_BUFFER + CC_STUB_MAX_READ:
        raise ValueError("stub too close to response buffer")
    cc_write(h, CC_READ_STUB, stub)
    back = cc_read(h, CC_READ_STUB, len(stub))
    if back != stub:
        raise RuntimeError("stub read-back mismatch; do NOT execute it.\n  wrote: %s\n  read:  %s"
                           % (stub.hex(), back.hex()))
    print("Staged and verified %d-byte stub at SRAM 0x%04X." % (len(stub), CC_READ_STUB))

def cmd_installstub(n):
    h = open_drive(n)
    try:
        guard_watch(h)
        install_stub(h)
        print("-> receiver + sender addresses both good. Run `flashpeek`.")
    finally:
        k32.CloseHandle(h)

def cmd_flashpeek(n):
    h = open_drive(n)
    try:
        guard_watch(h)
        install_stub(h)
        block = cc_read(h, FLASH_BASE, 256, CC_READ_STUB)
        print("flash[0x000000..0x0100] via stub:")
        print(" ", block[:64].hex())
        print("  classification:", classify(block))
        magic = block[4:8]
        print("  bytes 4..8:", magic.hex(), repr(magic))
        if magic == b"BLDR":
            print("\n*** BLDR magic present. Full read path works. Run `dump`. ***")
        elif classify(block).startswith("real"):
            print("\nReal data but no BLDR at offset 4. Could be a different header layout.")
            print("Paste this to Claude before dumping.")
        else:
            print("\nNo real data through the stub (%s). STOP, tell Claude." % classify(block))
    finally:
        k32.CloseHandle(h)

def cmd_dump(n, outfile, offset=0, length=8 * 1024 * 1024):
    offset = int(str(offset), 0); length = int(str(length), 0)
    if offset < 0 or length <= 0 or offset + length > 16 * 1024 * 1024:
        raise ValueError("range must lie within 16 MiB")
    h = open_drive(n)
    try:
        guard_watch(h)
        install_stub(h)
        end = offset + length
        written = 0
        print("Dumping flash 0x%X..0x%X -> %s" % (offset, end, outfile))
        with open(outfile, "wb") as f:
            pos = offset
            while pos < end:
                count = min(CC_STUB_MAX_READ, end - pos)
                f.write(cc_read(h, FLASH_BASE + pos, count, CC_READ_STUB))
                pos += count; written += count
                if written % (256 * 1024) == 0 or pos >= end:
                    print("  %d / %d bytes (%.0f%%)" % (written, length, 100.0 * written / length), flush=True)
        print("Done. Wrote %d bytes to %s" % (written, outfile))
        print("Run it twice and compare the two files; only trust a dump that reads identical twice.")
    finally:
        k32.CloseHandle(h)

USAGE = __doc__

def main(argv):
    if len(argv) < 2:
        print(USAGE); return 2
    cmd = argv[1]
    try:
        if cmd == "find":            cmd_find()
        elif cmd == "inquiry":       cmd_inquiry(int(argv[2]))
        elif cmd == "probe":         cmd_probe(int(argv[2]))
        elif cmd == "installstub":   cmd_installstub(int(argv[2]))
        elif cmd == "flashpeek":     cmd_flashpeek(int(argv[2]))
        elif cmd == "dump":          cmd_dump(int(argv[2]), argv[3], *(argv[4:6]))
        else:
            print(USAGE); return 2
    except (OSError, RuntimeError, ValueError, SystemExit) as e:
        print("\n%s" % e); return 1
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
