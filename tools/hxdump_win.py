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

VERSION = "hxdump_win 0.7"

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

# ---- auto-recovering device location (drive number can change after a reboot) ----
def find_watch_drive():
    for n in range(16):
        try:
            h = open_drive(n)
        except OSError:
            continue
        try:
            _, vendor = inquiry(h)
            if is_watch(vendor):
                return n
        except Exception:
            pass
        finally:
            k32.CloseHandle(h)
    return None

def wait_for_watch(timeout_s=45):
    import time
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        n = find_watch_drive()
        if n is not None:
            return n
        time.sleep(1.0)
    return None

def _trivial(data):
    return (not data) or all(b == 0 for b in data) or all(b == 0xFF for b in data)

# ---- search for this firmware's "send memory over USB" function ----
# The 0xCC command calls the address we give it. We hunt for the one that, given a
# RAM source, returns that RAM over USB. Wrong addresses mostly just reboot the watch;
# we stay inside the USB-driver neighbourhood (near the camera's sender at 0x06024868)
# to steer clear of the flash-erase code. RAM is only read, never written.
SEARCH_SRC1 = 0x02000000
SEARCH_SRC2 = 0x02000800

STATE_FILE = "usbsearch.state"

def recover_watch(log, target, end):
    """Wait for the watch to re-enumerate; if it stays gone, pause for a manual
    power-cycle instead of quitting, so a long grind survives hard hangs."""
    nn = wait_for_watch(30)
    if nn is not None:
        return nn
    while nn is None:
        log("Watch hung at 0x%08X and didn't auto-recover." % target)
        try:
            input("  >>> Unplug and replug the watch, then press Enter to keep going (Ctrl+C to stop)... ")
        except (EOFError, KeyboardInterrupt):
            log("Stopping. Resume later with: usbsearch 0x%08X 0x%08X" % (target, end)); return None
        nn = wait_for_watch(30)
    return nn

def cmd_usbsearch(start=None, end="0x06025000"):
    end = int(str(end), 0)
    logf = open("usbsearch.log", "a")
    def log(m):
        print(m, flush=True); logf.write(m + "\n"); logf.flush()
    # resume automatically from saved state unless an explicit start is given
    if start is None:
        start = 0x06024000
        try:
            with open(STATE_FILE) as sf:
                saved = int(sf.read().strip(), 0)
                if start <= saved < end:
                    start = saved
                    log("Resuming from saved position 0x%08X" % start)
        except Exception:
            pass
    else:
        start = int(str(start), 0)
    log("=== [%s] usbsearch 0x%08X..0x%08X ===" % (VERSION, start, end))
    log("Reading RAM only. Misses reboot the watch; tool waits (and pauses for a")
    log("power-cycle if it hard-hangs). Progress saved to %s, so you can stop/resume." % STATE_FILE)
    import time
    n = wait_for_watch(20)
    if n is None:
        n = recover_watch(log, start, end)
        if n is None:
            return
    total = (end - start) // 4
    reboots = 0; candidates = 0; probed = 0; target = start; t0 = time.time()
    while target < end:
        try:
            with open(STATE_FILE, "w") as sf:
                sf.write("0x%08X" % target)
        except Exception:
            pass
        probed += 1
        pct = 100.0 * (target - start) / (end - start)
        tag = "[%5.1f%% %d/%d reb=%d]" % (pct, probed, total, reboots)
        try:
            h = open_drive(n)
        except OSError:
            nn = recover_watch(log, target, end)
            if nn is None:
                return
            n = nn; continue
        try:
            d1 = spti(h, cc_cdb(target, SEARCH_SRC1), SCSI_IOCTL_DATA_IN, 16, timeout_s=2)
            if _trivial(d1):
                print("%s 0x%08X  ret=%s" % (tag, target, d1.hex()), flush=True)
            else:
                d2 = spti(h, cc_cdb(target, SEARCH_SRC2), SCSI_IOCTL_DATA_IN, 16, timeout_s=2)
                candidates += 1
                log("%s 0x%08X  CANDIDATE  a=%s  b=%s" % (tag, target, d1.hex(), d2.hex()))
                if (not _trivial(d2)) and d2 != d1:
                    log(">>> LIKELY SENDER at 0x%08X <<<  two different RAM addresses came back"
                        " with different, real-looking data." % target)
                    log(">>> Verify/dump next:  py -3 -I hxdump_win.py dumpvia 0x%08X dump1.bin" % target)
                    k32.CloseHandle(h); return
            k32.CloseHandle(h)
        except Exception:
            try: k32.CloseHandle(h)
            except Exception: pass
            nn = recover_watch(log, target, end)
            if nn is None:
                return
            if nn != n:
                reboots += 1; n = nn
                print("%s 0x%08X  rebooted" % (tag, target), flush=True)
            else:
                print("%s 0x%08X  no answer (alive)" % (tag, target), flush=True)
        target += 4
        if probed % 64 == 0:
            rate = probed / max(time.time() - t0, 1)
            left = (total - probed) / max(rate, 0.001)
            log("  --- 0x%08X  %d/%d probed, %d reboots, %d cand, ~%.0f min left ---"
                % (target, probed, total, reboots, candidates, left / 60.0))
    try:
        import os
        os.remove(STATE_FILE)
    except Exception:
        pass
    log("Window done. No clear sender found. reboots=%d candidates=%d" % (reboots, candidates))
    log("If nothing hit here, the watch keeps its sender far from the camera's spot,")
    log("and USB is genuinely exhausted -- the dump needs the flash pins.")

# ---- opcode scan: map which SCSI commands the watch answers ----
# We invoke the firmware's REAL command handlers (not random code), so this should
# not crash the watch. We skip every opcode that could write/erase/format/change
# state, and only ever ask for data IN. Goal: find a vendor command that hands back
# flash, which would make dumping trivial.
SCAN_DENY = set([
    0x04, 0x07, 0x0A, 0x0B, 0x0C, 0x0E, 0x11, 0x14, 0x15, 0x16, 0x17, 0x19, 0x1B,
    0x1D, 0x1E, 0x24, 0x2A, 0x2C, 0x2D, 0x2E, 0x33, 0x35, 0x38, 0x39, 0x3A, 0x3B,
    0x3F, 0x40, 0x41, 0x42, 0x47, 0x48, 0x49, 0x4C, 0x51, 0x53, 0x55, 0x56, 0x57,
    0x5D, 0x7F, 0x83, 0x84, 0x85, 0x89, 0x8A, 0x8E, 0x8F, 0x91, 0x93, 0x94, 0x95,
    0x96, 0x9C, 0xA1, 0xA2, 0xA6, 0xAA, 0xAC, 0xAE, 0xAF, 0xB5, 0xB6,
    0xCC,  # arbitrary-call: crashes on wrong address, handled by usbsearch
    0xCE,  # sets the RTC (side effect)
])
STD_NAMES = {0x00: "TEST UNIT READY", 0x03: "REQUEST SENSE", 0x12: "INQUIRY",
             0x1A: "MODE SENSE(6)", 0x23: "READ FORMAT CAPACITIES",
             0x25: "READ CAPACITY", 0x28: "READ(10)", 0x5A: "MODE SENSE(10)"}

def cmd_usbscan(lo="0x00", hi="0x100"):
    lo = int(str(lo), 0); hi = int(str(hi), 0)
    logf = open("usbscan.log", "a")
    def log(m):
        print(m, flush=True); logf.write(m + "\n"); logf.flush()
    log("=== [%s] usbscan opcodes 0x%02X..0x%02X ===" % (VERSION, lo, hi - 1))
    log("Invoking real command handlers, data-IN only, destructive opcodes skipped.")
    n = wait_for_watch(15)
    if n is None:
        log("Watch not found."); return
    answered = []
    for op in range(lo, hi):
        if op in SCAN_DENY:
            continue
        try:
            h = open_drive(n)
        except OSError:
            nn = wait_for_watch(45)
            if nn is None:
                log("Watch gone at opcode 0x%02X; power-cycle and resume: usbscan 0x%02X 0x%02X" % (op, op, hi)); return
            n = nn; continue
        try:
            cdb = [op] + [0] * 15
            data = spti(h, cdb, SCSI_IOCTL_DATA_IN, 64, timeout_s=3)
            name = STD_NAMES.get(op, "vendor?" if op >= 0x80 or op in (0xC0, 0xCF, 0xD0) else "")
            cls = classify(data)
            vend = "  <== VENDOR, returns data" if (not _trivial(data) and op not in STD_NAMES) else ""
            log("  0x%02X %-22s GOOD  %s  %s%s" % (op, name, data[:24].hex(), cls, vend))
            answered.append(op)
            k32.CloseHandle(h)
        except RuntimeError:
            # CHECK CONDITION = opcode not supported / needs different params. Harmless.
            k32.CloseHandle(h)
        except Exception:
            try: k32.CloseHandle(h)
            except Exception: pass
            nn = wait_for_watch(45)
            if nn is None:
                log("Watch didn't return after opcode 0x%02X; power-cycle and resume: usbscan 0x%02X 0x%02X" % (op, op, hi)); return
            n = nn
    log("Scan done. Opcodes that answered GOOD: %s" % ", ".join("0x%02X" % o for o in answered))
    log("Any line tagged VENDOR that returns real data is worth probing with `cdbread`.")

def cmd_cdbread(*args):
    # cdbread LEN b0 b1 b2 ...   send an arbitrary CDB, read LEN bytes
    length = int(str(args[0]), 0)
    cdb = [int(str(x), 0) & 0xFF for x in args[1:]]
    if not cdb:
        raise SystemExit("usage: cdbread LEN OP b1 b2 ...")
    n = wait_for_watch(15)
    if n is None:
        raise SystemExit("watch not found")
    h = open_drive(n)
    try:
        data = spti(h, cdb, SCSI_IOCTL_DATA_IN, length, timeout_s=3)
        print("CDB", " ".join("%02x" % b for b in cdb))
        print("ret(%d): %s" % (len(data), data.hex()))
        print("class:", classify(data))
    finally:
        k32.CloseHandle(h)

def cmd_dumpvia(sender, outfile, offset=0, length=0x800000):
    sender = int(str(sender), 0); offset = int(str(offset), 0); length = int(str(length), 0)
    n = wait_for_watch(15)
    if n is None:
        raise SystemExit("watch not found")
    h = open_drive(n)
    try:
        # sanity: two different RAM reads should differ
        a = spti(h, cc_cdb(sender, SEARCH_SRC1), SCSI_IOCTL_DATA_IN, 64, timeout_s=3)
        b = spti(h, cc_cdb(sender, SEARCH_SRC2), SCSI_IOCTL_DATA_IN, 64, timeout_s=3)
        print("RAM@%08X: %s" % (SEARCH_SRC1, a[:32].hex()))
        print("RAM@%08X: %s" % (SEARCH_SRC2, b[:32].hex()))
        if _trivial(a) or a == b:
            print("This address doesn't behave like the sender (RAM reads trivial/identical). Stop."); return
        # try flash via the same sender
        f0 = spti(h, cc_cdb(sender, FLASH_BASE), SCSI_IOCTL_DATA_IN, 64, timeout_s=3)
        print("FLASH@06000000: %s  (%s)" % (f0[:32].hex(), classify(f0)))
        if _trivial(f0):
            print("\nSender reads RAM but flash comes back blank (same as the camera's DMA sender).")
            print("Flash needs the copy-to-RAM stub, which needs the receiver+memcpy addresses too.")
            print("Paste this to Claude; we'll search for those next."); return
        if f0[4:8] == b"BLDR":
            print("\n*** BLDR magic via this sender! Reading flash directly. ***")
        end = offset + length; written = 0
        print("Dumping flash 0x%X..0x%X via sender 0x%08X -> %s" % (offset, end, sender, outfile))
        with open(outfile, "wb") as out:
            pos = offset
            while pos < end:
                count = min(256, end - pos)
                out.write(spti(h, cc_cdb(sender, FLASH_BASE + pos), SCSI_IOCTL_DATA_IN, count, timeout_s=3))
                pos += count; written += count
                if written % (256 * 1024) == 0 or pos >= end:
                    print("  %d / %d (%.0f%%)" % (written, length, 100.0 * written / length), flush=True)
        print("Done -> %s. Run dumpvia twice and compare the files." % outfile)
    finally:
        k32.CloseHandle(h)

def cmd_callread(target, source, length):
    target = int(str(target), 0); source = int(str(source), 0); length = int(str(length), 0)
    n = wait_for_watch(15)
    if n is None:
        raise SystemExit("watch not found")
    h = open_drive(n)
    try:
        data = spti(h, cc_cdb(target, source), SCSI_IOCTL_DATA_IN, length, timeout_s=3)
        print("target=0x%08X source=0x%08X len=%d -> %s (%s)"
              % (target, source, length, data.hex(), classify(data)))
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
        elif cmd == "usbscan":       cmd_usbscan(*(argv[2:4]))
        elif cmd == "cdbread":       cmd_cdbread(*(argv[2:]))
        elif cmd == "usbsearch":     cmd_usbsearch(*(argv[2:4]))
        elif cmd == "dumpvia":       cmd_dumpvia(argv[2], argv[3], *(argv[4:6]))
        elif cmd == "callread":      cmd_callread(argv[2], argv[3], argv[4])
        else:
            print(USAGE); return 2
    except (OSError, RuntimeError, ValueError, SystemExit) as e:
        print("\n%s" % e); return 1
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
