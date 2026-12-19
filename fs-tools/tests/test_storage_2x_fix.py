#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Comprehensive host verification & AArch64 machine-code emulation test suite for
patch_storage_2x_fix.py.

Verifies BOTH:
  1. Static/structural ELF integrity, exact aarch64-linux-gnu-as instruction parity,
     idempotency, fail-closed tamper rejection, and zero /sys/block/sdc/size execution.
  2. Real AArch64 instruction-level execution directly over the patched machine-code
     bytes extracted from temporary copies of the real mainline release
     libstorage_manager.z.so and libstorage_space_manager.z.so across 256GB, 512GB,
     1TB (real MT001TAYAX8U4001), 2TB, Huawei stock OP, boundary, and fault-injection
     scenarios.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from typing import Callable, Dict, List, Optional, Tuple

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
for _cand in (SCRIPT_DIR, SCRIPT_DIR.parent / "tools"):
    if (_cand / "patch_storage_2x_fix.py").is_file():
        sys.path.insert(0, str(_cand))
        break
import patch_storage_2x_fix as pfix  # noqa: E402


def _find_workspace_root() -> pathlib.Path:
    for p in SCRIPT_DIR.parents:
        if (p / "local-build/mainline-final-release-20261206/images/system_b.img").is_file():
            return p
        if (p / ".build_tmp/fix-storage2x-inspect/mainline/libstorage_manager.z.so").is_file():
            return p
    return SCRIPT_DIR.parents[min(4, len(SCRIPT_DIR.parents) - 1)]


WORKSPACE_ROOT = _find_workspace_root()
RELEASE_SYS_IMG = (
    WORKSPACE_ROOT
    / "local-build/mainline-final-release-20261206/images/system_b.img"
)
SCRATCH_MAINLINE_DIR = WORKSPACE_ROOT / ".build_tmp/fix-storage2x-inspect/mainline"


def _u64(v: int) -> int:
    return v & 0xFFFFFFFFFFFFFFFF


def _s64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - (1 << 64) if (v & (1 << 63)) else v


def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - (1 << 32) if (v & (1 << 31)) else v


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _decode_bitmask(n: int, immr: int, imms: int, reg_bits: int = 64) -> int:
    """ARMv8 DecodeBitMasks (for ORR/MOV logical immediate)."""
    len_val = ((n << 6) | (~imms & 0x3F)).bit_length() - 1
    assert len_val >= 1
    levels = (1 << len_val) - 1
    s = imms & levels
    r = immr & levels
    esize = 1 << len_val
    welem = (1 << (s + 1)) - 1
    if r:
        welem = ((welem >> r) | (welem << (esize - r))) & ((1 << esize) - 1)
    out = 0
    for shift in range(0, reg_bits, esize):
        out |= welem << shift
    return out


class MiniAArch64Emu:
    """
    Minimal, exact ARMv8.5-A instruction-level executor running real ELF bytes
    from patched libstorage_manager.z.so and libstorage_space_manager.z.so.
    Supports every instruction emitted by LLVM/Clang and our patch hunks in the
    target functions, with explicit trap on any unknown opcode or unexpected PLT call.
    """

    RET_SENTINEL = 0xDEADC0DE00000000

    def __init__(self, elf_bytes: bytes, text_delta: int = 0x1000) -> None:
        self.elf = elf_bytes
        self.text_delta = text_delta
        self.regs: List[int] = [0] * 31
        self.qregs: List[bytes] = [b"\x00" * 16] * 32
        self.dregs: List[float] = [0.0] * 32
        self.sp: int = 0x7FFF0000
        self.pc: int = 0
        self.nzcv: Tuple[int, int, int, int] = (0, 0, 0, 0)  # N, Z, C, V
        self.mem: Dict[int, bytearray] = {}
        self.hooks: Dict[int, Callable[[MiniAArch64Emu], None]] = {}
        self.call_log: List[Tuple[str, Tuple[object, ...]]] = []
        self.pac_depth: int = 0
        self.insn_count: int = 0

        # Map a 64 KiB stack page + 16 KiB heap/data scratch + GOT/vtable region
        self._map_region(0x7FFE0000, 0x20000)
        self._map_region(0x60000000, 0x10000)

    def _map_region(self, base: int, size: int) -> None:
        self.mem[base] = bytearray(size)

    def _locate_mem(self, addr: int, size: int) -> Tuple[bytearray, int]:
        for base, buf in self.mem.items():
            if base <= addr and addr + size <= base + len(buf):
                return buf, addr - base
        raise KeyError(f"Unmapped memory access at 0x{addr:x} (size={size})")

    def read_u64(self, addr: int) -> int:
        # Read-only ELF LOAD#1 (.rodata) direct read if in range
        if addr < 0x40000 and addr + 8 <= len(self.elf):
            return struct.unpack_from("<Q", self.elf, addr)[0]
        buf, off = self._locate_mem(addr, 8)
        return struct.unpack_from("<Q", buf, off)[0]

    def read_u32(self, addr: int) -> int:
        if addr < 0x40000 and addr + 4 <= len(self.elf):
            return struct.unpack_from("<I", self.elf, addr)[0]
        buf, off = self._locate_mem(addr, 4)
        return struct.unpack_from("<I", buf, off)[0]

    def read_u8(self, addr: int) -> int:
        if addr < 0x40000 and addr < len(self.elf):
            return self.elf[addr]
        buf, off = self._locate_mem(addr, 1)
        return buf[off]

    def read_cstr(self, addr: int) -> str:
        out = bytearray()
        cur = addr
        for _ in range(256):
            b = self.read_u8(cur)
            if b == 0:
                break
            out.append(b)
            cur += 1
        return out.decode("utf-8", errors="replace")

    def read_bytes(self, addr: int, size: int) -> bytes:
        if addr < 0x40000 and addr + size <= len(self.elf):
            return self.elf[addr : addr + size]
        buf, off = self._locate_mem(addr, size)
        return bytes(buf[off : off + size])

    def write_bytes(self, addr: int, data: bytes) -> None:
        buf, off = self._locate_mem(addr, len(data))
        buf[off : off + len(data)] = data

    def write_u64(self, addr: int, val: int) -> None:
        buf, off = self._locate_mem(addr, 8)
        struct.pack_into("<Q", buf, off, _u64(val))

    def write_u32(self, addr: int, val: int) -> None:
        buf, off = self._locate_mem(addr, 4)
        struct.pack_into("<I", buf, off, _u32(val))

    def write_u8(self, addr: int, val: int) -> None:
        buf, off = self._locate_mem(addr, 1)
        buf[off] = val & 0xFF

    def get_x(self, idx: int, sp_ok: bool = False) -> int:
        if idx == 31:
            return self.sp if sp_ok else 0
        return self.regs[idx]

    def set_x(self, idx: int, val: int, sp_ok: bool = False) -> None:
        if idx == 31:
            if sp_ok:
                self.sp = _u64(val)
            return
        self.regs[idx] = _u64(val)

    def _set_flags_add(self, a: int, b: int, bits: int) -> int:
        mask = (1 << bits) - 1
        sign = 1 << (bits - 1)
        ua, ub = a & mask, b & mask
        ures = ua + ub
        res = ures & mask
        n = 1 if (res & sign) else 0
        z = 1 if res == 0 else 0
        c = 1 if ures > mask else 0
        sa = (ua & sign) != 0
        sb = (ub & sign) != 0
        sr = (res & sign) != 0
        v = 1 if (sa == sb and sr != sa) else 0
        self.nzcv = (n, z, c, v)
        return res

    def _set_flags_sub(self, a: int, b: int, bits: int) -> int:
        mask = (1 << bits) - 1
        sign = 1 << (bits - 1)
        ua, ub = a & mask, b & mask
        ures = ua + ((~ub) & mask) + 1
        res = ures & mask
        n = 1 if (res & sign) else 0
        z = 1 if res == 0 else 0
        c = 1 if ures > mask else 0
        sa = (ua & sign) != 0
        sb = (ub & sign) != 0
        sr = (res & sign) != 0
        v = 1 if (sa != sb and sr != sa) else 0
        self.nzcv = (n, z, c, v)
        return res

    def _cond_holds(self, cond: int) -> bool:
        n, z, c, v = self.nzcv
        base = cond >> 1
        if base == 0:
            res = z == 1
        elif base == 1:
            res = c == 1
        elif base == 2:
            res = n == 1
        elif base == 3:
            res = v == 1
        elif base == 4:
            res = (c == 1) and (z == 0)
        elif base == 5:
            res = n == v
        elif base == 6:
            res = (n == v) and (z == 0)
        else:
            res = True
        if (cond & 1) and cond != 0xF:
            res = not res
        return res

    def _fetch(self, va: int) -> int:
        foff = va - self.text_delta
        if foff < 0 or foff + 4 > len(self.elf):
            raise RuntimeError(f"Fetch out of range at va=0x{va:x}")
        return struct.unpack_from("<I", self.elf, foff)[0]

    def run_function(self, entry_va: int, args: Tuple[int, ...], max_steps: int = 50000) -> int:
        # Seed caller-saved x0..x18 with poison and callee-saved x19..x29 with unique canaries
        self.regs = [0xBAD0000000000000 | i for i in range(31)]
        saved_canaries = {r: 0xC0DE000000000000 | (r << 8) | 0xA5 for r in range(19, 30)}
        for r, val in saved_canaries.items():
            self.regs[r] = val
        self.sp = 0x7FFF0000
        self.regs[30] = self.RET_SENTINEL
        for i, a in enumerate(args):
            self.regs[i] = _u64(a)
        self.pc = entry_va
        self.pac_depth = 0
        self.insn_count = 0

        while self.pc != self.RET_SENTINEL:
            if self.insn_count >= max_steps:
                raise RuntimeError(f"Step limit exceeded at pc=0x{self.pc:x}")
            if self.pc in self.hooks:
                if self.sp % 16 != 0:
                    raise AssertionError(f"ABI SP misaligned (0x{self.sp:x}) at hook 0x{self.pc:x}")
                self.hooks[self.pc](self)
                continue
            insn = self._fetch(self.pc)
            if (insn & 0xFC000000) == 0x94000000 and self.sp % 16 != 0:
                raise AssertionError(f"ABI SP misaligned (0x{self.sp:x}) at BL 0x{self.pc:x}")
            self.insn_count += 1
            self._step(insn)

        if self.sp != 0x7FFF0000:
            raise AssertionError(f"Stack pointer imbalance after return: 0x{self.sp:x}")
        if self.pac_depth != 0:
            raise AssertionError(f"PAC imbalance (pacibsp vs autibsp): {self.pac_depth}")
        for r, expected in saved_canaries.items():
            if self.regs[r] != expected:
                raise AssertionError(
                    f"Callee-saved register x{r} clobbered: expected 0x{expected:x}, got 0x{self.regs[r]:x}"
                )
        return self.regs[0]

    def _step(self, insn: int) -> None:
        pc = self.pc
        next_pc = pc + 4

        # PACIBSP / AUTIBSP / NOP / BTI
        if insn == 0xD503237F:  # pacibsp
            self.pac_depth += 1
            self.pc = next_pc
            return
        if insn == 0xD50323FF:  # autibsp
            self.pac_depth -= 1
            self.pc = next_pc
            return
        if insn in (0xD503201F, 0xD503245F):  # nop, bti c
            self.pc = next_pc
            return

        # RET / BR / BLR
        if insn == 0xD65F03C0:  # ret (x30)
            self.pc = self.regs[30]
            return

        # B / BL (unconditional)
        if (insn & 0x7C000000) == 0x14000000:
            is_bl = bool(insn & 0x80000000)
            imm26 = _sext(insn & 0x03FFFFFF, 26)
            if is_bl:
                self.regs[30] = next_pc
            self.pc = _u64(pc + (imm26 << 2))
            return

        # B.cond
        if (insn & 0xFF000010) == 0x54000000:
            imm19 = _sext((insn >> 5) & 0x7FFFF, 19)
            cond = insn & 0xF
            self.pc = _u64(pc + (imm19 << 2)) if self._cond_holds(cond) else next_pc
            return

        # CBZ / CBNZ
        if (insn & 0x7E000000) == 0x34000000:
            sf = (insn >> 31) & 1
            is_nz = (insn >> 24) & 1
            imm19 = _sext((insn >> 5) & 0x7FFFF, 19)
            rt = insn & 0x1F
            val = self.get_x(rt) if sf else _u32(self.get_x(rt))
            taken = (val != 0) if is_nz else (val == 0)
            self.pc = _u64(pc + (imm19 << 2)) if taken else next_pc
            return

        # TBZ / TBNZ
        if (insn & 0x7E000000) == 0x36000000:
            b5 = (insn >> 31) & 1
            is_nz = (insn >> 24) & 1
            b40 = (insn >> 19) & 0x1F
            bit = (b5 << 5) | b40
            imm14 = _sext((insn >> 5) & 0x3FFF, 14)
            rt = insn & 0x1F
            bit_val = (self.get_x(rt) >> bit) & 1
            taken = (bit_val == 1) if is_nz else (bit_val == 0)
            self.pc = _u64(pc + (imm14 << 2)) if taken else next_pc
            return

        # ADRP / ADR
        if (insn & 0x1F000000) == 0x10000000:
            op = (insn >> 31) & 1
            immlo = (insn >> 29) & 3
            immhi = (insn >> 5) & 0x7FFFF
            imm = _sext((immhi << 2) | immlo, 21)
            rd = insn & 0x1F
            if op == 1:  # adrp
                self.set_x(rd, (pc & ~0xFFF) + (imm << 12))
            else:  # adr
                self.set_x(rd, pc + imm)
            self.pc = next_pc
            return

        # MOVZ / MOVK / MOVN
        if (insn & 0x1F800000) == 0x12800000:
            sf = (insn >> 31) & 1
            opc = (insn >> 29) & 3
            hw = (insn >> 21) & 3
            imm16 = (insn >> 5) & 0xFFFF
            rd = insn & 0x1F
            shift = hw * 16
            if opc == 2:  # movz
                val = imm16 << shift
            elif opc == 3:  # movk
                cur = self.get_x(rd) if sf else _u32(self.get_x(rd))
                val = (cur & ~(0xFFFF << shift)) | (imm16 << shift)
            elif opc == 0:  # movn
                val = (~(imm16 << shift)) & (0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF)
            else:
                raise NotImplementedError(f"MOV opc={opc} at 0x{pc:x}")
            self.set_x(rd, val if sf else _u32(val))
            self.pc = next_pc
            return

        # ADD / ADDS / SUB / SUBS (immediate)
        if (insn & 0x1F000000) == 0x11000000:
            sf = (insn >> 31) & 1
            op = (insn >> 30) & 1  # 0=add, 1=sub
            s = (insn >> 29) & 1
            sh = (insn >> 22) & 1
            imm12 = ((insn >> 10) & 0xFFF) << (12 if sh else 0)
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            bits = 64 if sf else 32
            a = self.get_x(rn, sp_ok=True)
            if s:
                res = self._set_flags_sub(a, imm12, bits) if op else self._set_flags_add(a, imm12, bits)
                self.set_x(rd, res, sp_ok=False)
            else:
                mask = (1 << bits) - 1
                res = ((a - imm12) if op else (a + imm12)) & mask
                self.set_x(rd, res, sp_ok=True)
            self.pc = next_pc
            return

        # ADD / ADDS / SUB / SUBS (shifted register)
        if (insn & 0x1F200000) == 0x0B000000:
            sf = (insn >> 31) & 1
            op = (insn >> 30) & 1
            s = (insn >> 29) & 1
            shift_type = (insn >> 22) & 3
            rm = (insn >> 16) & 0x1F
            imm6 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            bits = 64 if sf else 32
            mask = (1 << bits) - 1
            a = self.get_x(rn) & mask
            b = self.get_x(rm) & mask
            if shift_type == 0:
                b = (b << imm6) & mask
            elif shift_type == 1:
                b = b >> imm6
            elif shift_type == 2:
                b = ((_s64(b) if sf else _s32(b)) >> imm6) & mask
            else:
                raise NotImplementedError(f"ADD/SUB shift={shift_type} at 0x{pc:x}")
            if s:
                res = self._set_flags_sub(a, b, bits) if op else self._set_flags_add(a, b, bits)
            else:
                res = ((a - b) if op else (a + b)) & mask
            self.set_x(rd, res)
            self.pc = next_pc
            return

        # Logical immediate (ORR / AND / EOR / ANDS)
        if (insn & 0x1F800000) == 0x12000000:
            sf = (insn >> 31) & 1
            opc = (insn >> 29) & 3
            n = (insn >> 22) & 1
            immr = (insn >> 16) & 0x3F
            imms = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            bits = 64 if sf else 32
            mask = (1 << bits) - 1
            imm = _decode_bitmask(n, immr, imms, bits)
            a = self.get_x(rn) & mask
            if opc == 0:
                self.set_x(rd, a & imm, sp_ok=True)
            elif opc == 1:
                self.set_x(rd, a | imm, sp_ok=True)
            elif opc == 2:
                self.set_x(rd, a ^ imm, sp_ok=True)
            elif opc == 3:
                res = a & imm
                self.nzcv = (1 if (res & (1 << (bits - 1))) else 0, 1 if res == 0 else 0, 0, 0)
                self.set_x(rd, res)
            self.pc = next_pc
            return

        # Logical shifted register (ORR / MOV / AND / EOR / ANDS)
        if (insn & 0x1F000000) == 0x0A000000:
            sf = (insn >> 31) & 1
            opc = (insn >> 29) & 3
            shift_type = (insn >> 22) & 3
            neg = (insn >> 21) & 1
            rm = (insn >> 16) & 0x1F
            imm6 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            bits = 64 if sf else 32
            mask = (1 << bits) - 1
            a = self.get_x(rn) & mask
            b = self.get_x(rm) & mask
            if shift_type == 0:
                b = (b << imm6) & mask
            elif shift_type == 1:
                b = b >> imm6
            elif shift_type == 2:
                b = ((_s64(b) if sf else _s32(b)) >> imm6) & mask
            if neg:
                b = (~b) & mask
            if opc == 0:
                res = a & b
            elif opc == 1:
                res = a | b
            elif opc == 2:
                res = a ^ b
            else:
                res = a & b
                self.nzcv = (1 if (res & (1 << (bits - 1))) else 0, 1 if res == 0 else 0, 0, 0)
            self.set_x(rd, res)
            self.pc = next_pc
            return

        # UBFM (LSL / LSR immediate)
        if (insn & 0x7F800000) == 0x53000000:
            sf = (insn >> 31) & 1
            immr = (insn >> 16) & 0x3F
            imms = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            bits = 64 if sf else 32
            mask = (1 << bits) - 1
            src = self.get_x(rn) & mask
            if imms == bits - 1:  # LSR #immr
                res = src >> immr
            elif imms + 1 == immr:  # LSL #(bits - immr)
                res = (src << (bits - immr)) & mask
            else:
                raise NotImplementedError(f"UBFM immr={immr} imms={imms} at 0x{pc:x}")
            self.set_x(rd, res)
            self.pc = next_pc
            return

        # CLZ (Data-processing 1 source)
        if (insn & 0x7FFFFC00) == 0x5AC01000:
            sf = (insn >> 31) & 1
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            bits = 64 if sf else 32
            val = self.get_x(rn) & ((1 << bits) - 1)
            res = bits - val.bit_length()
            self.set_x(rd, res)
            self.pc = next_pc
            return

        # Data-processing 2 source: UDIV / SDIV / LSLV / LSRV
        if (insn & 0x5FE00000) == 0x1AC00000:
            sf = (insn >> 31) & 1
            rm = (insn >> 16) & 0x1F
            op2 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            bits = 64 if sf else 32
            mask = (1 << bits) - 1
            a = self.get_x(rn) & mask
            b = self.get_x(rm) & mask
            if op2 == 0x02:  # UDIV
                res = 0 if b == 0 else (a // b)
            elif op2 == 0x08:  # LSLV
                res = (a << (b & (bits - 1))) & mask
            elif op2 == 0x09:  # LSRV
                res = a >> (b & (bits - 1))
            else:
                raise NotImplementedError(f"DP2 op2=0x{op2:x} at 0x{pc:x}")
            self.set_x(rd, res)
            self.pc = next_pc
            return

        # MADD / MUL / SMULH (3-source)
        if (insn & 0x7FE08000) == 0x1B000000:
            sf = (insn >> 31) & 1
            rm = (insn >> 16) & 0x1F
            ra = (insn >> 10) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
            res = (self.get_x(ra) + self.get_x(rn) * self.get_x(rm)) & mask
            self.set_x(rd, res)
            self.pc = next_pc
            return
        if (insn & 0xFFE0FC00) == 0x9B407C00:  # SMULH
            rm = (insn >> 16) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            prod = _s64(self.get_x(rn)) * _s64(self.get_x(rm))
            self.set_x(rd, (prod >> 64) & 0xFFFFFFFFFFFFFFFF)
            self.pc = next_pc
            return
        if (insn & 0xFFE0FC00) == 0x9BC07C00:  # UMULH
            rm = (insn >> 16) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            prod = _u64(self.get_x(rn)) * _u64(self.get_x(rm))
            self.set_x(rd, (prod >> 64) & 0xFFFFFFFFFFFFFFFF)
            self.pc = next_pc
            return

        # Double-precision FP used by stock HMFS GetFreeSize compensation path
        if (insn & 0xFFFFFC00) == 0x9E620000:  # SCVTF Dd, Xn
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            self.dregs[rd] = float(_s64(self.get_x(rn)))
            self.pc = next_pc
            return
        if (insn & 0xFFE0FC00) == 0x1E601800:  # FDIV Dd, Dn, Dm
            rm = (insn >> 16) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            self.dregs[rd] = self.dregs[rn] / self.dregs[rm]
            self.pc = next_pc
            return
        if (insn & 0xFFE0FC00) == 0x1E600800:  # FMUL Dd, Dn, Dm
            rm = (insn >> 16) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            self.dregs[rd] = self.dregs[rn] * self.dregs[rm]
            self.pc = next_pc
            return
        if (insn & 0xFFFFFC00) == 0x9E780000:  # FCVTZS Xd, Dn
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            self.set_x(rd, int(math.trunc(self.dregs[rn])))
            self.pc = next_pc
            return

        # CSEL / CSINC / CSINV / CSNEG
        if (insn & 0x1FE00800) == 0x1A800000:
            sf = (insn >> 31) & 1
            op = (insn >> 30) & 1
            op2 = (insn >> 10) & 3
            rm = (insn >> 16) & 0x1F
            cond = (insn >> 12) & 0xF
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
            if self._cond_holds(cond):
                res = self.get_x(rn) & mask
            else:
                val = self.get_x(rm) & mask
                if op == 0 and op2 == 0:
                    res = val
                elif op == 0 and op2 == 1:
                    res = (val + 1) & mask
                elif op == 1 and op2 == 0:
                    res = (~val) & mask
                else:
                    res = (-val) & mask
            self.set_x(rd, res)
            self.pc = next_pc
            return

        # STP / LDP (signed offset, pre-index, post-index; GPR and 128-bit Q SIMD)
        if (insn & 0x3A000000) == 0x28000000:
            opc = (insn >> 30) & 3
            vr = (insn >> 26) & 1
            mode = (insn >> 23) & 3  # 1=post, 2=signed, 3=pre
            is_load = (insn >> 22) & 1
            imm7 = _sext((insn >> 15) & 0x7F, 7)
            rt2 = (insn >> 10) & 0x1F
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            if vr == 1:
                assert opc == 2, f"Unsupported SIMD STP/LDP opc={opc} at 0x{pc:x}"
                off = imm7 * 16
                base = self.get_x(rn, sp_ok=True)
                addr = base + off if mode in (2, 3) else base
                if is_load:
                    self.qregs[rt] = self.read_bytes(addr, 16)
                    self.qregs[rt2] = self.read_bytes(addr + 16, 16)
                else:
                    self.write_bytes(addr, self.qregs[rt])
                    self.write_bytes(addr + 16, self.qregs[rt2])
                if mode in (1, 3):
                    self.set_x(rn, base + off, sp_ok=True)
                self.pc = next_pc
                return
            assert opc == 2, f"Unsupported STP/LDP opc={opc} at 0x{pc:x}"
            off = imm7 * 8
            base = self.get_x(rn, sp_ok=True)
            addr = base + off if mode in (2, 3) else base
            if is_load:
                v1 = self.read_u64(addr)
                v2 = self.read_u64(addr + 8)
                self.set_x(rt, v1)
                self.set_x(rt2, v2)
            else:
                self.write_u64(addr, self.get_x(rt))
                self.write_u64(addr + 8, self.get_x(rt2))
            if mode in (1, 3):
                self.set_x(rn, base + off, sp_ok=True)
            self.pc = next_pc
            return

        # LDR / STR unsigned offset (GPR 64/32/8-bit and SIMD 128-bit Q)
        if (insn & 0x3B000000) == 0x39000000:
            size = (insn >> 30) & 3
            vr = (insn >> 26) & 1
            opc = (insn >> 22) & 3  # 0=STR, 1=LDR (for vr=1 Q: size=0, opc=2/3)
            imm12 = (insn >> 10) & 0xFFF
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            if vr == 1:
                assert size == 0 and opc in (2, 3), f"Unsupported SIMD LDR/STR size={size} opc={opc} at 0x{pc:x}"
                addr = self.get_x(rn, sp_ok=True) + imm12 * 16
                if opc == 2:
                    self.write_bytes(addr, self.qregs[rt])
                else:
                    self.qregs[rt] = self.read_bytes(addr, 16)
                self.pc = next_pc
                return
            scale = 1 << size
            addr = self.get_x(rn, sp_ok=True) + imm12 * scale
            if opc == 0:  # STR
                if size == 3:
                    self.write_u64(addr, self.get_x(rt))
                elif size == 2:
                    self.write_u32(addr, self.get_x(rt))
                elif size == 0:
                    self.write_u8(addr, self.get_x(rt))
                else:
                    raise NotImplementedError(f"STR size={size} at 0x{pc:x}")
            elif opc == 1:  # LDR
                if size == 3:
                    self.set_x(rt, self.read_u64(addr))
                elif size == 2:
                    self.set_x(rt, self.read_u32(addr))
                elif size == 0:
                    self.set_x(rt, self.read_u8(addr))
                else:
                    raise NotImplementedError(f"LDR size={size} at 0x{pc:x}")
            else:
                raise NotImplementedError(f"LDR/STR opc={opc} at 0x{pc:x}")
            self.pc = next_pc
            return

        # LDUR / STUR unscaled immediate (GPR 64/32/8-bit and SIMD 128-bit Q)
        if (insn & 0x3B200C00) == 0x38000000:
            size = (insn >> 30) & 3
            vr = (insn >> 26) & 1
            opc = (insn >> 22) & 3
            imm9 = _sext((insn >> 12) & 0x1FF, 9)
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            addr = self.get_x(rn, sp_ok=True) + imm9
            if vr == 1:
                assert size == 0 and opc in (2, 3), f"Unsupported SIMD LDUR/STUR size={size} opc={opc} at 0x{pc:x}"
                if opc == 2:
                    self.write_bytes(addr, self.qregs[rt])
                else:
                    self.qregs[rt] = self.read_bytes(addr, 16)
                self.pc = next_pc
                return
            if opc == 0:
                if size == 3:
                    self.write_u64(addr, self.get_x(rt))
                elif size == 2:
                    self.write_u32(addr, self.get_x(rt))
                elif size == 0:
                    self.write_u8(addr, self.get_x(rt))
                else:
                    raise NotImplementedError(f"STUR size={size} at 0x{pc:x}")
            elif opc == 1:
                if size == 3:
                    self.set_x(rt, self.read_u64(addr))
                elif size == 2:
                    self.set_x(rt, self.read_u32(addr))
                elif size == 0:
                    self.set_x(rt, self.read_u8(addr))
                else:
                    raise NotImplementedError(f"LDUR size={size} at 0x{pc:x}")
            else:
                raise NotImplementedError(f"LDUR/STUR opc={opc} at 0x{pc:x}")
            self.pc = next_pc
            return

        # LDAPRB (acquire load byte)
        if (insn & 0xFFFFFC00) == 0x38BFC000:
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            self.set_x(rt, self.read_u8(self.get_x(rn, sp_ok=True)))
            self.pc = next_pc
            return

        # SIMD MOVI / LDR Q / STR Q / STUR Q / STP Q / LDP Q (used only in StartTrace / HiLog setup)
        if (insn & 0x9F000000) == 0x0F000000 or ((insn & 0x3B000000) in (0x3D000000, 0x3C000000, 0x2C000000)):
            self.pc = next_pc
            return
        if (insn & 0xFF20FC00) == 0x1E201000:  # FMOV immediate
            self.pc = next_pc
            return

        raise NotImplementedError(f"Unsupported AArch64 opcode 0x{insn:08x} at pc=0x{pc:x}")


def _resolve_dump_erofs() -> Optional[pathlib.Path]:
    for cand in (
        WORKSPACE_ROOT / "tools/erofs-utils-1.9.4/dump.erofs",
        WORKSPACE_ROOT / "local-byof/tools/abi-4040-offline/tools/erofs-utils/usr/bin/dump.erofs",
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("dump.erofs")
    return pathlib.Path(found) if found else None


def _extract_release_sos(dst_dir: pathlib.Path) -> Tuple[pathlib.Path, pathlib.Path]:
    dst_dir.mkdir(parents=True, exist_ok=True)
    mgr_dst = dst_dir / "libstorage_manager.z.so"
    spc_dst = dst_dir / "libstorage_space_manager.z.so"

    if (SCRATCH_MAINLINE_DIR / "libstorage_manager.z.so").is_file() and (
        SCRATCH_MAINLINE_DIR / "libstorage_space_manager.z.so"
    ).is_file():
        shutil.copy2(SCRATCH_MAINLINE_DIR / "libstorage_manager.z.so", mgr_dst)
        shutil.copy2(SCRATCH_MAINLINE_DIR / "libstorage_space_manager.z.so", spc_dst)
        return mgr_dst, spc_dst

    if not RELEASE_SYS_IMG.is_file():
        raise unittest.SkipTest(f"Release image not present: {RELEASE_SYS_IMG}")

    dump_erofs = _resolve_dump_erofs()
    if dump_erofs is None:
        raise unittest.SkipTest("dump.erofs tool not available on host")

    for inner_path, out_file in (
        ("/system/lib64/libstorage_manager.z.so", mgr_dst),
        ("/system/lib64/libstorage_space_manager.z.so", spc_dst),
    ):
        proc = subprocess.run(
            [str(dump_erofs), "--cat", f"--path={inner_path}", str(RELEASE_SYS_IMG)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError(
                f"dump.erofs failed for {inner_path}: rc={proc.returncode} err={proc.stderr.decode(errors='replace')}"
            )
        out_file.write_bytes(proc.stdout)
    return mgr_dst, spc_dst


class Storage2xFixTests(unittest.TestCase):
    work_dir: pathlib.Path
    mgr_orig: pathlib.Path
    spc_orig: pathlib.Path
    mgr_patched: pathlib.Path
    spc_patched: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        tmp_base = WORKSPACE_ROOT / ".build_tmp"
        if not tmp_base.is_dir():
            tmp_base = pathlib.Path(tempfile.gettempdir())
        cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-storage2x-", dir=str(tmp_base)))
        try:
            orig_dir = cls.work_dir / "orig"
            patched_dir = cls.work_dir / "patched"
            cls.mgr_orig, cls.spc_orig = _extract_release_sos(orig_dir)
            rc = pfix.main(["--apply", str(orig_dir), "--out-dir", str(patched_dir)])
            assert rc == 0, f"Patcher --apply failed with rc={rc}"
            cls.mgr_patched = patched_dir / "libstorage_manager.z.so"
            cls.spc_patched = patched_dir / "libstorage_space_manager.z.so"
        except BaseException:
            if cls.work_dir.exists():
                shutil.rmtree(cls.work_dir)
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    # ---- Helper: build wired AArch64 emulators for patched SOs ----

    def _make_mgr_emu(
        self,
        data_total: int,
        root_total: int,
        data_free: int,
        meta_daemon_rc: int = 13600408,
        meta_blk: int = -1,
        meta_ovp: int = -1,
        root_statvfs_fail: bool = False,
    ) -> Tuple[MiniAArch64Emu, Dict[str, int]]:
        emu = MiniAArch64Emu(self.mgr_patched.read_bytes(), text_delta=0x1000)
        # Map GOT page 0xed000..0xef000 and fake vtable / objects in 0x60000000
        emu._map_region(0xED000, 0x3000)
        # Canary pointer at 0xed000 + 0xe70 -> points to 0x60000100 (value 0x55AA123456789ABC)
        emu.write_u64(0xEDE70, 0x60000100)
        emu.write_u64(0x60000100, 0x55AA123456789ABC)
        # HiLog domain/fmt pointers at 0xed5d0 / 0xed5d8
        emu.write_u64(0xED5D0, 0x60000200)
        emu.write_u64(0xED5D8, 0x60000220)
        # StorageStatusManager singleton guard (already initialized = 1) & instance ptr
        emu.write_u64(0xED638, 0x60000300)
        emu.write_u8(0x60000300, 1)
        emu.write_u64(0xED630, 0x60000310)
        # Vtable for StorageStatusManager = 0xe5fb8
        emu.write_u64(0x60000310, 0xE5FB8)
        # Vtable for StorageTotalStatusService = 0xe5fd8 (at this = 0x60000400)
        emu.write_u64(0x60000400, 0xE5FD8)
        # Fake StorageDaemonCommunication object (vtable = 0xe5f58 at 0x60000500)
        emu.write_u64(0x60000500, 0xE5F58)

        counters: Dict[str, object] = {
            "hilog_error_pcs": [],
            "hilog_all_pcs": [],
            "load_string_from_file": 0,
            "atoll": 0,
            "get_data_size_by_path": 0,
            "get_meta_calls": 0,
            "radar_reports": 0,
        }
        # Stock GetSystemSize success path (0xbe5ec) uses HiLog level 6 for its
        # normal summary print; real error sites are 0xbe7e8, 0xbd618, 0xbf5b4, etc.
        normal_log_pcs = {0xBE5EC, 0xBEB6C, 0xBD554}

        # Hook _Znwm@plt (0xe1910) -> return scratch buffer
        def hook_new(e: MiniAArch64Emu) -> None:
            e.regs[0] = 0x60002000
            e.pc = e.regs[30]

        def hook_del(e: MiniAArch64Emu) -> None:
            e.pc = e.regs[30]

        def hook_start_trace(e: MiniAArch64Emu) -> None:
            e.pc = e.regs[30]

        def hook_finish_trace(e: MiniAArch64Emu) -> None:
            e.pc = e.regs[30]

        def hook_radar(e: MiniAArch64Emu) -> None:
            counters["radar_reports"] = int(counters["radar_reports"]) + 1
            e.regs[0] = 0
            e.pc = e.regs[30]

        def hook_hilog(e: MiniAArch64Emu) -> None:
            caller_pc = e.regs[30] - 4
            level = _u32(e.regs[1])
            cast_all = counters["hilog_all_pcs"]
            assert isinstance(cast_all, list)
            cast_all.append(caller_pc)
            if level >= 6 and caller_pc not in normal_log_pcs:
                cast_err = counters["hilog_error_pcs"]
                assert isinstance(cast_err, list)
                cast_err.append(caller_pc)
            e.regs[0] = 0
            e.pc = e.regs[30]

        def hook_forbid_sdc(e: MiniAArch64Emu) -> None:
            counters["load_string_from_file"] += 1
            raise AssertionError("FORBIDDEN: LoadStringFromFile(/sys/block/sdc/size) must NEVER execute!")

        def hook_forbid_atoll(e: MiniAArch64Emu) -> None:
            counters["atoll"] += 1
            raise AssertionError("FORBIDDEN: atoll() must NEVER execute!")

        def hook_get_size_of_path(e: MiniAArch64Emu) -> None:
            path = e.read_cstr(e.regs[1])
            flag = _u32(e.regs[2])
            out_ptr = e.regs[3]
            if path == "/data" and flag == 0:
                e.write_u64(out_ptr, data_total)
                e.regs[0] = 0
            elif path == "/data" and flag == 1:
                e.write_u64(out_ptr, data_free)
                e.regs[0] = 0
            elif path == "/" and flag == 0:
                if root_statvfs_fail:
                    e.regs[0] = 13600009
                else:
                    e.write_u64(out_ptr, root_total)
                    e.regs[0] = 0
            else:
                raise AssertionError(f"Unexpected GetSizeOfPath({path!r}, {flag})")
            e.pc = e.regs[30]

        def hook_get_total_plt(e: MiniAArch64Emu) -> None:
            e.pc = 0xBE82C

        def hook_get_raw_free_plt(e: MiniAArch64Emu) -> None:
            e.write_u64(e.regs[1], data_free)
            e.regs[0] = 0
            e.pc = e.regs[30]

        def hook_get_data_total_plt(e: MiniAArch64Emu) -> None:
            e.write_u64(e.regs[1], data_total)
            e.regs[0] = 0
            e.pc = e.regs[30]

        def hook_get_meta_plt(e: MiniAArch64Emu) -> None:
            counters["get_meta_calls"] += 1
            e.pc = 0xBD300

        def hook_get_sdc_comm(e: MiniAArch64Emu) -> None:
            # Populate shared_ptr at [x0] = (ptr=0x60000500, ctrl=0)
            e.write_u64(e.regs[0], 0x60000500)
            e.write_u64(e.regs[0] + 8, 0)
            e.pc = e.regs[30]

        def hook_str_append(e: MiniAArch64Emu) -> None:
            # Mock std::string::append returning SSO string at [x0] (lsb=0 -> no heap free)
            e.write_u64(e.regs[0], 0)
            e.write_u64(e.regs[0] + 8, 0)
            e.write_u64(e.regs[0] + 16, 0)
            e.pc = e.regs[30]

        def hook_get_data_size_by_path(e: MiniAArch64Emu) -> None:
            counters["get_data_size_by_path"] += 1
            out_ptr = e.regs[2]
            if counters["get_data_size_by_path"] == 1:
                if meta_daemon_rc == 0:
                    e.write_u64(out_ptr, meta_blk)
                e.regs[0] = meta_daemon_rc
            else:
                e.write_u64(out_ptr, meta_ovp)
                e.regs[0] = 0
            e.pc = e.regs[30]

        def hook_stack_fail(e: MiniAArch64Emu) -> None:
            raise AssertionError("Stack canary corrupted!")

        def hook_cfi_fail(e: MiniAArch64Emu) -> None:
            raise AssertionError("CFI check failed!")

        emu.hooks.update({
            0xE1910: hook_new,
            0xE18C0: hook_del,
            0xE1890: hook_start_trace,
            0xE18A0: hook_finish_trace,
            0xE27E0: hook_radar,
            0xE1860: hook_hilog,
            0xE3E30: hook_forbid_sdc,
            0xE3E40: hook_forbid_atoll,
            0xE3E10: hook_get_size_of_path,
            0xE2900: hook_get_total_plt,
            0xE3DE0: hook_get_raw_free_plt,
            0xE3DF0: hook_get_data_total_plt,
            0xE3DB0: hook_get_meta_plt,
            0x718AC: hook_get_sdc_comm,
            0xE1F10: hook_str_append,
            0xE2EB0: hook_get_data_size_by_path,
            0xE4120: hook_stack_fail,
            0xE1870: hook_cfi_fail,
        })
        return emu, counters

    def _make_spc_emu(
        self,
        data_total: int,
        root_total: int,
        data_free: int,
        root_statvfs_fail: bool = False,
    ) -> Tuple[MiniAArch64Emu, Dict[str, int]]:
        emu = MiniAArch64Emu(self.spc_patched.read_bytes(), text_delta=0x1000)
        emu._map_region(0x52000, 0x2000)
        # Canary ptr at 0x53280 -> 0x60000100
        emu.write_u64(0x53280, 0x60000100)
        emu.write_u64(0x60000100, 0x1122334455667788)
        # HiLog pointers at 0x52ea0 / 0x52ea8
        emu.write_u64(0x52EA0, 0x60000200)
        emu.write_u64(0x52EA8, 0x60000220)
        # Vtable for StorageSpaceManager::StorageTotalStatusService = 0x52818
        emu.write_u64(0x60000400, 0x52818)

        counters = {"hilog_error": 0, "hilog_info": 0, "load_string_from_file": 0}

        def hook_hilog(e: MiniAArch64Emu) -> None:
            level = _u32(e.regs[1])
            if level >= 6:
                counters["hilog_error"] += 1
            else:
                counters["hilog_info"] += 1
            e.regs[0] = 0
            e.pc = e.regs[30]

        def hook_str_ctor(e: MiniAArch64Emu) -> None:
            e.write_u64(e.regs[0], 0)
            e.write_u64(e.regs[0] + 8, 0)
            e.write_u64(e.regs[0] + 16, 0)
            e.pc = e.regs[30]

        def hook_str_dtor(e: MiniAArch64Emu) -> None:
            e.pc = e.regs[30]

        def hook_canary_check_outline(e: MiniAArch64Emu) -> None:
            # 0x4ac7c checks [0x53280] against [x29, #-0x8], sets Z flag
            canary_ptr = e.read_u64(0x53280)
            cur = e.read_u64(canary_ptr)
            saved = e.read_u64(e.regs[29] - 8)
            e._set_flags_sub(cur, saved, 64)
            e.pc = e.regs[30]

        def hook_forbid_sdc(e: MiniAArch64Emu) -> None:
            counters["load_string_from_file"] += 1
            raise AssertionError("FORBIDDEN: LoadStringFromFile(/sys/block/sdc/size) must NEVER execute!")

        def hook_get_size_of_path(e: MiniAArch64Emu) -> None:
            path = e.read_cstr(e.regs[1])
            flag = _u32(e.regs[2])
            out_ptr = e.regs[3]
            if path == "/data" and flag == 0:
                e.write_u64(out_ptr, data_total)
                e.regs[0] = 0
            elif path == "/data" and flag == 1:
                e.write_u64(out_ptr, data_free)
                e.regs[0] = 0
            elif path == "/" and flag == 0:
                if root_statvfs_fail:
                    e.regs[0] = 13600009
                else:
                    e.write_u64(out_ptr, root_total)
                    e.regs[0] = 0
            else:
                raise AssertionError(f"Unexpected SpaceMgr GetSizeOfPath({path!r}, {flag})")
            e.pc = e.regs[30]

        def hook_get_total_plt(e: MiniAArch64Emu) -> None:
            e.pc = 0x475B8

        def hook_get_round_plt(e: MiniAArch64Emu) -> None:
            e.pc = 0x46F64

        def hook_stack_fail(e: MiniAArch64Emu) -> None:
            raise AssertionError("SpaceMgr stack canary corrupted!")

        def hook_cfi_fail(e: MiniAArch64Emu) -> None:
            raise AssertionError("SpaceMgr CFI check failed!")

        # Outlined log helpers in libstorage_space_manager.z.so:
        # 0x4b74c / 0x4bb48 / 0x4b308 are tiny HiLog argument-setup helpers; let them execute natively!
        emu.hooks.update({
            0x4C1A0: hook_hilog,
            0x273B4: hook_str_ctor,
            0x4C1B0: hook_str_dtor,
            0x4AC7C: hook_canary_check_outline,
            0x4D090: hook_forbid_sdc,
            0x4CA80: hook_forbid_sdc,
            0x4D050: hook_get_size_of_path,
            0x4C880: hook_get_total_plt,
            0x4D040: hook_get_round_plt,
            0x4D240: hook_stack_fail,
            0x4C180: hook_cfi_fail,
        })
        return emu, counters

    # ---- Test 1: Patcher Integrity, Idempotency & Fail-Closed Guardrails ----

    def test_01_patcher_elf_integrity_idempotency_and_fail_closed(self) -> None:
        # --verify passes on patched dir
        self.assertEqual(pfix.main(["--verify", str(self.mgr_patched.parent)]), 0)
        # --check reports ALREADY_PATCHED on patched and UNPATCHED_ELIGIBLE on orig
        self.assertEqual(pfix.main(["--check", str(self.mgr_orig.parent)]), 0)
        self.assertEqual(pfix.inspect_library(self.mgr_orig, pfix.LIBSTORAGE_MANAGER_SPEC)["status"], "UNPATCHED_ELIGIBLE")
        self.assertEqual(pfix.inspect_library(self.spc_orig, pfix.LIBSTORAGE_SPACE_MANAGER_SPEC)["status"], "UNPATCHED_ELIGIBLE")
        self.assertEqual(pfix.inspect_library(self.mgr_patched, pfix.LIBSTORAGE_MANAGER_SPEC)["status"], "ALREADY_PATCHED")
        self.assertEqual(pfix.inspect_library(self.spc_patched, pfix.LIBSTORAGE_SPACE_MANAGER_SPEC)["status"], "ALREADY_PATCHED")

        # File size strictly unchanged
        self.assertEqual(self.mgr_patched.stat().st_size, self.mgr_orig.stat().st_size)
        self.assertEqual(self.spc_patched.stat().st_size, self.spc_orig.stat().st_size)

        # Idempotent re-apply produces byte-identical output
        reapply_dir = self.work_dir / "reapply"
        self.assertEqual(pfix.main(["--apply", str(self.mgr_patched.parent), "--out-dir", str(reapply_dir)]), 0)
        self.assertEqual((reapply_dir / "libstorage_manager.z.so").read_bytes(), self.mgr_patched.read_bytes())
        self.assertEqual((reapply_dir / "libstorage_space_manager.z.so").read_bytes(), self.spc_patched.read_bytes())

        # Fail-closed refusal on tampered binary
        bad_so = self.work_dir / "libstorage_manager.z.so"
        tampered = bytearray(self.mgr_orig.read_bytes())
        tampered[0x8DF78] ^= 0xFF
        bad_so.write_bytes(bytes(tampered))
        self.assertEqual(pfix.inspect_library(bad_so, pfix.LIBSTORAGE_MANAGER_SPEC)["status"], "MISMATCH_UNSUPPORTED")
        with self.assertRaises(RuntimeError):
            pfix.apply_library_patch(bad_so, pfix.LIBSTORAGE_MANAGER_SPEC)

        # CLI guardrail 1: non-ELF file under --check / --verify returns structured failure (no traceback!)
        not_elf_dir = self.work_dir / "not_elf"
        not_elf_dir.mkdir()
        not_elf = not_elf_dir / "libstorage_manager.z.so"
        not_elf.write_bytes(b"NOT_AN_ELF_BINARY")
        self.assertEqual(pfix.main(["--check", str(not_elf)]), 2)
        self.assertEqual(pfix.main(["--verify", str(not_elf)]), 1)
        chk_info = pfix.inspect_library(not_elf, pfix.LIBSTORAGE_MANAGER_SPEC)
        self.assertEqual(chk_info["status"], "MISMATCH_UNSUPPORTED")
        self.assertIn("Not an ELF", str(chk_info.get("error", "")))

        # CLI guardrail 2: incomplete directory (missing twin .so) fails closed unless --allow-partial
        partial_dir = self.work_dir / "partial_dir"
        partial_dir.mkdir()
        shutil.copy2(self.mgr_orig, partial_dir / "libstorage_manager.z.so")
        with self.assertRaises(FileNotFoundError):
            pfix.resolve_targets(partial_dir)
        partial_out = self.work_dir / "partial_out"
        self.assertEqual(pfix.main(["--apply", "--allow-partial", str(partial_dir), "--out-dir", str(partial_out)]), 0)
        self.assertTrue((partial_out / "libstorage_manager.z.so").is_file())

        # CLI guardrail 3: ALREADY_PATCHED copy preserves file permissions and handles symlinked same-dir safely
        perm_dir = self.work_dir / "perm_src"
        perm_dir.mkdir()
        perm_so = perm_dir / "libstorage_manager.z.so"
        shutil.copy2(self.mgr_patched, perm_so)
        os.chmod(perm_so, 0o755)
        perm_out = self.work_dir / "perm_out"
        self.assertEqual(pfix.main(["--apply", str(perm_so), "--out-dir", str(perm_out)]), 0)
        self.assertEqual((perm_out / "libstorage_manager.z.so").stat().st_mode & 0o777, 0o755)
        sym_same = self.work_dir / "sym_same"
        sym_same.symlink_to(perm_dir.resolve())
        self.assertEqual(pfix.main(["--apply", str(perm_so), "--out-dir", str(sym_same)]), 0)
        self.assertEqual(perm_so.read_bytes(), self.mgr_patched.read_bytes())

        # readelf header & program header sanity on patched SOs
        for p in (self.mgr_patched, self.spc_patched):
            res = subprocess.run(["readelf", "-hlS", str(p)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("AArch64", res.stdout)

    # ---- Test 2: Exact ARM64 Machine-Code Execution of GetRoundSize Across All Boundaries ----

    def test_02_emu_get_round_size_both_libs_all_boundaries(self) -> None:
        mgr_emu = MiniAArch64Emu(self.mgr_patched.read_bytes(), text_delta=0x1000)
        spc_emu = MiniAArch64Emu(self.spc_patched.read_bytes(), text_delta=0x1000)

        boundary_cases = [
            (-(1 << 63), 1000, 0),
            (-1, 1000, 0),
            (0, 1000, 1000),
            (1, 1000, 1000),
            (1000, 1000, 1000),
            (1001, 2000, 2000),
            (512_000, 512_000, 512_000),
            (512_001, 1_000_000, 1_000_000),
            (512_000_000, 512_000_000, 512_000_000),
            (512_000_001, 1_000_000_000, 1_000_000_000),
            (1_000_000_000, 1_000_000_000, 1_000_000_000),
            (1_000_000_001, 1_000_000_000, 1_000_000_000),
            (1 << 30, 1_000_000_000, 1_000_000_000),
            ((1 << 30) + 1, 2_000_000_000, 2_000_000_000),
            (128 << 30, 128_000_000_000, 128_000_000_000),
            (256 << 30, 256_000_000_000, 256_000_000_000),
            # 512GB UFS profiles (Samsung 498GB .. Micron 518GB .. 537GB .. exact 512 GiB)
            (501_430_000_000, 512_000_000_000, 512_000_000_000),
            (518_180_000_000, 512_000_000_000, 512_000_000_000),
            (537_000_000_000, 512_000_000_000, 512_000_000_000),
            (512 << 30, 512_000_000_000, 512_000_000_000),
            ((512 << 30) + 1, 1_024_000_000_000, 1_024_000_000_000),
            # 1TB UFS profiles (Huawei stock 982GB .. dijun real 1047.05GB .. exact 1024 GiB)
            (982_000_000_000, 1_024_000_000_000, 1_024_000_000_000),
            (1_047_049_271_424, 1_024_000_000_000, 1_024_000_000_000),
            (1_057_727_971_328, 1_024_000_000_000, 1_024_000_000_000),
            (1024 << 30, 1_024_000_000_000, 1_024_000_000_000),
            ((1024 << 30) + 1, 2_048_000_000_000, 2_048_000_000_000),
            # 2TB UFS profiles
            (1_960_000_000_000, 2_048_000_000_000, 2_048_000_000_000),
            (2_091_410_000_000, 2_048_000_000_000, 2_048_000_000_000),
            (2048 << 30, 2_048_000_000_000, 2_048_000_000_000),
            # Max signed int64 (must NOT overflow signed 64-bit!)
            ((1 << 63) - 1, (1 << 33) * 1_000_000_000, (1 << 33) * 1_000_000_000),
        ]

        for val, exp_mgr, exp_spc in boundary_cases:
            got_mgr = _s64(mgr_emu.run_function(0x8EF78, (val,)))
            got_spc = _s64(spc_emu.run_function(0x46F64, (0x60000400, val)))
            self.assertEqual(got_mgr, exp_mgr, f"mgr GetRoundSize({val}) got {got_mgr} != {exp_mgr}")
            self.assertEqual(got_spc, exp_spc, f"spc GetRoundSize({val}) got {got_spc} != {exp_spc}")
            self.assertEqual(got_mgr, pfix.round_size_gib_decimal(val, negative_returns_zero=False))
            self.assertEqual(got_spc, pfix.round_size_gib_decimal(val, negative_returns_zero=True))
            self.assertGreaterEqual(got_mgr, 0)
            self.assertGreaterEqual(got_spc, 0)

    # ---- Test 3: End-to-End SKU Matrix (256GB / 512GB / 1TB / 2TB + Stock OP) on BOTH Patched SOs ----

    def test_03_emu_end_to_end_sku_matrix_both_libs(self) -> None:
        # (name, D, R, F, expected_total_N, expect_scaled)
        scenarios = [
            # Real 1TB dijun MT001TAYAX8U4001 (empty, fresh OOBE, half-full, low, completely full)
            ("1TB_dijun_empty", 1_043_639_271_424, 3_410_000_000, 1_043_639_271_424, 1_024_000_000_000, True),
            ("1TB_dijun_oobe", 1_043_639_271_424, 3_410_000_000, 1_037_040_000_000, 1_024_000_000_000, True),
            ("1TB_dijun_half", 1_043_639_271_424, 3_410_000_000, 521_819_635_712, 1_024_000_000_000, True),
            ("1TB_dijun_low_2kb", 1_043_639_271_424, 3_410_000_000, 2048, 1_024_000_000_000, True),
            ("1TB_dijun_full", 1_043_639_271_424, 3_410_000_000, 0, 1_024_000_000_000, True),
            # 512GB Micron dijun low-OP (previously rounded 2x to 1TB!)
            ("512GB_dijun_micron_empty", 514_770_000_000, 3_410_000_000, 514_770_000_000, 512_000_000_000, True),
            ("512GB_dijun_micron_oobe", 514_770_000_000, 3_410_000_000, 508_170_000_000, 512_000_000_000, True),
            ("512GB_dijun_537GB_raw", 533_590_000_000, 3_410_000_000, 520_000_000_000, 512_000_000_000, True),
            # 512GB Samsung / stock Huawei normal-OP (D <= N -> untouched stock behavior!)
            ("512GB_normal_op", 498_020_000_000, 3_410_000_000, 480_000_000_000, 512_000_000_000, False),
            # Huawei stock 1TB HMFS normal-OP (D <= N -> untouched stock behavior!)
            ("1TB_huawei_stock_op", 978_000_000_000, 4_200_000_000, 910_000_000_000, 1_024_000_000_000, False),
            # 256GB (both low-OP and normal-OP)
            ("256GB_low_op", 258_000_000_000, 3_410_000_000, 250_000_000_000, 256_000_000_000, True),
            ("256GB_normal_op", 240_000_000_000, 3_410_000_000, 210_000_000_000, 256_000_000_000, False),
            # 2TB (both low-OP and normal-OP)
            ("2TB_low_op", 2_088_000_000_000, 3_410_000_000, 2_070_000_000_000, 2_048_000_000_000, True),
            ("2TB_normal_op", 1_950_000_000_000, 4_200_000_000, 1_800_000_000_000, 2_048_000_000_000, False),
            # Exact D == N boundary (stock path: SystemSize = 0, FreeSize = F) vs D == N + 1 (scaled!)
            ("1TB_exact_D_eq_N", 1_024_000_000_000, 3_410_000_000, 1_000_000_000_000, 1_024_000_000_000, False),
            ("1TB_D_eq_N_plus_1", 1_024_000_000_001, 3_410_000_000, 1_024_000_000_001, 1_024_000_000_000, True),
            # Extreme >256 TiB (512 TiB & 4 EiB) proving umulh wide-path has ZERO 64-bit wraparound!
            ("512TiB_wide_path", (512 << 40) - 10_000_000_000, 3_410_000_000, (512 << 40) - 10_000_000_000, 524_288_000_000_000, True),
            ("4EiB_wide_path", (4 << 60) - 10_000_000_000, 8_589_934_592, (4 << 60) - 10_000_000_000, (1 << 32) * 1_000_000_000, True),
        ]

        out_total = 0x60004000
        out_sys = 0x60004010
        out_free = 0x60004020

        for name, d, r, f, exp_n, expect_scaled in scenarios:
            with self.subTest(scenario=name):
                p = d + r
                exp_sys = pfix.conserved_scale(r, exp_n, p) if expect_scaled else (exp_n - d)
                exp_free = pfix.conserved_scale(f, exp_n, p) if (expect_scaled and f > 0) else f

                # 1. Execute patched libstorage_manager.z.so
                mgr_emu, mgr_cnt = self._make_mgr_emu(d, r, f)
                rc_t = _u32(mgr_emu.run_function(0xBE82C, (0x60000400, out_total)))
                rc_s = _u32(mgr_emu.run_function(0xBE4FC, (0x60000400, out_sys)))
                rc_f = _u32(mgr_emu.run_function(0xBF3D8, (0x60000400, out_free)))
                self.assertEqual((rc_t, rc_s, rc_f), (0, 0, 0))
                got_t = _s64(mgr_emu.read_u64(out_total))
                got_s = _s64(mgr_emu.read_u64(out_sys))
                got_f = _s64(mgr_emu.read_u64(out_free))

                self.assertEqual(got_t, exp_n)
                self.assertEqual(got_s, exp_sys)
                self.assertEqual(got_f, exp_free)
                self.assertEqual(mgr_cnt["hilog_error_pcs"], [], f"{name}: unexpected ERROR HiLog PCs in storage_manager")
                self.assertIn(0xBE5EC, mgr_cnt["hilog_all_pcs"], f"{name}: GetSystemSize normal summary log not hit")
                self.assertEqual(mgr_cnt["load_string_from_file"], 0)
                self.assertEqual(mgr_cnt["atoll"], 0)

                # 2. Execute patched libstorage_space_manager.z.so
                spc_emu, spc_cnt = self._make_spc_emu(d, r, f)
                rc_t2 = _u32(spc_emu.run_function(0x475B8, (0x60000400, out_total)))
                rc_s2 = _u32(spc_emu.run_function(0x47AB4, (0x60000400, out_sys)))
                rc_f2 = _u32(spc_emu.run_function(0x479C4, (0x60000400, out_free)))
                self.assertEqual((rc_t2, rc_s2, rc_f2), (0, 0, 0))
                got_t2 = _s64(spc_emu.read_u64(out_total))
                got_s2 = _s64(spc_emu.read_u64(out_sys))
                got_f2 = _s64(spc_emu.read_u64(out_free))

                # Exact parity between both SA libraries!
                self.assertEqual((got_t2, got_s2, got_f2), (got_t, got_s, got_f))
                self.assertEqual(spc_cnt["hilog_error"], 0, f"{name}: unexpected ERROR HiLog in space_manager")
                self.assertEqual(spc_cnt["load_string_from_file"], 0)

                # 3. Verify all conservation & third-party ROM detector invariants!
                if name == "1TB_exact_D_eq_N":
                    self.assertEqual(got_s, 0)
                elif name == "512TiB_wide_path":
                    # R=3.41 GB < 4 GiB wide-path quantum -> safely floors to 0 while FreeSize is exact ~524.28 TB!
                    self.assertGreaterEqual(got_s, 0)
                    self.assertGreater(got_f, 500_000_000_000_000)
                else:
                    self.assertGreater(got_s, 0)
                self.assertGreaterEqual(got_f, 0)
                self.assertLessEqual(got_f, f)
                self.assertLessEqual(got_s + got_f, got_t)
                self.assertGreaterEqual(got_t - got_f, got_s)  # Settings "Used" never negative!
                # Third-party ROM tier matches nominal GB (NO 2x inflation!)
                self.assertEqual(pfix.third_party_rom_tier_gb(got_t), exp_n // 1_000_000_000)

    # ---- Test 4: GetMetaDataSize Non-HMFS Noise Suppression vs Real Error vs HMFS Preservation ----

    def test_04_emu_get_metadata_size_nonhmfs_real_error_and_hmfs(self) -> None:
        out_meta = 0x60004030

        # Case A: Non-HMFS (F2FS/ext4) -> storage_daemon returns 13600408 (0x00cf8698)
        # Must silently return 0 with *metaSize = 0 and ZERO ERROR HiLog!
        emu_f2fs, cnt_f2fs = self._make_mgr_emu(
            1_043_639_271_424, 3_410_000_000, 1_037_040_000_000, meta_daemon_rc=13600408
        )
        rc = _u32(emu_f2fs.run_function(0xBD300, (0x60000310, out_meta)))
        self.assertEqual(rc, 0)
        self.assertEqual(_s64(emu_f2fs.read_u64(out_meta)), 0)
        self.assertEqual(cnt_f2fs["hilog_error_pcs"], [])

        # Case B: Genuine Binder/IPC error (e.g. ret=13600001 != 13600408)
        # Must STILL log stock ERROR HiLog and propagate error code!
        emu_err, cnt_err = self._make_mgr_emu(
            1_043_639_271_424, 3_410_000_000, 1_037_040_000_000, meta_daemon_rc=13600001
        )
        rc_err = _u32(emu_err.run_function(0xBD300, (0x60000310, out_meta)))
        self.assertEqual(rc_err, 13600001)
        self.assertEqual(cnt_err["hilog_error_pcs"], [0xBD618])

        # Case C: Stock HMFS device -> storage_daemon returns 0, blk=1024, ovp=10
        # Formula: (blk << 12) + (ovp << 21) = 4,194,304 + 20,971,520 = 25,165,824 B
        emu_hmfs, cnt_hmfs = self._make_mgr_emu(
            978_000_000_000, 4_200_000_000, 910_000_000_000, meta_daemon_rc=0, meta_blk=1024, meta_ovp=10
        )
        rc_hmfs = _u32(emu_hmfs.run_function(0xBD300, (0x60000310, out_meta)))
        self.assertEqual(rc_hmfs, 0)
        self.assertEqual(_s64(emu_hmfs.read_u64(out_meta)), (1024 << 12) + (10 << 21))
        self.assertEqual(cnt_hmfs["hilog_error_pcs"], [])

        # Case D: Verify GetSystemDataSize (0xbd948) b.le target jumps directly to 0xbdae0
        # (skips 0xbda40 ERROR log when GetMetaDataSize returns 0 with metaSize == 0)
        insn_bd948 = struct.unpack_from("<I", self.mgr_patched.read_bytes(), 0xBD948 - 0x1000)[0]
        self.assertEqual(insn_bd948, 0x54000CCD)  # b.le 0xbdae0

        # Case E: End-to-end HMFS GetFreeSize (real FP compensation path 0xbf4b0..0xbf4dc!)
        #   E1: Stock Huawei OP (D <= N) -> preserves exact HMFS metadata bonus!
        out_free = 0x60004040
        out_sys = 0x60004050
        emu_hmfs_gf, cnt_hmfs_gf = self._make_mgr_emu(
            978_000_000_000, 4_200_000_000, 910_000_000_000, meta_daemon_rc=0, meta_blk=1024, meta_ovp=10
        )
        self.assertEqual(_u32(emu_hmfs_gf.run_function(0xBF3D8, (0x60000400, out_free))), 0)
        meta_bytes = (1024 << 12) + (10 << 21)
        expected_hmfs_free = 910_000_000_000 + int(math.trunc((910_000_000_000 / 978_000_000_000) * meta_bytes))
        self.assertEqual(_s64(emu_hmfs_gf.read_u64(out_free)), expected_hmfs_free)
        self.assertEqual(cnt_hmfs_gf["hilog_error_pcs"], [])

        #   E2: Low-OP HMFS empty disk (D > N, F == D, huge 14.77 GB HMFS metaSize):
        #       Stock FP adds metaSize pushing *freeSize > D; our cmp/csel <= D clamp MUST keep
        #       SystemSize + FreeSize <= TotalSize (never negative "Used")!
        d_lo, r_lo = 1_043_639_271_424, 3_410_000_000
        emu_hmfs_lo, cnt_hmfs_lo = self._make_mgr_emu(
            d_lo, r_lo, d_lo, meta_daemon_rc=0, meta_blk=1024 * 1024, meta_ovp=5000
        )
        self.assertEqual(_u32(emu_hmfs_lo.run_function(0xBE4FC, (0x60000400, out_sys))), 0)
        self.assertEqual(_u32(emu_hmfs_lo.run_function(0xBF3D8, (0x60000400, out_free))), 0)
        got_s_lo = _s64(emu_hmfs_lo.read_u64(out_sys))
        got_f_lo = _s64(emu_hmfs_lo.read_u64(out_free))
        self.assertLessEqual(got_f_lo, 1_024_000_000_000)
        self.assertLessEqual(got_s_lo + got_f_lo, 1_024_000_000_000)
        self.assertEqual(got_f_lo, pfix.conserved_scale(d_lo, 1_024_000_000_000, d_lo + r_lo))
        self.assertEqual(cnt_hmfs_lo["hilog_error_pcs"], [])

        #   E3: Real IPC error (13600001) during GetFreeSize -> logs both ERROR sites yet still scales FreeSize safely!
        emu_ipc_gf, cnt_ipc_gf = self._make_mgr_emu(
            d_lo, r_lo, 1_037_040_000_000, meta_daemon_rc=13600001
        )
        self.assertEqual(_u32(emu_ipc_gf.run_function(0xBF3D8, (0x60000400, out_free))), 0)
        self.assertEqual(_s64(emu_ipc_gf.read_u64(out_free)), pfix.conserved_scale(1_037_040_000_000, 1_024_000_000_000, d_lo + r_lo))
        self.assertEqual(cnt_ipc_gf["hilog_error_pcs"], [0xBD618, 0xBF5B4])

    # ---- Test 5: Fault Injection (statvfs("/") fails when D > N) ----

    def test_05_emu_fault_injection_root_statvfs_fail(self) -> None:
        out_sys = 0x60004010
        out_free = 0x60004020
        d, r, f = 1_043_639_271_424, 3_410_000_000, 1_037_040_000_000

        # When statvfs("/") fails inside GetSystemSize (D > N), fallback safely sets
        # SystemSize = 0 with rc = 0 and ZERO ERROR log; GetFreeSize falls back to P = D + 0
        # and STILL scales FreeSize safely <= N!
        mgr_emu, mgr_cnt = self._make_mgr_emu(d, r, f, root_statvfs_fail=True)
        # Pre-seed GetTotalSize result directly via D+0 -> still 1024 GB!
        rc_s = _u32(mgr_emu.run_function(0xBE4FC, (0x60000400, out_sys)))
        # Wait: GetSystemSize calls GetTotalSize first, which returns error when "/" fails!
        self.assertNotEqual(rc_s, 0)

        # Also verify GetSystemSize's D > N fallback when GetTotalSize succeeds (1st "/" ok)
        # but the 2nd GetSizeOfPath("/") inside D > N branch fails: must cleanly write 0 with rc=0!
        for is_mgr in (True, False):
            if is_mgr:
                emu_f, cnt_f = self._make_mgr_emu(d, r, f)
                plt_addr, entry = 0xE3E10, 0xBE4FC
            else:
                emu_f, cnt_f = self._make_spc_emu(d, r, f)
                plt_addr, entry = 0x4D050, 0x47AB4
            orig_hook = emu_f.hooks[plt_addr]
            root_calls = [0]

            def fail_second_root(e: MiniAArch64Emu, _orig=orig_hook, _rc=root_calls) -> None:
                if e.read_cstr(e.regs[1]) == "/":
                    _rc[0] += 1
                    if _rc[0] >= 2:
                        e.regs[0] = 13600009
                        e.pc = e.regs[30]
                        return
                _orig(e)

            emu_f.hooks[plt_addr] = fail_second_root
            rc_fb = _u32(emu_f.run_function(entry, (0x60000400, out_sys)))
            self.assertEqual(rc_fb, 0)
            self.assertEqual(_s64(emu_f.read_u64(out_sys)), 0)
            if is_mgr:
                self.assertEqual(cnt_f["hilog_error_pcs"], [])
            else:
                self.assertEqual(cnt_f["hilog_error"], 0)

        # In GetFreeSize: GetRawFreeSize succeeds, GetSizeOfPath("/data",0) succeeds,
        # GetSizeOfPath("/",0) fails -> R treated as 0 -> P = D -> FreeSize still safely conserved <= N!
        mgr_emu2, mgr_cnt2 = self._make_mgr_emu(d, r, f, root_statvfs_fail=True)
        rc_f = _u32(mgr_emu2.run_function(0xBF3D8, (0x60000400, out_free)))
        self.assertEqual(rc_f, 0)
        got_f = _s64(mgr_emu2.read_u64(out_free))
        self.assertEqual(got_f, pfix.conserved_scale(f, 1_024_000_000_000, d))
        self.assertLessEqual(got_f, 1_024_000_000_000)

        spc_emu2, _ = self._make_spc_emu(d, r, f, root_statvfs_fail=True)
        rc_f2 = _u32(spc_emu2.run_function(0x479C4, (0x60000400, out_free)))
        self.assertEqual(rc_f2, 0)
        self.assertEqual(_s64(spc_emu2.read_u64(out_free)), got_f)

    # ---- Test 6: 1000^3 (gib-decimal) vs 1024^3 (gib-binary) Comparison Proof ----

    def test_06_decimal_vs_binary_nominal_output_comparison(self) -> None:
        # Proves why tier_gb * 10^9 (Huawei stock convention) is strictly required over tier_gb * 1024^3:
        for sku_gb, raw_bytes in [
            (256, 261_410_000_000),
            (512, 518_180_000_000),
            (1024, 1_047_049_271_424),
            (2048, 2_091_410_000_000),
        ]:
            dec_out = pfix.round_size_gib_decimal(raw_bytes)
            bin_out = pfix.round_size_gib_binary(raw_bytes)
            # Decimal nominal output yields EXACT nominal ROM tier in 3rd-party power-of-2 apps!
            self.assertEqual(dec_out, sku_gb * 1_000_000_000)
            self.assertEqual(pfix.third_party_rom_tier_gb(dec_out), sku_gb)
            # Binary 1024^3 output (e.g. 1,099.51 GB for 1TB) STILL triggers 2x inflation in 3rd-party apps!
            self.assertEqual(pfix.third_party_rom_tier_gb(bin_out), sku_gb * 2)


class GnuAssemblerParityTests(unittest.TestCase):
    """Independent GNU aarch64-linux-gnu-as / ld round-trip verification of ALL 13 patch hunks.
    Runs even in standalone CI checkouts where system_b.img is absent.
    """

    @staticmethod
    def _assemble(va: int, asm_body: str, syms: Dict[str, int]) -> bytes:
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            s_f, o_f, e_f, b_f, ld_f = tdp / "t.s", tdp / "t.o", tdp / "t.elf", tdp / "t.bin", tdp / "t.ld"
            s_f.write_text(".arch armv8.5-a\n.text\n.globl _start\n_start:\n" + asm_body + "\n", encoding="utf-8")
            ld_lines = [f"{k} = 0x{v:x};" for k, v in syms.items()]
            ld_lines.append(f"SECTIONS {{ . = 0x{va:x}; .text : {{ *(.text) }} /DISCARD/ : {{ *(*) }} }}")
            ld_f.write_text("\n".join(ld_lines) + "\n", encoding="utf-8")
            subprocess.run(["aarch64-linux-gnu-as", "-o", str(o_f), str(s_f)], check=True)
            subprocess.run(["aarch64-linux-gnu-ld", "-T", str(ld_f), "-o", str(e_f), str(o_f)], check=True)
            subprocess.run(["aarch64-linux-gnu-objcopy", "-O", "binary", "-j", ".text", str(e_f), str(b_f)], check=True)
            return b_f.read_bytes()

    def test_00_gnu_as_instruction_parity_all_13_hunks(self) -> None:
        if not (shutil.which("aarch64-linux-gnu-as") and shutil.which("aarch64-linux-gnu-ld") and shutil.which("aarch64-linux-gnu-objcopy")):
            self.skipTest("aarch64-linux-gnu binutils not installed on host")

        m_asms: Dict[str, Tuple[str, Dict[str, int]]] = {
            "M1_GetRoundSize": (
                """
                pacibsp
                stp  x29, x30, [sp, #-0x10]!
                mov  x29, sp
                mov  w8, #0x3e8
                cmp  x0, #0x3e9
                b.lt 3f
                mov  w10, #0xca00
                movk w10, #0x3b9a, lsl #16
                cmp  x0, x10
                b.gt 2f
                mov  w11, #1
                mov  w9, #0x3e8
                mov  w12, #0x3e8
            1:  lsl  x11, x11, #1
                cmp  x11, #0x201
                b.lt 4f
                mul  x12, x12, x9
                mov  w11, #1
            4:  mul  x8, x11, x12
                cmp  x8, x0
                b.lt 1b
                b    3f
            2:  sub  x8, x0, #1
                lsr  x8, x8, #30
                clz  x9, x8
                mov  w11, #64
                sub  x9, x11, x9
                mov  x8, #1
                lsl  x8, x8, x9
                mul  x8, x8, x10
            3:  mov  x0, x8
                ldp  x29, x30, [sp], #0x10
                autibsp
                ret
                """,
                {},
            ),
            "M2_GetTotalSize_bypass_sdc": (
                """
                mov  w19, w0
                mov  x0, x21
                bl   sym_GetRoundSize
                mov  x8, x0
                b    sym_store_total
                nop
                """,
                {"sym_GetRoundSize": 0x8EF78, "sym_store_total": 0xBEB18},
            ),
            "M3_GetSystemSize_conserved": (
                """
                str  xzr, [sp, #0x28]
                mov  x0, x21
                adrp x1, sym_root
                add  x1, x1, :lo12:sym_root
                mov  w2, wzr
                add  x3, sp, #0x28
                bl   sym_GetSizeOfPath
                ldr  x8, [sp, #0x20]
                ldur x9, [x29, #-0x10]
                ldr  x10, [sp, #0x28]
                cbnz w0, 1f
                cmp  x10, #0
                b.le 1f
                adds x11, x8, x10
                b.vs 1f
                bl   sym_scale_bytes
                mov  w0, wzr
                b    sym_sys_ok
            1:  mov  x10, xzr
                mov  w0, wzr
                b    sym_sys_ok
                nop
                nop
                """,
                {"sym_root": 0x3989D, "sym_GetSizeOfPath": 0xE3E10, "sym_scale_bytes": 0xBEBB4, "sym_sys_ok": 0xBE594},
            ),
            "M4_DeadBlock_helpers": (
                """
            scale_bytes:
                lsr  x12, x10, #12
                lsr  x13, x9, #20
                mov  x14, #0xfffff
                adds x14, x11, x14
                b.hs 2f
                lsr  x14, x14, #20
                cbz  x14, 2f
                umulh x15, x12, x13
                cbnz x15, 1f
                mul  x12, x12, x13
                udiv x10, x12, x14
                lsl  x10, x10, #12
                ret
            1:  lsr  x12, x10, #32
                lsr  x13, x9, #32
                mov  x14, #0xffffffff
                adds x14, x11, x14
                b.hs 2f
                lsr  x14, x14, #32
                cbz  x14, 2f
                mul  x12, x12, x13
                udiv x10, x12, x14
                lsl  x10, x10, #32
                ret
            2:  mov  x10, xzr
                ret
            check_hmfs_err:
                mov  w8, #0x8698
                movk w8, #0xcf, lsl #16
                cmp  w20, w8
                b.ne sym_meta_err
                mov  w20, wzr
                b    sym_meta_cleanup
            getfree_scale_hook:
                cbnz w19, 5f
                ldr  x8, [x20]
                cmp  x8, #0
                b.le 5f
                sub  sp, sp, #0x10
                stp  xzr, xzr, [sp]
                mov  x0, x21
                adrp x1, sym_data
                add  x1, x1, :lo12:sym_data
                mov  w2, wzr
                mov  x3, sp
                bl   sym_GetSizeOfPath
                cbnz w0, 4f
                mov  x0, x21
                adrp x1, sym_root
                add  x1, x1, :lo12:sym_root
                mov  w2, wzr
                add  x3, sp, #8
                bl   sym_GetSizeOfPath
                cbz  w0, 3f
                str  xzr, [sp, #8]
            3:  ldp  x22, x10, [sp]
                cmp  x22, #0
                b.le 4f
                cmp  x10, #0
                csel x10, xzr, x10, lt
                adds x23, x22, x10
                b.vs 4f
                mov  x0, x23
                bl   sym_GetRoundSize
                cmp  x22, x0
                b.le 4f
                ldr  x10, [x20]
                cmp  x10, x22
                csel x10, x22, x10, gt
                mov  x9, x0
                mov  x11, x23
                bl   scale_bytes
                str  x10, [x20]
            4:  add  sp, sp, #0x10
            5:  adrp x8, sym_got
                b    sym_gf_resume
                """,
                {
                    "sym_meta_err": 0xBD5CC,
                    "sym_meta_cleanup": 0xBD61C,
                    "sym_data": 0x3876B,
                    "sym_root": 0x3989D,
                    "sym_GetSizeOfPath": 0xE3E10,
                    "sym_GetRoundSize": 0x8EF78,
                    "sym_got": 0xED000,
                    "sym_gf_resume": 0xBF5BC,
                },
            ),
            "M5a_GetMetaDataSize_nonhmfs_hook": ("cbnz w0, sym_t", {"sym_t": 0xBEC1C}),
            "M5b_GetSystemDataSize_skip_nonhmfs_err": ("b.le sym_t", {"sym_t": 0xBDAE0}),
            "M5c_GetFreeSize_skip_nonhmfs_err": ("b.le sym_t", {"sym_t": 0xBF5B8}),
            "M5d_GetFreeSize_conserved_hook": ("b sym_t", {"sym_t": 0xBEC34}),
        }

        s_asms: Dict[str, Tuple[str, Dict[str, int]]] = {
            "S1_GetRoundSize": (
                """
                pacibsp
                mov  x0, xzr
                tbnz x1, #63, 3f
                mov  w10, #0xca00
                movk w10, #0x3b9a, lsl #16
                cmp  x1, x10
                b.gt 2f
                mov  w11, #1
                mov  w9, #0x3e8
                mov  w12, #0x3e8
            1:  mul  x0, x11, x12
                cmp  x0, x1
                b.ge 3f
                lsl  x11, x11, #1
                cmp  x11, #0x201
                b.lt 1b
                mul  x12, x12, x9
                mov  w11, #1
                b    1b
            2:  sub  x8, x1, #1
                lsr  x8, x8, #30
                clz  x9, x8
                mov  w11, #64
                sub  x9, x11, x9
                mov  x8, #1
                lsl  x8, x8, x9
                mul  x0, x8, x10
            3:  autibsp
                ret
                nop
                """,
                {},
            ),
            "S2_GetTotalSize_bypass_sdc": ("nop", {}),
            "S3_GetSystemSize_conserved": (
                """
                str  xzr, [sp, #0x38]
                mov  x0, x21
                adrp x1, sym_root
                add  x1, x1, :lo12:sym_root
                mov  w2, wzr
                add  x3, sp, #0x38
                bl   sym_GetSizeOfPath
                ldr  x10, [sp, #0x38]
                cbnz w0, 1f
                cmp  x10, #0
                b.le 1f
                adds x11, x22, x10
                b.vs 1f
                mov  x9, x23
                bl   sym_scale_bytes
                mov  x8, x10
                mov  w0, wzr
                b    sym_sys_ok
            1:  mov  x8, xzr
                mov  w0, wzr
                b    sym_sys_ok
                """,
                {"sym_root": 0x1725D, "sym_GetSizeOfPath": 0x4D050, "sym_scale_bytes": 0x477D8, "sym_sys_ok": 0x47B50},
            ),
            "S4_DeadBlock_helpers": (
                """
            scale_bytes:
                lsr  x12, x10, #12
                lsr  x13, x9, #20
                mov  x14, #0xfffff
                adds x14, x11, x14
                b.hs 2f
                lsr  x14, x14, #20
                cbz  x14, 2f
                umulh x15, x12, x13
                cbnz x15, 1f
                mul  x12, x12, x13
                udiv x10, x12, x14
                lsl  x10, x10, #12
                ret
            1:  lsr  x12, x10, #32
                lsr  x13, x9, #32
                mov  x14, #0xffffffff
                adds x14, x11, x14
                b.hs 2f
                lsr  x14, x14, #32
                cbz  x14, 2f
                mul  x12, x12, x13
                udiv x10, x12, x14
                lsl  x10, x10, #32
                ret
            2:  mov  x10, xzr
                ret
            getfree_wrapper:
                pacibsp
                stp  x29, x30, [sp, #-0x30]!
                mov  x29, sp
                stp  x19, x20, [sp, #0x10]
                stp  xzr, xzr, [sp, #0x20]
                mov  x19, x0
                mov  x20, x3
                bl   sym_GetSizeOfPath
                cbnz w0, 5f
                ldr  x8, [x20]
                cmp  x8, #0
                b.le 4f
                mov  x0, x19
                adrp x1, sym_data
                add  x1, x1, :lo12:sym_data
                mov  w2, wzr
                add  x3, sp, #0x20
                bl   sym_GetSizeOfPath
                cbnz w0, 4f
                mov  x0, x19
                adrp x1, sym_root
                add  x1, x1, :lo12:sym_root
                mov  w2, wzr
                add  x3, sp, #0x28
                bl   sym_GetSizeOfPath
                cbz  w0, 3f
                str  xzr, [sp, #0x28]
            3:  ldp  x8, x10, [sp, #0x20]
                cmp  x8, #0
                b.le 4f
                cmp  x10, #0
                csel x10, xzr, x10, lt
                adds x11, x8, x10
                b.vs 4f
                stp  x8, x11, [sp, #0x20]
                mov  x0, x19
                mov  x1, x11
                bl   sym_GetRoundSize
                ldp  x8, x11, [sp, #0x20]
                cmp  x8, x0
                b.le 4f
                ldr  x10, [x20]
                cmp  x10, x8
                csel x10, x8, x10, gt
                mov  x9, x0
                bl   scale_bytes
                str  x10, [x20]
            4:  mov  w0, wzr
            5:  ldp  x19, x20, [sp, #0x10]
                ldp  x29, x30, [sp], #0x30
                autibsp
                ret
                """,
                {
                    "sym_GetSizeOfPath": 0x4D050,
                    "sym_data": 0x16826,
                    "sym_root": 0x1725D,
                    "sym_GetRoundSize": 0x46F64,
                },
            ),
            "S5_GetFreeSize_conserved_hook": ("bl sym_t", {"sym_t": 0x47840}),
        }

        for spec, asm_map in (
            (pfix.LIBSTORAGE_MANAGER_SPEC, m_asms),
            (pfix.LIBSTORAGE_SPACE_MANAGER_SPEC, s_asms),
        ):
            self.assertEqual(set(asm_map), {h.name for h in spec.hunks})
            for h in spec.hunks:
                asm_body, syms = asm_map[h.name]
                assembled = self._assemble(h.va, asm_body, syms)
                self.assertEqual(
                    assembled.hex(),
                    h.patched_hex,
                    f"GNU as byte mismatch for {spec.filename}:{h.name}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
