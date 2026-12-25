#!/usr/bin/env python3
"""0192: emulate iOS 27.3.1 arm64e ABI v2 extension instructions on sweet.

27.3.1 userland is built for newer Arm extensions that Cortex-A76 lacks:
  * FEAT_PAuth_LR (Armv9.5)  pacibsppc/paciasppc, autibsppc[ci/cr],
    retabsppci/retaasppci, pac/autia171615, etc.
  * FEAT_CPA (Armv9.5)       addpt/subpt/maddpt/msubpt.
  * FEAT_CSSC (Armv9.4)      smax/smin/umax/umin reg/imm, abs/cnt/ctz.
  * FEAT_S1POE2             tchangef/tchangeb (NOP) and TINDEX_EL0 MRS (0).
  * Unimplemented MRS/MSR   return 0 / ignore write so dyld probes work.

Inserted into sweet_emulate_user_arm64() in osfmk/arm64/sleh.c after the
existing patch-0130 emulator.  No real PAC signature is inserted; auth is
accept-and-strip, matching the existing no-PAC sweet strategy.
"""
import pathlib
import sys

p = pathlib.Path("osfmk/arm64/sleh.c")
if not p.exists():
    print("0192: missing", p)
    sys.exit(1)
s = p.read_text()
if "sweet_emulate_user_arm64_ext" in s:
    print("0192: already patched")
    sys.exit(0)

func_anchor = "static bool\nsweet_emulate_user_arm64(arm_context_t *context)\n{"
if s.count(func_anchor) != 1:
    print("0192: function anchor not unique:", s.count(func_anchor))
    sys.exit(1)

call_anchor = "\t/* 1a. PAC returns: retaa (0xd65f0bff), retab (0xd65f0fff) */"
if s.count(call_anchor) != 1:
    print("0192: call anchor not unique:", s.count(call_anchor))
    sys.exit(1)

ext_code = r'''
static bool
sweet_emulate_user_arm64_ext(arm_saved_state64_t *ss, uint64_t pc, uint32_t insn)
{
	static bool logged = false;
	uint64_t x, y, res;
	uint32_t sf, op, rn, rm, rd, ra, rt, is_min, is_uns, take_b;

	if (!logged) {
		logged = true;
		printf("SWEET EMU EXT: first emulated insn pc=0x%llx insn=0x%08x pid=%d\n",
		    (unsigned long long)pc, insn, task_pid(current_task()));
	}

	/*
	 * Unimplemented system-register access (TINDEX_EL0 etc).  dyld probes
	 * these with MRS; return 0 and ignore MSR writes.
	 */
	if ((insn & 0xFFF00000U) == 0xD5300000U) {       /* MRS Xt, sysreg */
		rt = insn & 31U;
		if (rt != 31U) {
			sweet_emu_write_x(ss, rt, 0ULL, false);
		}
		ss->pc = pc + 4ULL;
		return true;
	}
	if ((insn & 0xFFF00000U) == 0xD5100000U) {       /* MSR sysreg, Xt */
		ss->pc = pc + 4ULL;
		return true;
	}

	/* ---- FEAT_PAuth_LR (Armv9.5) ---- */
	/* paciasppc / pacibsppc / pacnbiasppc / pacnbibsppc */
	if (insn == 0xDAC1A3FEU || insn == 0xDAC1A7FEU ||
	    insn == 0xDAC183FEU || insn == 0xDAC187FEU) {
		ss->lr = sweet_emu_strip_code_ptr(ss->lr);
		ss->pc = pc + 4ULL;
		return true;
	}
	/* pacia171615 / pacib171615 / autia171615 / autib171615 */
	if (insn == 0xDAC18BFEU || insn == 0xDAC18FFEU ||
	    insn == 0xDAC1BBFEU || insn == 0xDAC1BFFEU) {
		x = sweet_emu_read_x(ss, 17, false);
		sweet_emu_write_x(ss, 17, sweet_emu_strip_code_ptr(x), false);
		ss->pc = pc + 4ULL;
		return true;
	}
	/* autiasppc / autibsppc <label> */
	if ((insn & 0xFF80001FU) == 0xF380001FU && ((insn >> 21) & 3U) <= 1U) {
		ss->lr = sweet_emu_strip_code_ptr(ss->lr);
		ss->pc = pc + 4ULL;
		return true;
	}
	/* autiasppcr / autibsppcr <Xn> */
	if ((insn & 0xFFFFFC1FU) == 0xDAC1901EU ||
	    (insn & 0xFFFFFC1FU) == 0xDAC1941EU) {
		ss->lr = sweet_emu_strip_code_ptr(ss->lr);
		ss->pc = pc + 4ULL;
		return true;
	}
	/* retaasppc / retabsppc <label> */
	if ((insn & 0xFF00001FU) == 0x5500001FU && ((insn >> 21) & 7U) <= 1U) {
		ss->pc = sweet_emu_strip_code_ptr(ss->lr);
		return true;
	}
	/* retaasppcr / retabsppcr <Xm> */
	if ((insn & 0xFFFFFFE0U) == 0xD65F0BE0U ||
	    (insn & 0xFFFFFFE0U) == 0xD65F0FE0U) {
		ss->pc = sweet_emu_strip_code_ptr(ss->lr);
		return true;
	}

	/* ---- FEAT_CPA (Armv9.5): ADDPT / SUBPT ---- */
	if ((insn & 0xBFE0E000U) == 0x9A002000U) {
		uint32_t is_sub = (insn >> 30) & 1U;
		rm = (insn >> 16) & 31U;
		uint32_t sh = (insn >> 10) & 7U;
		rn = (insn >> 5) & 31U;
		rd = insn & 31U;
		x = sweet_emu_read_x(ss, rn, true);
		y = sweet_emu_read_x(ss, rm, false) << sh;
		res = is_sub ? (x - y) : (x + y);
		if (((res ^ x) >> 56) != 0ULL) {
			res = (res & 0x00FFFFFFFFFFFFFFULL) | 0xFF00000000000000ULL;
		}
		sweet_emu_write_x(ss, rd, res, true);
		ss->pc = pc + 4ULL;
		return true;
	}
	/* ---- FEAT_CPA: MADDPT / MSUBPT ---- */
	if ((insn & 0xFFE00000U) == 0x9B600000U) {
		uint32_t is_sub = (insn >> 15) & 1U;
		rm = (insn >> 16) & 31U;
		ra = (insn >> 10) & 31U;
		rn = (insn >> 5) & 31U;
		rd = insn & 31U;
		x = sweet_emu_read_x(ss, rn, false);
		y = sweet_emu_read_x(ss, rm, false);
		uint64_t acc = sweet_emu_read_x(ss, ra, false);
		uint64_t prod = x * y;
		res = is_sub ? (acc - prod) : (acc + prod);
		if (((res ^ acc) >> 56) != 0ULL) {
			res = (res & 0x00FFFFFFFFFFFFFFULL) | 0xFF00000000000000ULL;
		}
		sweet_emu_write_x(ss, rd, res, false);
		ss->pc = pc + 4ULL;
		return true;
	}

	/* ---- FEAT_CSSC: SMAX/SMIN/UMAX/UMIN register ---- */
	if ((insn & 0x7FE0F000U) == 0x1AC06000U) {
		sf = insn >> 31;
		rm = (insn >> 16) & 31U;
		is_min = (insn >> 11) & 1U;
		is_uns = (insn >> 10) & 1U;
		rn = (insn >> 5) & 31U;
		rd = insn & 31U;
		x = sweet_emu_read_x(ss, rn, false);
		y = sweet_emu_read_x(ss, rm, false);
		if (sf) {
			if (is_uns) {
				take_b = is_min ? (y < x) : (y > x);
			} else {
				take_b = is_min ? ((int64_t)y < (int64_t)x) : ((int64_t)y > (int64_t)x);
			}
			res = take_b ? y : x;
		} else {
			uint32_t wx = (uint32_t)x, wy = (uint32_t)y;
			if (is_uns) {
				take_b = is_min ? (wy < wx) : (wy > wx);
			} else {
				take_b = is_min ? ((int32_t)wy < (int32_t)wx) : ((int32_t)wy > (int32_t)wx);
			}
			res = (uint64_t)(take_b ? wy : wx);
		}
		sweet_emu_write_x(ss, rd, res, false);
		ss->pc = pc + 4ULL;
		return true;
	}
	/* ---- FEAT_CSSC: SMAX/SMIN/UMAX/UMIN immediate ---- */
	if ((insn & 0x7FF00000U) == 0x11C00000U) {
		sf = insn >> 31;
		is_min = (insn >> 19) & 1U;
		is_uns = (insn >> 18) & 1U;
		uint32_t imm8 = (insn >> 10) & 0xFFU;
		rn = (insn >> 5) & 31U;
		rd = insn & 31U;
		x = sweet_emu_read_x(ss, rn, false);
		if (sf) {
			y = is_uns ? (uint64_t)imm8 : (uint64_t)(int64_t)(signed char)imm8;
			if (is_uns) {
				take_b = is_min ? (y < x) : (y > x);
			} else {
				take_b = is_min ? ((int64_t)y < (int64_t)x) : ((int64_t)y > (int64_t)x);
			}
			res = take_b ? y : x;
		} else {
			uint32_t wx = (uint32_t)x;
			uint32_t wy = is_uns ? imm8 : (uint32_t)(int32_t)(signed char)imm8;
			if (is_uns) {
				take_b = is_min ? (wy < wx) : (wy > wx);
			} else {
				take_b = is_min ? ((int32_t)wy < (int32_t)wx) : ((int32_t)wy > (int32_t)wx);
			}
			res = (uint64_t)(take_b ? wy : wx);
		}
		sweet_emu_write_x(ss, rd, res, false);
		ss->pc = pc + 4ULL;
		return true;
	}
	/* ---- FEAT_CSSC: ABS / CNT / CTZ ---- */
	if ((insn & 0x7FFF0000U) == 0x5AC00000U) {
		sf = insn >> 31;
		op = (insn >> 10) & 0x3FU;
		rn = (insn >> 5) & 31U;
		rd = insn & 31U;
		if (op == 6U || op == 7U || op == 8U) {
			x = sweet_emu_read_x(ss, rn, false);
			if (op == 6U) {          /* CTZ */
				if (sf) {
					res = (x == 0ULL) ? 64ULL : (uint64_t)__builtin_ctzll(x);
				} else {
					uint32_t wx = (uint32_t)x;
					res = (wx == 0U) ? 32ULL : (uint64_t)__builtin_ctz(wx);
				}
			} else if (op == 7U) {   /* CNT */
				res = sf ? (uint64_t)__builtin_popcountll(x)
				    : (uint64_t)__builtin_popcount((uint32_t)x);
			} else {                 /* ABS */
				if (sf) {
					int64_t sx = (int64_t)x;
					res = (sx < 0) ? (uint64_t)(-sx) : x;
				} else {
					int32_t sx = (int32_t)(uint32_t)x;
					res = (uint64_t)(uint32_t)((sx < 0) ? -sx : sx);
				}
			}
			sweet_emu_write_x(ss, rd, res, false);
			ss->pc = pc + 4ULL;
			return true;
		}
	}

	/* ---- FEAT_S1POE2: tchangef/tchangeb (permission overlay NOP) ---- */
	if ((insn & 0xFFF80000U) == 0xD5900000U ||
	    (insn & 0xFFF80000U) == 0xD5800000U) {
		ss->pc = pc + 4ULL;
		return true;
	}

	return false;
}

'''
s = s.replace(func_anchor, ext_code + func_anchor, 1)
call_code = ("\tif (sweet_emulate_user_arm64_ext(ss, pc, insn)) {\n"
             "\t\treturn true;\n"
             "\t}\n\n" + call_anchor)
s = s.replace(call_anchor, call_code, 1)
p.write_text(s)
print("0192: patched", p)
print("0192: done")