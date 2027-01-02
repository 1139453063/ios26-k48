#!/usr/bin/env python3
"""0265: grace-kill suppression for WidgetRenderer/MercuryPoster scene-create watchdog.

stage703 proved WidgetRenderer_Default reaches ArcturusEngine newRenderPipelineStateWithDescriptor
(53KB vs + 68KB fs AIR) ~7 s after process launch and is SIGKILLed by runningboardd's
scene-create watchdog 2 s into the CPU shader compile (before the 10 s allowance ends).
Kernel 0248 suppresses only OS_REASON_WATCHDOG kills; this terminate path has no such reason
(or a different one).  Give the first 8 SIGKILLs per pid a free pass so the process can finish
compiling and seed the persistent Arcturus stage cache, then let a truly hung pid die.
"""
from pathlib import Path
p = Path("bsd/kern/kern_sig.c")
s = p.read_text()
if "WATCHDOG-RB-SCENE-GRACE-0265" in s:
    print("0265: already patched")
    raise SystemExit(0)
anchor = "\t/* WATCHDOG-KILL-SUPPRESS-ALL-0248"
if s.count(anchor) != 1:
    raise SystemExit(f"0265: anchor count={s.count(anchor)}")
ins = '''	/* WATCHDOG-RB-SCENE-GRACE-0265: let slow WidgetRenderer/MercuryPoster finish first compile */
	if (signum == SIGKILL && p != PROC_NULL && p->p_name != NULL &&
	    (strncmp(p->p_name, "WidgetRenderer", 14) == 0 ||
	     strncmp(p->p_name, "MercuryPoster", 13) == 0)) {
		static struct { pid_t pid; unsigned count; } rb_grace[64];
		static unsigned rb_next;
		pid_t tp = proc_getpid(p);
		unsigned slot = 64;
		for (unsigned gi = 0; gi < 64; gi++) {
			if (rb_grace[gi].pid == tp) { slot = gi; break; }
		}
		if (slot == 64) {
			slot = rb_next++ & 63;
			rb_grace[slot].pid = tp;
			rb_grace[slot].count = 0;
		}
		if (rb_grace[slot].count < 8) {
			rb_grace[slot].count++;
			printf("SIGRES: GRACE RB KILL %u/8 target=%s[%d] sender=%s[%d] ns=%d code=0x%llx\\n",
			    rb_grace[slot].count, p->p_name, tp,
			    current_proc()->p_name, proc_getpid(current_proc()),
			    signal_reason ? signal_reason->osr_namespace : -1,
			    signal_reason ? signal_reason->osr_code : 0);
			if (signal_reason != NULL) os_reason_free(signal_reason);
			return;
		}
		printf("SIGRES: ALLOW RB KILL target=%s[%d] sender=%s[%d]\\n",
		    p->p_name, tp, current_proc()->p_name, proc_getpid(current_proc()));
	}
'''
s = s.replace(anchor, ins + anchor, 1)
p.write_text(s)
print("0265: patched kern_sig.c (RB scene grace)")
