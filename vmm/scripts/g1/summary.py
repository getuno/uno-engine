#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Print the records of a G1 benchmark result file (written by scripts/x1/run_x86.py --collect 'G1|')
as a table. Usage: python3 -I scripts/g1/summary.py out/g1/g1-<variant>.json
Exit 1 if the run failed or a benchmark that must be there is missing."""
import json
import sys

res = json.load(open(sys.argv[1]))
recs = res.get("records", [])
env = next((r for r in recs if r.get("bench") == "env"), {})
hw = env.get("hardware") is True and res.get("environment") not in ("nested-kvm", "tcg")
print("G1 microbenchmarks: %s" % ("HARDWARE (bare metal)" if hw else "NESTED KVM, NOT HARDWARE"))
print("  runner: %s" % res.get("note", "-"))
print("  bench:  cpu '%s' sig %s, TSC %s MHz, %s kernel, %s of %s node(s), environment '%s'" % (
    env.get("cpu", "?"), env.get("cpu_signature", "?"), env.get("tsc_mhz", "?"), env.get("kernel", "?"),
    env.get("kernel_nodes", "?"), env.get("kernel_nodes_max", "?"), env.get("environment", "?")))
print()
print("%-24s %7s %10s %10s %10s %10s %10s   ns" % ("benchmark", "n", "min", "p50", "p90", "p99", "max"))
names = set()
budgets = []
unmap_ok = True
dirty_ok = True
cr0_ok = True
k1_ok = True
k2_ok = True
dd_ok = True
DD_CHECKS = ("on_time", "message", "passed_at_vmenter", "cancelled", "without_flag", "replaced", "budget_400ms",
             "budget_before", "smp", "no_pin_left")
for r in recs:
    b = r.get("bench")
    names.add(b)
    if b == "selfcheck":
        print("%-24s FS/GS bases of the VMM thread after a VM exit: %s (fs %s, gs %s); guest FPU: %s" % (
            b, "preserved" if r["fs_gs_base_preserved"] else "LOST", r["fs_base_after"], r["gs_base_after"],
            "ok" if r.get("guest_fpu_ok") else "WRONG"))
    if b == "selfcheck_unmap":
        unmap_ok = r["unmapped_page_faults"] and r["deleted_page_faults"]
        print("%-24s a frame taken from the guest: after Page_Unmap the guest %s, after deleting the capability it %s" % (
            b, "faults" if r["unmapped_page_faults"] else "STILL READS IT",
            "faults" if r["deleted_page_faults"] else "STILL READS IT"))
    if b == "selfcheck_cr0":
        cr0_ok = r["ok"]
        print("%-24s the guest sets CR0.CD: mask in force %s (asked %s) %s; the write %s; guest CR0 field %s; the guest "
              "reads %s; p50 before -> after: system call %d -> %d ns, VM exit %d -> %d ns%s" % (
                  b, r["mask_in_force"], r["mask_asked"], "keeps CD and NW" if r["mask_keeps_cd_nw"] else "WITHOUT CD/NW",
                  "exits to the VMM" if r["cd_write_exits"] else "DOES NOT EXIT",
                  "without CD/NW" if r["guest_cr0_field_without_cd_nw"] else "TAKES CD/NW",
                  "its own value" if r["guest_reads_its_own_cd"] else "SOMETHING ELSE %s" % r["guest_cr0_read"],
                  r["syscall_p50_before_ns"], r["syscall_p50_after_ns"], r["vmexit_p50_before_ns"],
                  r["vmexit_p50_after_ns"],
                  "" if r["real_bit_checked"] else " (under a hypervisor: the real CR0.CD is NOT tested, only hardware can)"))
    if b == "selfcheck_mc":
        k1_ok = k1_ok and r["ok"]
        print("%-24s a passive server called from core 1: %d of 2000 calls served, %d stalls%s (%d ns in all)" % (
            b, r["served"], r["stalls"], "" if not r["stalls"] else " - STALLED after %d calls (kernel-patches/svm/0013)"
            % r["first_stall_after_calls"], r["ns"]))
    if b == "selfcheck_dl":
        dd_ok = r["ok"]
        failed = [c for c in DD_CHECKS if not r.get(c)]
        print("%-24s VMEnter with a deadline (vtx/0013): %d of %d checks %s; late at most %d us (tolerance %d ms), "
              "400 ms budget %d us, budget 3 ms/30 ms exit after %d us%s" % (
                  b, len(DD_CHECKS) - len(failed), len(DD_CHECKS), "ok" if not failed else "ok, FAILED: %s" % failed,
                  r["late_max_ns"] // 1000, r["tolerance_ms"], r["late_400ms_budget_ns"] // 1000,
                  r["budget_3ms_exit_after_ns"] // 1000,
                  "" if "smp_core1_late_ns" not in r else ", core 1 late %d us" % (r["smp_core1_late_ns"] // 1000)))
    if b == "selfcheck_k1":
        k1_ok = k1_ok and r["ok"]
        print("%-24s guest WBINVD %s (first exit %d), WBINVD exiting %s; VMX controls %s%s; CR2 of the guest %s "
              "(seen %s)%s" % (
                  b, "exits to the VMM" if r["wbinvd_exits"] else "RUNS ON THE CPU", r["wbinvd_first_exit_reason"],
                  "kept" if r["wbinvd_exiting_kept"] else "CLEARED BY THE VMM",
                  "within the kernel's list" if r["controls_within_list"] else "BEYOND THE LIST %s" % {
                      k: v["outside_list"] for k, v in r["controls"].items() if v["outside_list"] != "0x0"},
                  "" if r["usual_controls_kept"] else ", A CONTROL A VMM NEEDS IS GONE",
                  "kept across another thread's page fault" if r["cr2_kept_after_host_fault"] and r["cr2_helper_faulted"]
                  else "LOST" if r["cr2_helper_faulted"] else "NOT TESTED (the helper did not fault)",
                  r["cr2_seen"],
                  ("" if "events_requeued" not in r else "; events whose delivery a VM exit interrupted %s" % (
                      "injected again" if r["events_requeued"] else "LOST %s" % {
                          k: v["in_fault_message"] for k, v in r["events"].items()})) +
                  ("" if "smp_unmap_ok" not in r else "; SMP: page unmapped on core 0 %s for the guest on core 1 "
                  "(%d iterations before, %d during, %d after; exit %d at %s)" % (
                      "gone at once" if r["smp_unmap_ok"] else "STILL READ AFTER THE UNMAP" if r["smp_guest_read_after_unmap"]
                      else "FAILED", r["smp_iterations_before"], r["smp_iterations_during_unmap"],
                      r["smp_iterations_after_unmap"], r["smp_exit_reason"], r["smp_exit_gpa"]) +
                  ("" if r.get("smp_vcpus", 1) < 2 else
                   "; second VCPU of the same VM on core 2: %d iterations before, %d after, exit %d at %s" % (
                       r["smp2_iterations_before"], r["smp2_iterations_after_unmap"], r["smp2_exit_reason"],
                       r["smp2_exit_gpa"])))))
    if b == "selfcheck_k2":
        k2_ok = r["ok"]
        print("%-24s failed VM entries (VMfail, vtx/0016) on %d core(s): bad interruption info %d/%d clean (last reason %s, "
              "error %s), exit bit 22 without pin bit 6 %d/%d %s (exit controls written %s); GS of the VMM thread lost %d "
              "times; guest runs after: %s%s" % (
                  b, r["cores"], r["info"]["ok"], r["info"]["n"], r["info"]["last_reason"], r["info"]["last_qualification"],
                  r["ctl"]["ok"], r["ctl"]["n"], "clean failures" if r["ctl_bit22_offered"] else "entered (bit 22 not offered)",
                  r["ctl_exit_written"], r["info"]["gs_lost"] + r["ctl"]["gs_lost"], r["guest_runs_after"],
                  "" if "neighbour_ok" not in r else "; root thread on core 0: %d capability rounds, %d errors" % (
                      r["neighbour_ops"], r["neighbour_errors"])))
    if b == "selfcheck_dirtylog":
        if r.get("available"):
            dirty_ok = r["failed"] == 0
            print("%-24s dirty log of guest memory (EPT accessed/dirty flags): %d of %d checks passed%s; a read-only guest "
                  "run leaves %d pages dirty (the guest's own page tables)" % (
                      b, r["checks"] - r["failed"], r["checks"], "" if dirty_ok else " (FAILED mask %#x)" % r["failed_mask"],
                      r["guest_page_table_pages_dirty_after_a_read_only_run"]))
        else:
            print("%-24s dirty log NOT available: %s" % (b, r.get("why")))
    if "p50" not in r:
        continue
    extra = ""
    if "budget_ns" in r:
        e = r["error_ns"]
        extra = "   budget %d ms: burst-budget error min %+.1f us, max %+.1f us; %d interruptions >5us (max %.1f us)" % (
            r["budget_ns"] // 1000000, e["min"] / 1000, e["max"] / 1000, r["interruptions_over_5us"],
            r["interruption_max_ns"] / 1000)
        if "cpu_share_ppm" in r:
            budgets.append(r)
    print("%-24s %7d %10d %10d %10d %10d %10d%s" % (b, r["n"], r["min"], r["p50"], r["p90"], r["p99"], r["max"], extra))
rv = {r["bench"]: r for r in recs if r.get("bench", "").startswith(("revoke_2m", "retype_2m"))}
if rv:
    print()
    print("destroying a VM of 64 GiB = 32 768 chunks of 2 MiB (p50 per chunk x 32 768):")
    for name, what in (("revoke_2m_4k", "Revoke, 4 KiB frames mapped in a live EPT"),
                       ("revoke_2m_4k_dead_ept", "Revoke, 4 KiB frames, EPT root deleted first"),
                       ("revoke_2m_large", "Revoke, one 2 MiB frame in a live EPT"),
                       ("retype_2m_4k", "issuing again as 512 x 4 KiB (kernel zeroes the chunk)"),
                       ("retype_2m_large", "issuing again as one 2 MiB frame (kernel zeroes the chunk)")):
        if name in rv:
            print("  %-24s %8.1f us per chunk   %7.2f s for 64 GiB   %s" % (
                name, rv[name]["p50"] / 1e3, rv[name]["p50"] * 32768 / 1e9, what))
byname = {r["bench"]: r for r in recs if "p50" in r}
if "dirtylog_1g_clean" in byname:
    print()
    print("dirty log, one read-and-clear pass over 1 GiB of guest memory in 4 KiB pages (%d kernel calls):" %
          byname["dirtylog_1g_clean"]["kernel_calls"])
    for name in ("dirtylog_1g_clean", "dirtylog_1g_1pct", "dirtylog_1g_100pct"):
        r = byname[name]
        print("  %-22s %7d dirty pages   p50 %9.1f us   p90 %9.1f us   (n=%d)   -> %6.1f ms per 64 GiB" % (
            name, r["dirty_pages"], r["p50"] / 1e3, r["p90"] / 1e3, r["n"], r["p50"] * 64 / 1e6))
    for name in ("dirty_guest_write_1pct", "dirty_guest_write_100pct"):
        if name in byname:
            print("  %-26s the guest writing the pages again after the clear: %d ns per page (p50)" % (
                name, byname[name]["p50"]))
if "ept_lazy_page_noad" in byname and "ept_lazy_page" in byname:
    a, b = byname["ept_lazy_page"], byname["ept_lazy_page_noad"]
    print()
    print("EPT accessed/dirty flags and the lazy-page cycle: with the flags p50 %d ns (p99 %d), without p50 %d ns (p99 %d): "
          "%+d ns (%+.1f%%)" % (a["p50"], a["p99"], b["p50"], b["p99"], a["p50"] - b["p50"],
                                100.0 * (a["p50"] - b["p50"]) / b["p50"]))
mit = next((r for r in recs if r.get("bench") == "vtx_mit_probe"), None)
if mit:
    print()
    print("entry mitigations (kernel-patches/vtx/0020, one core): CPU has L1D flush %s, MD_CLEAR %s%s" % (
        "yes" if mit["cpu_l1d_flush"] else "NO", "yes" if mit["cpu_md_clear"] else "NO",
        "" if mit["cpu_md_clear"] else " (VERW clears nothing here)"))
    none = byname.get("vmexit_cpuid_mit_none")
    for mode in ("none", "l1d", "verw", "both"):
        r = byname.get("vmexit_cpuid_mit_" + mode)
        if not r:
            print("  %-5s not run (the CPU lacks it)" % mode)
            continue
        print("  %-5s CPUID exit p50 %6d ns (p99 %6d), %+6d ns; %9d exits/s (%.1f%% of none)" % (
            mode, r["p50"], r["p99"], r["p50"] - none["p50"], r["exits_per_s"],
            100.0 * r["exits_per_s"] / none["exits_per_s"] if none["exits_per_s"] else 0))
clock = next((r for r in recs if r.get("bench") == "clock"), None)
if clock:
    print()
    if clock.get("hpet"):
        print("clock: TSC by the HPET %.3f MHz (+-%d ppm; one HPET read takes %.1f us), bootinfo %d MHz: bootinfo is "
              "%+d ppm off" % (clock["tsc_khz_by_hpet"] / 1000, clock["uncertainty_ppm"], clock["hpet_read_ns"] / 1000,
                               clock["tsc_mhz_bootinfo"], clock["bootinfo_vs_hpet_ppm"]))
    else:
        print("clock: no HPET (%s): the TSC frequency of bootinfo (%d MHz) is not cross-checked" % (
            clock.get("why"), clock["tsc_mhz_bootinfo"]))
if budgets:
    print()
    print("MCS budgets: what a spinning thread got (a short burst: more than 2 percent of the budget missing; late: off the CPU "
          "for more than 5/4 of period-budget)")
    print("  %-30s %-5s %7s %5s %12s %12s %6s %6s %6s %18s" % (
        "run", "thread", "refills", "n", "p50 ms", "p50 ms HPET", "short", "over", "late", "CPU share, %"))
    for r in budgets:
        print("  %-30s %-5s %7s %5d %12.4f %12.4f %6d %6d %6d %8.2f of %5.2f" % (
            r["bench"], r["thread"], "2+%d" % r["extra_refills"], r["n"], r["p50"] / 1e6, r["p50_by_hpet_ns"] / 1e6,
            r["bursts_short"], r["bursts_over_budget"], r["gaps_late"], r["cpu_share_ppm"] / 1e4,
            r["cpu_share_configured_ppm"] / 1e4))
for load, unit in (("biglock_cpuid", "exits"), ("biglock_eptmap", "pages"), ("biglock_mixed", None)):
    scal = [r for r in recs if r.get("bench") == load]
    if not scal:
        continue
    print()
    if unit is None:
        print("big kernel lock, mixed (%s), %d ms each: every core against its own load alone on core 0" % (
            scal[0]["loads"], scal[0]["duration_ms"]))
        for r in scal:
            print("  %2d core(s): %5.1f%% of linear   per core %s" % (r["cores"], r["permille_of_linear"] / 10, r["per_core"]))
        continue
    key = unit + "_per_s"
    base = scal[0][key]
    what = "CPUID exits" if unit == "exits" else "lazy pages (EPT violation -> Page_MapEPT -> VMEnter; Page_Unmap per %d pages)" % scal[0]["window_pages"]
    print("big kernel lock: %s on k cores at once (%d ms each)" % (what, scal[0]["duration_ms"]))
    for r in scal:
        k = r["cores"]
        print("  %2d core(s): %9d %s/s   %5.1f%% of linear   per core %s" % (
            k, r[key], unit, 100.0 * r[key] / (base * k) if base else 0, r["per_core"]))
need = {"env", "clock", "selfcheck", "selfcheck_unmap", "selfcheck_cr0", "selfcheck_k1", "selfcheck_k2", "vmexit_cpuid", "vmexit_vmcall", "ept_lazy_page",
        "ept_lazy_page_copy4k", "revoke_2m_4k", "revoke_2m_4k_dead_ept", "revoke_2m_large", "retype_2m_4k",
        "mcs_budget_10ms", "mcs_budget_200ms", "mcs_budget_10ms_refills", "mcs_budget_10ms_vcpu",
        "mcs_budget_10ms_vcpu_refills"}
if env.get("kernel_nodes", 1) > 1:
    need |= {"biglock_cpuid", "biglock_eptmap", "biglock_mixed"}
if env.get("kernel_vtx_deadline"):
    need.add("selfcheck_dl")
if env.get("kernel_vtx_mit_probe"):
    need |= {"vtx_mit_probe", "vmexit_cpuid_mit_none", "vmexit_cpuid_mit_verw"}
missing = sorted(need - names)
if not res.get("ok") or missing or not unmap_ok or not dirty_ok or not cr0_ok or not k1_ok or not k2_ok or not dd_ok:
    print("\nFAIL: %s%s%s%s%s%s%s%s" % (res.get("reason") or "", " missing records: %s" % missing if missing else "",
                                  "" if unmap_ok else " the guest keeps access to an unmapped frame (kernel-patches/svm/0008)",
                                  "" if dirty_ok else " dirty log checks failed",
                                  "" if cr0_ok else " the guest owns CR0.CD (kernel-patches/vtx/0007)",
                                  "" if k1_ok else " a K1 self-check failed (kernel-patches/vtx/0008-0012)",
                                  "" if k2_ok else " a failed VM entry broke something (kernel-patches/vtx/0016)",
                                  "" if dd_ok else " a VMEnter deadline self-check failed (kernel-patches/vtx/0013)"))
    sys.exit(1)
