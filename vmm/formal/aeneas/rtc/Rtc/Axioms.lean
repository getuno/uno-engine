-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Root of the Rtc library: `lake build Rtc` elaborates every proof and prints the axioms the
-- headline theorems rest on. Expected for each: [propext, Classical.choice, Quot.sound] or a subset.
import Rtc.Proofs

#print axioms uno_rtc.proofs.bcd_spec
#print axioms uno_rtc.proofs.days_in_month_spec
#print axioms uno_rtc.proofs.days_from_civil_spec
#print axioms uno_rtc.proofs.dfc_step
#print axioms uno_rtc.proofs.days_from_civil_steps_by_one
#print axioms uno_rtc.proofs.unix_seconds_spec
#print axioms uno_rtc.proofs.unix_seconds_range
#print axioms uno_rtc.proofs.Y2000_Y2100_val
