-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Root of the UnoRing library: `lake build UnoRing` elaborates every proof and prints the axioms
-- the headline theorems rest on. Expected for each: [propext, Classical.choice, Quot.sound]
-- (Lean's standard three; a proof with `sorry` would show `sorryAx`).
import UnoRing.Proofs

#print axioms uno_ring.ring_gen_next_props
#print axioms uno_ring.ring_gen_run_no_repeat
#print axioms uno_ring.ring_live_spec
#print axioms uno_ring.ring_live_regive
#print axioms uno_ring.ring_board_offset_spec
#print axioms uno_ring.ring_board_words_disjoint
#print axioms uno_ring.header_check_total
#print axioms uno_ring.ring_owner_spec
#print axioms uno_ring.blk_verdict_spec
#print axioms uno_ring.blk_check_spec
#print axioms uno_ring.blk_next_spec
#print axioms uno_ring.blk_req_offset_spec
#print axioms uno_ring.blk_resp_offset_spec
#print axioms uno_ring.blk_resp_room_spec
#print axioms uno_ring.blk_take_spec
#print axioms uno_ring.blk_quiesced_spec
#print axioms uno_ring.blk_io_spec
#print axioms uno_ring.net_queued_spec
#print axioms uno_ring.net_room_spec
#print axioms uno_ring.net_entry_offset_spec
