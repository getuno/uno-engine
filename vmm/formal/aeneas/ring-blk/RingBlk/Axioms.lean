-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Root of the RingBlk library. Book.lean = the hand-written model (the specification); Refine.lean =
-- the proofs over the code Aeneas extracted from manager/ring-blk/src/lib.rs (UnoRingBlk/Funs.lean).
-- Expected for each: [propext, Classical.choice, Quot.sound] or a subset, never sorryAx.
import RingBlk.Refine

-- the model (Book.lean)
#print axioms RingBlk.reachable_inv
#print axioms RingBlk.inflight_count
#print axioms RingBlk.popped_tag_unused
#print axioms RingBlk.answered_eq_served
#print axioms RingBlk.counters_le
#print axioms RingBlk.resp_tail_moved
#print axioms RingBlk.oldest_not_out_of_order
#print axioms RingBlk.out_of_order_means_older
#print axioms RingBlk.resp_no_overwrite
-- the extracted code (Refine.lean): each function is a step of the model, if the call returns
#print axioms RingBlk.Ret.loop_inv
#print axioms RingBlk.older_in_flight_eq
#print axioms RingBlk.take_refines
#print axioms RingBlk.complete_refines
#print axioms RingBlk.deliver_refines
#print axioms RingBlk.deliver_count
#print axioms RingBlk.attach_good
#print axioms RingBlk.take_good
#print axioms RingBlk.complete_good
#print axioms RingBlk.deliver_good
-- the properties on the fields of the real `Server`
#print axioms RingBlk.Good.served_eq
#print axioms RingBlk.Good.in_use
#print axioms RingBlk.Good.answered_eq_served
#print axioms RingBlk.Good.free_tag
#print axioms RingBlk.Good.free_nodup
#print axioms RingBlk.Good.counters_le
#print axioms RingBlk.Good.resp_tail
