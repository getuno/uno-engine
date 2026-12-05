-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: MIT
/-! Insertion sort with two theorems: the result is sorted, and it is a permutation of the input.
    Send numbers in the request body (e.g. `5 3 9 1`); the program sorts them. -/

def insertSorted (x : Nat) : List Nat → List Nat
  | [] => [x]
  | y :: ys => if x ≤ y then x :: y :: ys else y :: insertSorted x ys

def isort : List Nat → List Nat
  | [] => []
  | x :: xs => insertSorted x (isort xs)

theorem insert_perm (x : Nat) (l : List Nat) : (insertSorted x l).Perm (x :: l) := by
  induction l with
  | nil => simp [insertSorted]
  | cons y ys ih =>
    unfold insertSorted
    split
    · exact List.Perm.refl _
    · exact (List.Perm.cons y ih).trans (List.Perm.swap x y ys)

/-- Nothing is lost or added. -/
theorem isort_perm (l : List Nat) : (isort l).Perm l := by
  induction l with
  | nil => simp [isort]
  | cons x xs ih => exact (insert_perm x (isort xs)).trans (List.Perm.cons x ih)

theorem insert_sorted (x : Nat) (l : List Nat) (h : l.Pairwise (· ≤ ·)) :
    (insertSorted x l).Pairwise (· ≤ ·) := by
  induction l with
  | nil => simp [insertSorted]
  | cons y ys ih =>
    unfold insertSorted
    rw [List.pairwise_cons] at h
    split
    · next hxy =>
      refine List.Pairwise.cons ?_ (List.Pairwise.cons h.1 h.2)
      intro z hz
      cases List.mem_cons.mp hz with
      | inl e => omega
      | inr m => exact Nat.le_trans hxy (h.1 z m)
    · next hxy =>
      refine List.Pairwise.cons ?_ (ih h.2)
      intro z hz
      cases List.mem_cons.mp ((insert_perm x ys).mem_iff.mp hz) with
      | inl e => omega
      | inr m => exact h.1 z m

/-- The result is in order. -/
theorem isort_sorted (l : List Nat) : (isort l).Pairwise (· ≤ ·) := by
  induction l with
  | nil => simp [isort]
  | cons x xs ih => exact insert_sorted x (isort xs) ih

/-- Numbers in the text, in order: every run of digits. -/
def numbers (s : String) : List Nat :=
  let (acc, cur) := s.toList.foldl (fun (acc, cur) c =>
    if c.isDigit then (acc, cur ++ [c])
    else if cur.isEmpty then (acc, cur) else (acc ++ [String.ofList cur], [])) ([], [])
  let words := if cur.isEmpty then acc else acc ++ [String.ofList cur]
  words.filterMap String.toNat?

def main : IO Unit := do
  let input ← (← IO.getStdin).readToEnd
  let nums := numbers input
  let nums := if nums.isEmpty then [31, 4, 15, 9, 26, 5, 35, 8] else nums
  IO.println s!"input:  {nums}"
  IO.println s!"sorted: {isort nums}"
