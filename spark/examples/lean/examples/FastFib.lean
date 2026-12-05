-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: MIT
/-! Fibonacci: the textbook definition is the specification; `fastFib` is what runs.
    The theorem says they agree for every `n`, so the fast one is correct by proof, not by tests. -/

/-- The specification: exponential time, obviously right. -/
def fib : Nat → Nat
  | 0 => 0
  | 1 => 1
  | n + 2 => fib n + fib (n + 1)

/-- One pass: `fibPair n = (fib n, fib (n + 1))`. -/
def fibPair : Nat → Nat × Nat
  | 0 => (0, 1)
  | n + 1 => let p := fibPair n; (p.2, p.1 + p.2)

/-- Linear time. -/
def fastFib (n : Nat) : Nat := (fibPair n).1

theorem fibPair_eq (n : Nat) : fibPair n = (fib n, fib (n + 1)) := by
  induction n with
  | zero => rfl
  | succ n ih => simp [fibPair, ih, fib]

/-- The fast version computes exactly the specification, for every n. -/
theorem fastFib_eq_fib (n : Nat) : fastFib n = fib n := by
  simp [fastFib, fibPair_eq]

def main : IO Unit := do
  for n in [10, 50, 100, 300] do
    IO.println s!"fib {n} = {fastFib n}"
