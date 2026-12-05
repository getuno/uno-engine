-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: MIT
/-! Primes, with facts the kernel checks by computation (`decide`): the build fails if any is false. -/

def isPrime (n : Nat) : Bool :=
  n ≥ 2 && (List.range' 2 (n - 2)).all (fun d => d * d > n || n % d != 0)

def primesBelow (n : Nat) : List Nat := (List.range n).filter isPrime

theorem twentyfive_primes_below_100 : (primesBelow 100).length = 25 := by decide
theorem ninety_seven_is_prime : isPrime 97 = true := by decide
theorem ninety_one_is_not : isPrime 91 = false := by decide   -- 91 = 7 * 13
/-- Goldbach's conjecture, checked for every even number from 4 to 100. -/
theorem goldbach_to_100 :
    ∀ n ∈ List.range' 4 49 2, ∃ p ∈ primesBelow n, isPrime (n - p) = true := by decide

def main : IO Unit := do
  let ps := primesBelow 200
  IO.println s!"{ps.length} primes below 200: {ps}"
  -- Goldbach splits up to 200 reuse the list above: one pass of `primesBelow`, so a cold call stays well
  -- inside the demo's 50 ms CPU limit (the theorems above are checked at build time, not here).
  for n in [28, 100, 200] do
    match ps.find? (fun p => p < n && isPrime (n - p)) with
    | some p => IO.println s!"{n} = {p} + {n - p}"
    | none => IO.println s!"{n}: no pair found"
