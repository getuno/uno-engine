-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: MIT
def fib : Nat → Nat
  | 0 => 0
  | 1 => 1
  | n + 2 => fib n + fib (n + 1)

theorem fib_ten : fib 10 = 55 := by decide

def main : IO Unit := do
  IO.println s!"Hello from Lean on WASI! fib 30 = {fib 30}"
  IO.println s!"2^100 = {2^100}"
