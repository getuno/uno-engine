;; SPDX-FileCopyrightText: 2026 Uno
;; SPDX-License-Identifier: MIT
;; Test guest for the deploy check: a component whose second embedded core module has a wasm
;; `start` function that never returns. The component instantiates it, so creating an instance
;; of the component would never end either. The deploy check (crates/spark-deploy) must refuse
;; it like the plain module in start-loop.wat: a `start` section is refused in any core module,
;; at any depth. Never compiled.
(component
  (core module $quiet
    (memory (export "memory") 1)
    (func (export "f") (result i32) (i32.const 0)))
  (core module $spinner
    (func $spin
      (loop $again
        (br $again)))
    (start $spin))
  (core instance $a (instantiate $quiet))
  (core instance $b (instantiate $spinner)))
