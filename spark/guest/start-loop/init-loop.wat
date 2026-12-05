;; SPDX-FileCopyrightText: 2026 Uno
;; SPDX-License-Identifier: MIT
;; Test guest: a WASI reactor whose `_initialize` never returns. `_initialize` is called by the
;; runtime after the instance exists, so it is guest code: billed, and stopped by the tariff's
;; CPU limit (Free: 10 ms), not by the start-up allowance. The deploy check accepts the module.
;; Used by `spark-gw selftest` (make s1-test, sim-test) and `sel4check`.
(module
  (memory (export "memory") 1)
  (func (export "_initialize")
    (loop $again
      (br $again)))
  (func (export "spark_handle") (result i32)
    (i32.const 0)))
