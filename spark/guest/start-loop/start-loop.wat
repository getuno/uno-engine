;; SPDX-FileCopyrightText: 2026 Uno
;; SPDX-License-Identifier: MIT
;; Test guest: a module whose start-up never ends. Its wasm `start` function loops forever, so
;; creating an instance never returns and the handler never runs. Deploy accepts it (it has
;; everything a Spark module needs); the first call must be stopped by the start-up allowance
;; (spark_proto::START_ALLOWANCE_US), not by the tariff's CPU limit and not left hanging.
;; Used by `spark-gw selftest` (make s1-test, sim-test) and `sel4check`.
(module
  (memory (export "memory") 1)
  (func $spin
    (loop $again
      (br $again)))
  (func (export "spark_handle") (result i32)
    (i32.const 0))
  (start $spin))
