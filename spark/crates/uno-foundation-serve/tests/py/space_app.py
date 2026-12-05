# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Test app for tests/space_cell.rs: the Python SDK's spaces (`env.space`, `env.SPACE`, `SpaceError`).
# Built with `python3 -I tools/py/build.py crates/uno-foundation-serve/tests/py space_app <out.wasm>`.
import spark


def attempt(f):
    try:
        return {"ok": f()}
    except spark.SpaceError as e:
        return {"refused": e.code, "status": e.status}
    except spark.SparkError as e:
        return {"err": e.code}


def fetch(request, env):
    bank = env.space("bank:main")
    pay = {"from": "alice", "to": "bob", "amount": 3}
    out = {
        "mine": attempt(lambda: bank.query({"table": "accounts"})),
        "pay": attempt(lambda: bank.op("transfer", pay, id="py-1")),
        "again": attempt(lambda: bank.op("transfer", pay, id="py-1")),
        "head": attempt(lambda: env.SPACE.head("bank:main")),
        "overdraft": attempt(lambda: bank.op("transfer", {**pay, "amount": 999999}, id="py-2")),
        "outside": attempt(lambda: env.space("shop:main").query({"table": "x"})),
    }
    return spark.Response.json(out)
