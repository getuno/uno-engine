# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
from wit_world import exports
from wit_world.imports import evil


class IncomingHandler(exports.IncomingHandler):
    def handle(self, request, response_out):
        evil.poke()
