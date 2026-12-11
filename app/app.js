// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Your app. `make up` builds this file into a WebAssembly cell and runs it on the
// Uno engine: seL4 in QEMU, on this machine. Edit it, then `make reload` deploys the
// new version into the running engine and calls it again.
//
// The API is the web's: `fetch(request)` gets a Request and returns a Response.

export default {
  async fetch(request) {
    const path = new URL(request.url).pathname;
    return new Response(`Hello from your app on seL4! You asked for ${path}\n`, {
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  },
};
