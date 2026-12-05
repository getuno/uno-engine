# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Shared helpers for the Linux-host scripts (source this file; it is not executable on its own).
# Host selection is by `uname`: Darwin keeps the macOS paths, Linux uses the helpers below.
UNO_HOST_OS=${UNO_HOST_OS:-$(uname -s)}
# Where the Linux stand keeps its tools (QEMU, rustup, uv, Microkit SDK). Override with UNO_OPT.
UNO_OPT=${UNO_OPT:-$HOME/opt}

# sha256_check <hash> <file>   (shasum on macOS, sha256sum on Linux)
sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then echo "$1  $2" | sha256sum -c --status
  else echo "$1  $2" | shasum -a 256 -c --status; fi
}

# nice build wrapper: the Linux stand is a shared server, never more than -j10
uno_jobs() { j=${JOBS:-4}; [ "$j" -gt 10 ] && j=10; echo "$j"; }
