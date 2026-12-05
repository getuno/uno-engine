# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# fuzz every fetch core target for $1 s, in parallel; corpora and crashes under ~/.cache/spark-fetch-fuzz
cd "$(dirname "$0")"
F=$HOME/.cache/spark-fetch-fuzz
T="http_resp dns_answer site_answer proxy_answer secrets_prepare relay body_scan fetch_big"
for t in $T; do
  mkdir -p $F/corpus/$t $F/artifacts/$t
  cp -n corpus/$t/* $F/corpus/$t/ 2>/dev/null
  CARGO_TARGET_DIR=$HOME/.cache/spark-fetch-fuzz-target nice -n 15 $HOME/.cargo/bin/cargo +nightly fuzz run -O $t $F/corpus/$t -- -max_total_time=$1 -rss_limit_mb=4096 -timeout=30 -artifact_prefix=$F/artifacts/$t/ > $F/$t.log 2>&1 &
done
wait
for t in $T; do echo "== $t: $(grep -E '^#[0-9]+.*DONE' $F/$t.log | tail -1) crashes: $(ls $F/artifacts/$t | wc -l)"; done
