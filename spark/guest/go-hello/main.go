// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Spark example in Go: the standard library over WASI plus github.com/getuno/uno-engine/spark/sdk/go/spark for KV and fetch.
// Same body commands and the same JSON report as guest/c-hello (see there); checked by
// `spark-gw langs`.
//
// Build: GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o go-hello.wasm .
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/getuno/uno-engine/spark/sdk/go/spark"
)

func init() { spark.Handle(handle) }

// A reactor (-buildmode=c-shared) never runs main.
func main() {}

func arg(body, name string) (string, bool) {
	for _, l := range strings.Split(body, "\n") {
		k, v, _ := strings.Cut(l, " ")
		if k == name {
			return v, true
		}
	}
	return "", false
}

func errText(err error) any {
	if err == nil {
		return nil
	}
	return err.Error()
}

func handle(req *spark.Request) *spark.Response {
	body := string(req.Body)
	if _, ok := arg(body, "ping"); ok {
		return spark.Text(200, "pong")
	}
	if v, ok := arg(body, "exit_before"); ok {
		code, _ := strconv.Atoi(v)
		os.Exit(code)
	}
	fmt.Println("hello from go")
	fmt.Fprintln(os.Stderr, "stderr line from go")

	r := map[string]any{"lang": "go"}
	if g, ok := os.LookupEnv("GREETING"); ok {
		r["greeting"] = g
	} else {
		r["greeting"] = nil
	}
	keys := []string{}
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		keys = append(keys, k)
	}
	r["env_keys"] = keys
	if n, err := spark.KV("default").Incr("hits", 1); err == nil {
		r["hits"] = n
	} else {
		r["kv_error"] = err.Error()
	}
	if url, ok := arg(body, "fetch"); ok {
		if resp, err := spark.Fetch("GET", url, nil, nil); err == nil {
			r["fetch_status"] = resp.Status
			r["fetch_body"] = string(resp.Body)
		} else {
			r["fetch_status"] = err.Error()
		}
	}

	m0 := time.Now()
	r["realtime_ms"] = time.Now().UnixMilli()
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err == nil {
		r["random"] = hex.EncodeToString(rnd)
	}
	if b, err := os.ReadFile("/data/hello.txt"); err == nil {
		r["file"] = string(b)
	} else {
		r["file_error"] = err.Error()
	}
	dir := []string{}
	if ents, err := os.ReadDir("/data"); err == nil {
		for _, e := range ents {
			dir = append(dir, e.Name())
		}
	}
	sort.Strings(dir)
	r["dir"] = dir
	r["write_error"] = errText(os.WriteFile("/data/new.txt", []byte("x"), 0o644))
	_, err := os.ReadFile("/../etc/passwd")
	r["escape_error"] = errText(err)
	if v, ok := arg(body, "sleep_ms"); ok {
		ms, _ := strconv.Atoi(v)
		t0 := time.Now()
		time.Sleep(time.Duration(ms) * time.Millisecond)
		r["slept_ms"] = time.Since(t0).Milliseconds()
	}
	r["monotonic_ok"] = !time.Now().Before(m0)

	resp := spark.JSON(200, r)
	if v, ok := arg(body, "exit_after"); ok {
		code, _ := strconv.Atoi(v)
		resp.Send()
		os.Exit(code)
	}
	return resp
}
