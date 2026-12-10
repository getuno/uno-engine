// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Property-based tests for Border B5 (`fetch/core/src/secrets.rs`):
//!   - `host_allowed`: case-insensitivity, single trailing dot, empty-label rejection,
//!     wildcard vs apex/suffix tricks, exact-host isolation.
//!   - `BodyScan`: split-invariance against `Secrets::substitute` under arbitrary chunk
//!     boundaries (including 0-byte chunks, 1-byte chunks, cuts inside `__UNO_SECRET_`,
//!     inside the secret name, inside `_<nonce>__`, and across adjacent/nested prefixes);
//!     foreign-host placeholder always denied under any split; reserved/exit names always
//!     `NotFound`; foreign-nonce placeholders passed through unchanged.
//!   - `prepare` / `prepare_head` / `prepare_system`: origin (scheme/host/port) preservation
//!     after substitution, hop-by-hop stripping, host-placeholder and non-HTTP scheme refusal,
//!     `prepare_head + BodyScan` equivalence to `prepare`, and `prepare_system` header-only
//!     isolation for `__UNO_AI` / `__UNO_MACHINES`.
//!
//! Each property is written in a direct precondition -> call -> invariant style so it can be
//! lifted 1:1 into bounded Kani harnesses once Kani runs on a larger build host.

use proptest::prelude::*;
use spark_fetch_core::secrets::{
    host_allowed, host_has_placeholder, nonce_hex, prepare, prepare_head, prepare_system, BodyScan,
    Secret, Secrets, Seg, NONCE_LEN,
};
use spark_proto::{ErrCode, ReqHead};
use url::Url;

const NONCE_BYTES: [u8; NONCE_LEN] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];
const OTHER_NONCE_BYTES: [u8; NONCE_LEN] = [
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];

fn test_nonce() -> String {
    nonce_hex(&NONCE_BYTES)
}

fn other_nonce() -> String {
    nonce_hex(&OTHER_NONCE_BYTES)
}

/// Strategy for a valid DNS label (1..=10 ASCII lowercase letters/digits).
fn arb_label() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(b"abcdefghijklmnopqrstuvwxyz0123456789".to_vec()),
        1..=10,
    )
    .prop_map(|v| String::from_utf8(v).unwrap())
}

/// Strategy for a valid multi-label DNS host (`a.b` or `a.b.c`) with an alphabetic TLD
/// so WHATWG `url::Url` parses it as a domain rather than an IPv4 literal.
fn arb_domain() -> impl Strategy<Value = String> {
    let tld = prop::collection::vec(
        prop::sample::select(b"abcdefghijklmnopqrstuvwxyz".to_vec()),
        2..=6,
    )
    .prop_map(|v| String::from_utf8(v).unwrap());
    (prop::collection::vec(arb_label(), 1..=2), tld).prop_map(|(mut parts, tld)| {
        parts.push(tld);
        parts.join(".")
    })
}

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Strategy for a valid secret name (`[A-Z0-9_]{1,16}` that does NOT start with `__UNO_`).
fn arb_app_secret_name() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_".to_vec()),
        1..=16,
    )
    .prop_map(|v| String::from_utf8(v).unwrap())
    .prop_filter("must not start with reserved prefix", |s| !s.starts_with("__UNO_"))
}

/// Strategy for a secret value (UTF-8 printable bytes, including URL-tricky chars `@`, `/`, `:`, `?`, `#`).
fn arb_secret_value() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        prop::sample::select(
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/@?#&=%".to_vec(),
        ),
        1..=24,
    )
}

/// Helper: run `BodyScan` over `body` split at sorted/unsorted `cut_points` (plus optional empty chunks).
fn run_body_scan_split(
    secrets: &Secrets,
    host: &str,
    nonce: &str,
    body: &[u8],
    cut_points: &[usize],
    insert_empty_chunks: bool,
) -> Result<(Vec<u8>, usize), ErrCode> {
    let mut cuts: Vec<usize> = cut_points.iter().map(|&c| c % (body.len() + 1)).collect();
    cuts.sort_unstable();
    cuts.push(body.len());

    let mut pieces: Vec<&[u8]> = Vec::with_capacity(cuts.len() * 2);
    let mut prev = 0;
    for &end in &cuts {
        if insert_empty_chunks {
            pieces.push(&[]);
        }
        pieces.push(&body[prev..end]);
        prev = end;
    }
    if insert_empty_chunks {
        pieces.push(&[]);
    }

    let mut scan = BodyScan::new(host, nonce);
    let mut out = Vec::new();
    let mut used = 0usize;
    let total = pieces.len();
    for (idx, piece) in pieces.into_iter().enumerate() {
        let last = idx + 1 == total;
        scan.step(secrets, piece, last, &mut |seg| match seg {
            Seg::Text(t) => out.extend_from_slice(t),
            Seg::Secret(_, s) => {
                out.extend_from_slice(&s.value);
                used += 1;
            }
        })?;
    }
    Ok((out, used))
}

/// Build a corpus of realistic + adversarial body tokens to assemble into arbitrary bodies.
fn arb_body_tokens(nonce: String, alt_nonce: String) -> impl Strategy<Value = Vec<u8>> {
    let ok_ph = Secrets::placeholder("ALLOWED_KEY", &nonce).into_bytes();
    let ok64_name = "K".repeat(64);
    let ok64_ph = Secrets::placeholder(&ok64_name, &nonce).into_bytes();
    let too_long_name = "L".repeat(65);
    let too_long_ph = Secrets::placeholder(&too_long_name, &nonce).into_bytes();
    let foreign_ph = Secrets::placeholder("FOREIGN_KEY", &nonce).into_bytes();
    let missing_ph = Secrets::placeholder("NO_SUCH_KEY", &nonce).into_bytes();
    let sys_ai_ph = Secrets::placeholder("__UNO_AI", &nonce).into_bytes();
    let exit_ph = Secrets::placeholder("__UNO_EXIT_DE", &nonce).into_bytes();
    let other_nonce_ph = Secrets::placeholder("FOREIGN_KEY", &alt_nonce).into_bytes();
    let tail_only = format!("_{nonce}__").into_bytes();
    let nested_bad_then_ok = format!("__UNO_SECRET_BAD!{ok_ph_s}", ok_ph_s = Secrets::placeholder("ALLOWED_KEY", &nonce)).into_bytes();
    let nested_prefix_then_foreign = format!("__UNO_SECRET_{}", Secrets::placeholder("FOREIGN_KEY", &nonce)).into_bytes();

    let token_pool = vec![
        b"hello ".to_vec(),
        b"_".to_vec(),
        b"__".to_vec(),
        b"__UNO_".to_vec(),
        b"__UNO_SECRET_".to_vec(),
        b"__UNO_SECRET_A".to_vec(),
        b"__UNO_SECRET_!bad_".to_vec(),
        tail_only,
        ok_ph,
        ok64_ph,
        too_long_ph,
        foreign_ph,
        missing_ph,
        sys_ai_ph,
        exit_ph,
        other_nonce_ph,
        nested_bad_then_ok,
        nested_prefix_then_foreign,
    ];

    prop::collection::vec(
        prop_oneof![
            3 => prop::sample::select(token_pool),
            1 => prop::collection::vec(any::<u8>(), 0..=8),
        ],
        0..=12,
    )
    .prop_map(|parts| parts.into_iter().flatten().collect())
}

fn fixture_secrets(allowed_host: &str, foreign_host: &str) -> Secrets {
    let mut s = Secrets::default();
    s.insert(
        "ALLOWED_KEY",
        Secret {
            value: b"val-allowed-123".to_vec(),
            hosts: vec![allowed_host.to_string()],
            readable: false,
        },
    )
    .unwrap();
    let name64 = "K".repeat(64);
    s.insert(
        &name64,
        Secret {
            value: b"val-64-boundary".to_vec(),
            hosts: vec![allowed_host.to_string()],
            readable: false,
        },
    )
    .unwrap();
    s.insert(
        "FOREIGN_KEY",
        Secret {
            value: b"TOP-SECRET-FOREIGN".to_vec(),
            hosts: vec![foreign_host.to_string()],
            readable: false,
        },
    )
    .unwrap();
    s.insert(
        "__UNO_AI",
        Secret {
            value: b"SYS-AI-SECRET".to_vec(),
            hosts: vec![allowed_host.to_string()],
            readable: false,
        },
    )
    .unwrap();
    s.insert(
        "__UNO_MACHINES",
        Secret {
            value: b"SYS-MACHINES-SECRET".to_vec(),
            hosts: vec![allowed_host.to_string()],
            readable: false,
        },
    )
    .unwrap();
    s.insert(
        "__UNO_EXIT_DE",
        Secret {
            value: b"198.51.100.1:8080 Basic dXNlcjpwYXNz".to_vec(),
            hosts: vec![allowed_host.to_string()],
            readable: false,
        },
    )
    .unwrap();
    s
}

// ---------------------------------------------------------------------------
// 1. host_allowed properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(512))]

    /// Case-insensitivity and single trailing dot invariance on valid hosts.
    #[test]
    fn prop_host_allowed_case_and_single_trailing_dot(
        base in arb_domain(),
        sub in arb_label(),
        wildcard in any::<bool>(),
        pat_dot in any::<bool>(),
        pat_upper in any::<bool>(),
        query_sub in any::<bool>(),
    ) {
        let mut pat = if wildcard { format!("*.{base}") } else { base.clone() };
        if pat_dot { pat.push('.'); }
        if pat_upper { pat = pat.to_ascii_uppercase(); }

        let host = if query_sub { format!("{sub}.{base}") } else { base.clone() };
        let pats = vec![pat];

        let r_base = host_allowed(&pats, &host);
        prop_assert_eq!(r_base, host_allowed(&pats, &host.to_ascii_uppercase()));
        prop_assert_eq!(r_base, host_allowed(&pats, &format!("{host}.")));
        prop_assert_eq!(r_base, host_allowed(&pats, &format!("{}.", host.to_ascii_uppercase())));
    }

    /// Empty host, leading dot, consecutive dots, or double trailing dot are ALWAYS rejected,
    /// even against wildcard patterns (regression guard for `.w.test` matching `*.w.test`).
    #[test]
    fn prop_host_allowed_rejects_empty_labels(
        base in arb_domain(),
        sub in arb_label(),
    ) {
        let pats = vec![
            format!("*.{base}"),
            base.clone(),
            "*.".to_string(),
            "*".to_string(),
            format!("*.{sub}.{base}"),
        ];
        let bad_hosts = [
            "".to_string(),
            ".".to_string(),
            "..".to_string(),
            format!(".{base}"),
            format!("{base}.."),
            format!("{sub}..{base}"),
            format!(".{sub}.{base}"),
            format!("{sub}.{base}.."),
        ];
        for h in &bad_hosts {
            prop_assert!(!host_allowed(&pats, h), "empty-label host `{h}` must be rejected");
        }
    }

    /// Wildcard `*.<base>` allows `<sublabel>.<base>` (and multi-level subdomains),
    /// but NEVER matches `<base>` (apex) or `<prefix><base>` (missing dot separator).
    #[test]
    fn prop_host_allowed_wildcard_boundary(
        base in arb_domain(),
        sub1 in arb_label(),
        sub2 in arb_label(),
    ) {
        let pats = vec![format!("*.{base}")];
        let glued = format!("{sub1}{base}");
        let one_sub = format!("{sub1}.{base}");
        let two_sub = format!("{sub1}.{sub2}.{base}");
        prop_assert!(!host_allowed(&pats, &base), "wildcard must not match apex `{base}`");
        prop_assert!(!host_allowed(&pats, &glued), "wildcard must not match concatenated suffix");
        prop_assert!(host_allowed(&pats, &one_sub));
        prop_assert!(host_allowed(&pats, &two_sub));
    }

    /// Exact pattern `<base>` matches `<base>` only, never subdomains or unrelated hosts.
    #[test]
    fn prop_host_allowed_exact_boundary(
        base in arb_domain(),
        sub in arb_label(),
        other in arb_domain(),
    ) {
        let pats = vec![base.clone()];
        let sub_host = format!("{sub}.{base}");
        prop_assert!(host_allowed(&pats, &base));
        prop_assert!(!host_allowed(&pats, &sub_host));
        if other != base {
            prop_assert!(!host_allowed(&pats, &other));
        }
        prop_assert!(!host_allowed(&[], &base));
    }
}

// ---------------------------------------------------------------------------
// 2. BodyScan split-invariance & security properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(512))]

    /// Core split-invariance property: for ANY body (mix of text, partial prefixes, valid/64-char/
    /// 65-char/foreign/missing/reserved/wrong-nonce/nested placeholders) and ANY chunk split
    /// (including empty chunks), `BodyScan` produces the EXACT same Result (bytes + count, or
    /// same ErrCode) as `Secrets::substitute` on the whole body.
    #[test]
    fn prop_body_scan_split_invariance_matches_substitute(
        body in arb_body_tokens(test_nonce(), other_nonce()),
        cuts in prop::collection::vec(any::<usize>(), 0..=24),
        insert_empty in any::<bool>(),
    ) {
        let nonce = test_nonce();
        let secrets = fixture_secrets("allowed.test", "foreign.test");

        let whole = secrets.substitute(&body, "allowed.test", &nonce);
        let streamed = run_body_scan_split(&secrets, "allowed.test", &nonce, &body, &cuts, insert_empty);
        prop_assert_eq!(&streamed, &whole);

        // Also check 1-byte-at-a-time split on short bodies (<= 256 bytes) to exercise every cut offset.
        if body.len() <= 256 {
            let single_byte_cuts: Vec<usize> = (0..=body.len()).collect();
            let by_one = run_body_scan_split(&secrets, "allowed.test", &nonce, &body, &single_byte_cuts, false);
            prop_assert_eq!(by_one, whole);
        }
    }

    /// Main Border B5 security property: embedding a foreign-host secret placeholder anywhere in a
    /// body ALWAYS causes `BodyScan` to refuse (never `Ok`, never emits the foreign secret) under
    /// ANY chunk split — including splits directly inside `__UNO_SECRET_`, inside the name, and
    /// inside `_<nonce>__`.
    #[test]
    fn prop_body_scan_foreign_host_always_caught_under_any_split(
        prefix in prop::collection::vec(
            prop_oneof![
                2 => prop::sample::select(b"abcxyz0123456789 _-".to_vec()),
                1 => any::<u8>(),
            ],
            0..=48,
        ),
        suffix in prop::collection::vec(
            prop_oneof![
                2 => prop::sample::select(b"abcxyz0123456789 _-".to_vec()),
                1 => any::<u8>(),
            ],
            0..=48,
        ),
        allowed_host in arb_domain(),
        target_host in arb_domain(),
        secret_name in arb_app_secret_name(),
        secret_val in arb_secret_value(),
        cuts in prop::collection::vec(any::<usize>(), 0..=20),
        cut_inside_ph in 0usize..128,
        insert_empty in any::<bool>(),
    ) {
        prop_assume!(allowed_host != target_host);
        let nonce = test_nonce();

        let mut secrets = Secrets::default();
        secrets
            .insert(
                &secret_name,
                Secret { value: secret_val.clone(), hosts: vec![allowed_host], readable: false },
            )
            .unwrap();

        // Guard prefix so random bytes do not accidentally create an earlier valid placeholder
        // that triggers `NotFound` before our target placeholder (we want `Denied` specifically).
        let ph = Secrets::placeholder(&secret_name, &nonce).into_bytes();
        let mut body = Vec::with_capacity(prefix.len() + ph.len() + suffix.len());
        // Avoid accidental `__UNO_SECRET_` in prefix/suffix.
        let clean_prefix: Vec<u8> = prefix.into_iter().filter(|&b| b != b'_').collect();
        body.extend_from_slice(&clean_prefix);
        let ph_start = body.len();
        body.extend_from_slice(&ph);
        body.extend_from_slice(&suffix);

        // Force at least one cut directly inside the placeholder itself.
        let mut all_cuts = cuts;
        all_cuts.push(ph_start + (cut_inside_ph % (ph.len() + 1)));

        let res = run_body_scan_split(&secrets, &target_host, &nonce, &body, &all_cuts, insert_empty);
        prop_assert_eq!(res, Err(ErrCode::Denied), "foreign-host placeholder must be Denied under arbitrary split");

        // Also verify 1-byte-at-a-time split catches it as Denied.
        let by_one_cuts: Vec<usize> = (0..=body.len()).collect();
        let res_one = run_body_scan_split(&secrets, &target_host, &nonce, &body, &by_one_cuts, false);
        prop_assert_eq!(res_one, Err(ErrCode::Denied));
    }

    /// Reserved system secret placeholders (`__UNO_AI`, `__UNO_MACHINES`, `__UNO_EXIT_*`)
    /// in an app body MUST ALWAYS fail with `ErrCode::NotFound` under any split, even when
    /// the key is present in `Secrets` for the exact target host.
    #[test]
    fn prop_body_scan_reserved_names_always_not_found(
        prefix in prop::collection::vec(prop::sample::select(b"abcdef012345 ".to_vec()), 0..=24),
        suffix in prop::collection::vec(prop::sample::select(b"abcdef012345 ".to_vec()), 0..=24),
        which in 0usize..3,
        cuts in prop::collection::vec(any::<usize>(), 0..=16),
    ) {
        let nonce = test_nonce();
        let secrets = fixture_secrets("allowed.test", "foreign.test");
        let name = ["__UNO_AI", "__UNO_MACHINES", "__UNO_EXIT_DE"][which];
        let ph = Secrets::placeholder(name, &nonce).into_bytes();

        let mut body = prefix;
        body.extend_from_slice(&ph);
        body.extend_from_slice(&suffix);

        let res = run_body_scan_split(&secrets, "allowed.test", &nonce, &body, &cuts, true);
        prop_assert_eq!(res, Err(ErrCode::NotFound));
    }

    /// A placeholder carrying a DIFFERENT call's nonce passes through unchanged as plain text
    /// under any split (never substituted and never denied).
    #[test]
    fn prop_body_scan_other_nonce_passes_through_unchanged(
        prefix in prop::collection::vec(prop::sample::select(b"abcdef012345 ".to_vec()), 0..=24),
        suffix in prop::collection::vec(prop::sample::select(b"abcdef012345 ".to_vec()), 0..=24),
        cuts in prop::collection::vec(any::<usize>(), 0..=16),
    ) {
        let nonce = test_nonce();
        let alt = other_nonce();
        let secrets = fixture_secrets("allowed.test", "foreign.test");

        let mut body = prefix;
        body.extend_from_slice(Secrets::placeholder("FOREIGN_KEY", &alt).as_bytes());
        body.extend_from_slice(&suffix);

        let res = run_body_scan_split(&secrets, "allowed.test", &nonce, &body, &cuts, true);
        prop_assert_eq!(res, Ok((body, 0)));
    }
}

// ---------------------------------------------------------------------------
// 3. prepare / prepare_head / prepare_system properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(256))]

    /// `prepare`:
    ///  1. Whenever it returns `Ok(p)`, the substituted URL still parses to the EXACT same
    ///     `(scheme, host_str, port_or_known_default)` — secret values containing `@`, `:`, `/`,
    ///     `?`, `#` can NEVER hijack the destination origin.
    ///  2. Hop-by-hop headers are stripped.
    ///  3. Any foreign-host placeholder in URL, non-hop-by-hop header, or body is refused.
    #[test]
    fn prop_prepare_preserves_origin_and_strips_hop_by_hop(
        host in arb_domain(),
        scheme_https in any::<bool>(),
        secret_val in arb_secret_value(),
        in_userinfo in any::<bool>(),
        in_path in any::<bool>(),
        in_header in any::<bool>(),
        in_body in any::<bool>(),
    ) {
        let nonce = test_nonce();
        let mut secrets = Secrets::default();
        secrets
            .insert(
                "TOK",
                Secret { value: secret_val, hosts: vec![host.clone()], readable: false },
            )
            .unwrap();

        let ph = Secrets::placeholder("TOK", &nonce);
        let scheme = if scheme_https { "https" } else { "http" };
        let url = match (in_userinfo, in_path) {
            (true, _) => format!("{scheme}://{ph}@{host}/p"),
            (false, true) => format!("{scheme}://{host}/api/{ph}?q=1"),
            (false, false) => format!("{scheme}://{host}/plain"),
        };

        let mut headers = vec![
            ("Connection".to_string(), "keep-alive".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Host".to_string(), "spoof.test".to_string()),
        ];
        if in_header {
            headers.push(("Authorization".to_string(), format!("Bearer {ph}")));
        }
        let body = if in_body { format!("b={ph}").into_bytes() } else { b"plain".to_vec() };

        let head = ReqHead { method: "POST".to_string(), url: url.clone(), headers };
        let orig = Url::parse(&url).unwrap();
        let res = prepare(&secrets, &nonce, &head, &body, 4096);

        if let Ok(p) = res {
            let after = Url::parse(&p.head.url).expect("prepared URL must parse");
            prop_assert_eq!(after.scheme(), orig.scheme());
            prop_assert_eq!(after.host_str(), orig.host_str());
            prop_assert_eq!(after.port_or_known_default(), orig.port_or_known_default());
            for (k, _) in &p.head.headers {
                let kl = k.to_ascii_lowercase();
                prop_assert!(kl != "connection" && kl != "transfer-encoding" && kl != "host");
            }
            let expected_used = usize::from(in_userinfo || in_path) + usize::from(in_header) + usize::from(in_body);
            prop_assert_eq!(p.used, expected_used);
        } else {
            // Only legitimate refusal here is URL origin change or invalid UTF-8/URL after substitution.
            let err = res.err().unwrap();
            prop_assert!(matches!(err, ErrCode::Denied | ErrCode::BadArg));
        }
    }

    /// `prepare`, `prepare_head`, and `prepare_system` ALL reject:
    ///  - any placeholder in the host part of the URL (`Denied`);
    ///  - any scheme other than `http`/`https` (`Denied`);
    ///  - any body larger than `max_body` (`TooLarge`).
    #[test]
    fn prop_prepare_rejects_host_placeholder_bad_scheme_and_oversize(
        sub in arb_label(),
        base in arb_domain(),
        scheme_idx in 0usize..5,
        body_len in 1usize..=64,
    ) {
        let nonce = test_nonce();
        let secrets = fixture_secrets(&format!("*.{base}"), "foreign.test");

        // 1. Placeholder inside host -> Denied
        let ph_host_url = format!("https://{sub}.__uno_secret_allowed_key_{nonce}__.{base}/x");
        prop_assert!(host_has_placeholder(Url::parse(&ph_host_url).unwrap().host_str().unwrap()));
        let h1 = ReqHead { method: "GET".into(), url: ph_host_url, headers: vec![] };
        prop_assert_eq!(prepare(&secrets, &nonce, &h1, b"", 1024).err(), Some(ErrCode::Denied));
        prop_assert_eq!(prepare_head(&secrets, &nonce, &h1, 0, 1024).err(), Some(ErrCode::Denied));
        prop_assert_eq!(prepare_system(&secrets, &nonce, &h1, b"", 1024).err(), Some(ErrCode::Denied));

        // 2. Non-http(s) scheme -> Denied
        let bad_scheme = ["ftp", "ws", "wss", "file", "gopher"][scheme_idx];
        let bad_url = format!("{bad_scheme}://{base}/path");
        let h2 = ReqHead { method: "GET".into(), url: bad_url, headers: vec![] };
        prop_assert_eq!(prepare(&secrets, &nonce, &h2, b"", 1024).err(), Some(ErrCode::Denied));
        prop_assert_eq!(prepare_head(&secrets, &nonce, &h2, 0, 1024).err(), Some(ErrCode::Denied));
        prop_assert_eq!(prepare_system(&secrets, &nonce, &h2, b"", 1024).err(), Some(ErrCode::Denied));

        // 3. Body > max_body -> TooLarge
        let ok_url = format!("https://{sub}.{base}/path");
        let h3 = ReqHead { method: "POST".into(), url: ok_url, headers: vec![] };
        let body = vec![b'x'; body_len];
        prop_assert_eq!(prepare(&secrets, &nonce, &h3, &body, body_len - 1).err(), Some(ErrCode::TooLarge));
        prop_assert_eq!(prepare_head(&secrets, &nonce, &h3, body_len, body_len - 1).err(), Some(ErrCode::TooLarge));
        prop_assert_eq!(prepare_system(&secrets, &nonce, &h3, &body, body_len - 1).err(), Some(ErrCode::TooLarge));
    }

    /// End-to-end equivalence: `prepare_head` + `BodyScan` over any chunk split agrees identically
    /// with `prepare` on the whole request (same URL, headers, body, used count, or ErrCode).
    #[test]
    fn prop_prepare_head_plus_body_scan_equals_prepare(
        body in arb_body_tokens(test_nonce(), other_nonce()),
        cuts in prop::collection::vec(any::<usize>(), 0..=16),
        url_has_allowed in any::<bool>(),
        hdr_has_foreign in any::<bool>(),
    ) {
        let nonce = test_nonce();
        let secrets = fixture_secrets("allowed.test", "foreign.test");

        let url = if url_has_allowed {
            format!("https://allowed.test/q?k={}", Secrets::placeholder("ALLOWED_KEY", &nonce))
        } else {
            "https://allowed.test/q".to_string()
        };
        let mut headers = vec![("X-Ok".to_string(), format!("v={}", Secrets::placeholder("ALLOWED_KEY", &nonce)))];
        if hdr_has_foreign {
            headers.push(("X-Bad".to_string(), Secrets::placeholder("FOREIGN_KEY", &nonce)));
        }
        let head = ReqHead { method: "POST".into(), url, headers };

        let whole = prepare(&secrets, &nonce, &head, &body, 8192);
        let streamed: Result<(String, Vec<(String, String)>, Vec<u8>, usize), ErrCode> = (|| {
            let p = prepare_head(&secrets, &nonce, &head, body.len(), 8192)?;
            let (b, n_body) = run_body_scan_split(&secrets, "allowed.test", &nonce, &body, &cuts, true)?;
            Ok((p.head.url.clone(), p.head.headers.clone(), b, p.used + n_body))
        })();

        match (whole, streamed) {
            (Ok(p), Ok((u, hs, b, used))) => {
                prop_assert_eq!(p.head.url.as_str(), u.as_str());
                prop_assert_eq!(&p.head.headers, &hs);
                prop_assert_eq!(&p.body, &b);
                prop_assert_eq!(p.used, used);
            }
            (Err(e1), Err(e2)) => prop_assert_eq!(e1, e2),
            (Ok(_), Err(e)) => prop_assert!(false, "prepare succeeded but streaming failed with {e:?}"),
            (Err(e), Ok(_)) => prop_assert!(false, "prepare failed with {e:?} but streaming succeeded"),
        }
    }

    /// `prepare_system` substitutes `__UNO_AI` / `__UNO_MACHINES` ONLY in headers (never URL,
    /// never body), refuses `__UNO_EXIT_*` (`NotFound`), and leaves app placeholders untouched.
    #[test]
    fn prop_prepare_system_header_only_and_no_exit_route(
        body_extra in prop::collection::vec(prop::sample::select(b"abcdef012345 ".to_vec()), 0..=24),
        put_sys_in_url in any::<bool>(),
        put_sys_in_body in any::<bool>(),
        put_app_in_hdr in any::<bool>(),
        put_exit_in_hdr in any::<bool>(),
    ) {
        let nonce = test_nonce();
        let secrets = fixture_secrets("allowed.test", "foreign.test");

        let ai_ph = Secrets::placeholder("__UNO_AI", &nonce);
        let exit_ph = Secrets::placeholder("__UNO_EXIT_DE", &nonce);
        let app_ph = Secrets::placeholder("ALLOWED_KEY", &nonce);

        let url = if put_sys_in_url {
            format!("https://allowed.test/v1?leak={ai_ph}")
        } else {
            "https://allowed.test/v1".to_string()
        };
        let mut headers = vec![("Authorization".to_string(), format!("Bearer {ai_ph}"))];
        if put_app_in_hdr {
            headers.push(("X-App".to_string(), app_ph.clone()));
        }
        if put_exit_in_hdr {
            headers.push(("X-Exit".to_string(), exit_ph));
        }
        let mut body = body_extra;
        if put_sys_in_body {
            body.extend_from_slice(ai_ph.as_bytes());
        }

        let head = ReqHead { method: "POST".into(), url: url.clone(), headers };
        let res = prepare_system(&secrets, &nonce, &head, &body, 4096);

        if put_exit_in_hdr {
            prop_assert_eq!(res.err(), Some(ErrCode::NotFound));
        } else {
            let p = res.expect("prepare_system must succeed without exit route");
            // URL and body must NEVER have system secrets substituted.
            prop_assert_eq!(p.head.url.as_str(), url.as_str());
            prop_assert_eq!(&p.body, &body);
            prop_assert!(!p.head.url.contains("SYS-AI-SECRET"));
            prop_assert!(!p.body.windows(b"SYS-AI-SECRET".len()).any(|w| w == b"SYS-AI-SECRET"));
            // Header must have `__UNO_AI` substituted, while app placeholder stays literal.
            prop_assert_eq!(p.head.headers[0].1.as_str(), "Bearer SYS-AI-SECRET");
            if put_app_in_hdr {
                prop_assert_eq!(p.head.headers[1].1.as_str(), app_ph.as_str());
            }
            prop_assert_eq!(p.used, 1);
        }
    }

    /// A foreign-host secret placed in URL path/query, non-hop-by-hop header, OR body MUST
    /// always cause `prepare` to fail with `ErrCode::Denied` (never `Ok`).
    #[test]
    fn prop_prepare_foreign_host_denied_in_url_header_or_body(
        allowed_host in arb_domain(),
        target_host in arb_domain(),
        secret_name in arb_app_secret_name(),
        secret_val in arb_secret_value(),
        where_placed in 0usize..3,
    ) {
        prop_assume!(allowed_host != target_host);
        let nonce = test_nonce();
        let mut secrets = Secrets::default();
        secrets
            .insert(
                &secret_name,
                Secret { value: secret_val, hosts: vec![allowed_host], readable: false },
            )
            .unwrap();
        let ph = Secrets::placeholder(&secret_name, &nonce);

        let url = if where_placed == 0 {
            format!("https://{target_host}/p?s={ph}")
        } else {
            format!("https://{target_host}/p")
        };
        let headers = if where_placed == 1 {
            vec![("X-Secret".to_string(), ph.clone())]
        } else {
            vec![]
        };
        let body = if where_placed == 2 {
            format!("payload={ph}").into_bytes()
        } else {
            b"ok".to_vec()
        };

        let head = ReqHead { method: "POST".into(), url, headers };
        prop_assert_eq!(prepare(&secrets, &nonce, &head, &body, 4096).err(), Some(ErrCode::Denied));
    }
}
