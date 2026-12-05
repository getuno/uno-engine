// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The seL4 node's own certificate from an ACME CA (RFC 8555), DNS-01 (docs/EDGE_CELLS.md,
//! certificate). The node makes its key and a request for its names and never lets the key out;
//! this side, which holds the DNS token, proves the names to the CA, sends it the node's request
//! as it came and hands the chain back to the node (`Gateway::edge_cert`).
//!
//! [`Acme`] is the protocol: account (an ES256 key in a file of this side), order, one DNS-01
//! challenge per name, finalize with the node's request, the chain. [`Dns01`] is the DNS zone:
//! a TXT record under `_acme-challenge.<name>` while the CA looks. [`Keeper`] decides when: a
//! request the node has not had a certificate for (a new key after a reboot) or a certificate
//! with a third of its life left.

use crate::Gateway;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x509_cert::der::Decode;

/// How long one issuance may take, all polling included.
const ISSUE_TIMEOUT: Duration = Duration::from_secs(180);
/// Retries of a request the CA refused for its nonce (`badNonce`: a normal event in ACME).
const NONCE_RETRIES: u32 = 5;

/// The DNS zone the names are in: a TXT record the CA reads for DNS-01.
pub trait Dns01: Send + Sync {
    /// Add `value` to the TXT records of `name` (`_acme-challenge.example.com`, no trailing dot).
    /// A name may hold several at once (`example.com` and `*.example.com` share one).
    fn add_txt(&self, name: &str, value: &str) -> Result<(), String>;
    /// Remove the records this side added under `name`.
    fn clear_txt(&self, name: &str) -> Result<(), String>;
}

/// TESTS ONLY: the DNS of `pebble-challtestsrv` (Let's Encrypt's test CA's companion), through its
/// management API (`/set-txt` adds a value, `/clear-txt` removes the name's).
pub struct ChallTestSrv {
    pub base: String,
}

impl Dns01 for ChallTestSrv {
    fn add_txt(&self, name: &str, value: &str) -> Result<(), String> {
        ureq::post(&format!("{}/set-txt", self.base)).set("Content-Type", "application/json").send_string(&json!({ "host": format!("{name}."), "value": value }).to_string()).map(drop).map_err(|e| format!("challtestsrv set-txt: {e}"))
    }
    fn clear_txt(&self, name: &str) -> Result<(), String> {
        ureq::post(&format!("{}/clear-txt", self.base)).set("Content-Type", "application/json").send_string(&json!({ "host": format!("{name}.") }).to_string()).map(drop).map_err(|e| format!("challtestsrv clear-txt: {e}"))
    }
}

pub struct AcmeConfig {
    /// The CA's directory (`https://acme-v02.api.letsencrypt.org/directory`).
    pub directory: String,
    /// TESTS ONLY: the CA's own TLS root (PEM), for a test CA on a private address. `None`: the
    /// public roots.
    pub ca_pem: Option<Vec<u8>>,
    /// The account key: made on first use, kept (raw P-256 scalar, 0600). Losing it loses
    /// nothing but the account; a new one is made.
    pub account_key: PathBuf,
    /// `mailto:` for the CA's notices, if any.
    pub contact: Option<String>,
}

pub struct Acme {
    cfg: AcmeConfig,
    agent: ureq::Agent,
    key: SigningKey,
    /// `kid`: the account's URL once registered; the directory; the last nonce the CA gave.
    st: Mutex<(Option<String>, Option<Value>, Option<String>)>,
}

/// The names of a PKCS#10 request (DER): its SAN `dNSName`s, as the node wrote them.
pub fn csr_names(csr: &[u8]) -> Result<Vec<String>, String> {
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;
    let req = x509_cert::request::CertReq::from_der(csr).map_err(|e| format!("not a certificate request: {e}"))?;
    const EXT_REQ: x509_cert::der::oid::ObjectIdentifier = x509_cert::der::oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.14");
    const SAN: x509_cert::der::oid::ObjectIdentifier = x509_cert::der::oid::ObjectIdentifier::new_unwrap("2.5.29.17");
    let mut names = Vec::new();
    for a in req.info.attributes.iter().filter(|a| a.oid == EXT_REQ) {
        for v in a.values.iter() {
            let exts: x509_cert::ext::Extensions = v.decode_as().map_err(|e| format!("extension request: {e}"))?;
            for e in exts.iter().filter(|e| e.extn_id == SAN) {
                let san = SubjectAltName::from_der(e.extn_value.as_bytes()).map_err(|e| format!("SAN: {e}"))?;
                for g in san.0 {
                    if let GeneralName::DnsName(n) = g {
                        names.push(n.as_str().to_ascii_lowercase());
                    }
                }
            }
        }
    }
    if names.is_empty() {
        return Err("the request names no DNS names".into());
    }
    Ok(names)
}

/// When a certificate (DER) starts and stops being valid, unix seconds.
pub fn validity(cert: &[u8]) -> Result<(u64, u64), String> {
    let c = x509_cert::Certificate::from_der(cert).map_err(|e| format!("not a certificate: {e}"))?;
    let v = &c.tbs_certificate.validity;
    Ok((v.not_before.to_unix_duration().as_secs(), v.not_after.to_unix_duration().as_secs()))
}

/// The certificates of a PEM chain, DER, in order.
pub fn pem_chain(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(i) = rest.find("-----BEGIN CERTIFICATE-----") {
        let body = &rest[i + 27..];
        let j = body.find("-----END CERTIFICATE-----").ok_or("unterminated PEM block")?;
        let b64: String = body[..j].chars().filter(|c| !c.is_whitespace()).collect();
        out.push(STANDARD.decode(b64).map_err(|e| format!("PEM: {e}"))?);
        rest = &body[j + 25..];
    }
    if out.is_empty() {
        return Err("no certificate in the CA's answer".into());
    }
    Ok(out)
}

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn load_or_make_key(path: &Path) -> Result<SigningKey, String> {
    if let Ok(b) = std::fs::read(path) {
        return SigningKey::from_slice(&b).map_err(|e| format!("{}: not an account key: {e}", path.display()));
    }
    let mut seed = [0u8; 32];
    loop {
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?, &mut seed).map_err(|e| e.to_string())?;
        if let Ok(k) = SigningKey::from_slice(&seed) {
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
            }
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            std::io::Write::write_all(&mut f, &seed).map_err(|e| e.to_string())?;
            seed.fill(0);
            return Ok(k);
        }
    }
}

/// An answer of the CA: status, its nonce, `Location`, `Retry-After` (s), the body.
struct Answer {
    status: u16,
    location: Option<String>,
    retry_after: Option<u64>,
    body: String,
}

impl Acme {
    pub fn new(cfg: AcmeConfig) -> Result<Acme, String> {
        let key = load_or_make_key(&cfg.account_key)?;
        let mut b = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).user_agent("uno-spark-gw-acme/1");
        if let Some(pem) = &cfg.ca_pem {
            use ureq::rustls::pki_types::CertificateDer;
            let mut roots = ureq::rustls::RootCertStore::empty();
            for der in pem_chain(&String::from_utf8_lossy(pem))? {
                roots.add(CertificateDer::from(der)).map_err(|e| format!("the test CA's root: {e}"))?;
            }
            let c = ureq::rustls::ClientConfig::builder_with_provider(ureq::rustls::crypto::ring::default_provider().into())
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth();
            b = b.tls_config(Arc::new(c));
        }
        Ok(Acme { cfg, agent: b.build(), key, st: Mutex::new((None, None, None)) })
    }

    fn jwk(&self) -> Value {
        let p = self.key.verifying_key().to_encoded_point(false);
        json!({ "crv": "P-256", "kty": "EC", "x": b64(p.x().unwrap()), "y": b64(p.y().unwrap()) })
    }

    /// RFC 7638: the key's thumbprint, part of every key authorization.
    fn thumbprint(&self) -> String {
        let j = self.jwk();
        let canon = format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, j["x"].as_str().unwrap(), j["y"].as_str().unwrap());
        b64(&Sha256::digest(canon.as_bytes()))
    }

    fn directory(&self) -> Result<Value, String> {
        if let Some(d) = self.st.lock().unwrap().1.clone() {
            return Ok(d);
        }
        let body = self.agent.get(&self.cfg.directory).call().map_err(|e| format!("ACME directory: {e}"))?.into_string().map_err(|e| format!("ACME directory: {e}"))?;
        let d: Value = serde_json::from_str(&body).map_err(|e| format!("ACME directory: {e}"))?;
        self.st.lock().unwrap().1 = Some(d.clone());
        Ok(d)
    }

    fn url(&self, what: &str) -> Result<String, String> {
        self.directory()?[what].as_str().map(String::from).ok_or_else(|| format!("the CA's directory has no {what}"))
    }

    fn nonce(&self) -> Result<String, String> {
        if let Some(n) = self.st.lock().unwrap().2.take() {
            return Ok(n);
        }
        let r = self.agent.head(&self.url("newNonce")?).call().map_err(|e| format!("ACME newNonce: {e}"))?;
        r.header("replay-nonce").map(String::from).ok_or_else(|| "the CA gave no nonce".into())
    }

    /// One signed POST (`payload` `None`: POST-as-GET). With the account's `kid` once there is
    /// one, else the key itself (`newAccount`). A refused nonce is retried with the fresh one.
    fn post(&self, url: &str, payload: Option<&Value>) -> Result<Answer, String> {
        let payload = payload.map_or(String::new(), |p| b64(p.to_string().as_bytes()));
        for _ in 0..NONCE_RETRIES {
            let kid = self.st.lock().unwrap().0.clone();
            let mut protected = json!({ "alg": "ES256", "nonce": self.nonce()?, "url": url });
            match kid {
                Some(k) => protected["kid"] = json!(k),
                None => protected["jwk"] = self.jwk(),
            }
            let protected = b64(protected.to_string().as_bytes());
            let sig: Signature = self.key.sign(format!("{protected}.{payload}").as_bytes());
            let body = json!({ "protected": protected, "payload": payload, "signature": b64(&sig.to_bytes()) }).to_string();
            let r = match self.agent.post(url).set("Content-Type", "application/jose+json").send_string(&body) {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(e) => return Err(format!("ACME {url}: {e}")),
            };
            if let Some(n) = r.header("replay-nonce") {
                self.st.lock().unwrap().2 = Some(n.to_string());
            }
            let a = Answer {
                status: r.status(),
                location: r.header("location").map(String::from),
                retry_after: r.header("retry-after").and_then(|v| v.trim().parse().ok()),
                body: r.into_string().unwrap_or_default(),
            };
            if a.status == 400 && a.body.contains("urn:ietf:params:acme:error:badNonce") {
                continue;
            }
            if a.status >= 400 {
                return Err(format!("ACME {url}: {} {}", a.status, a.body.chars().take(400).collect::<String>()));
            }
            return Ok(a);
        }
        Err(format!("ACME {url}: the CA refused {NONCE_RETRIES} nonces in a row"))
    }

    fn account(&self) -> Result<(), String> {
        if self.st.lock().unwrap().0.is_some() {
            return Ok(());
        }
        let mut p = json!({ "termsOfServiceAgreed": true });
        if let Some(c) = &self.cfg.contact {
            p["contact"] = json!([c]);
        }
        let a = self.post(&self.url("newAccount")?, Some(&p))?;
        let kid = a.location.ok_or("the CA gave the account no URL")?;
        self.st.lock().unwrap().0 = Some(kid);
        Ok(())
    }

    /// POST-as-GET `url` until its `status` is no longer `pending` / `processing`.
    fn poll(&self, url: &str, until: Instant) -> Result<Value, String> {
        loop {
            let a = self.post(url, None)?;
            let v: Value = serde_json::from_str(&a.body).map_err(|e| format!("ACME {url}: {e}"))?;
            match v["status"].as_str() {
                Some("pending") | Some("processing") if Instant::now() < until => std::thread::sleep(Duration::from_secs(a.retry_after.unwrap_or(1).clamp(1, 10))),
                Some("pending") | Some("processing") => return Err(format!("ACME {url}: still {} after {} s", v["status"], ISSUE_TIMEOUT.as_secs())),
                _ => return Ok(v),
            }
        }
    }

    /// A certificate for the node's request `csr` (DER, as the node made it): its names proven
    /// through `dns`, the request sent to the CA unchanged. The chain, leaf first, DER.
    pub fn issue(&self, csr: &[u8], dns: &dyn Dns01) -> Result<Vec<Vec<u8>>, String> {
        let until = Instant::now() + ISSUE_TIMEOUT;
        let names = csr_names(csr)?;
        self.account()?;
        let ids: Vec<Value> = names.iter().map(|n| json!({ "type": "dns", "value": n })).collect();
        let order = self.post(&self.url("newOrder")?, Some(&json!({ "identifiers": ids })))?;
        let order_url = order.location.ok_or("the CA gave the order no URL")?;
        let o: Value = serde_json::from_str(&order.body).map_err(|e| format!("ACME order: {e}"))?;
        // every pending authorization: its DNS-01 record, then "ready" to the CA
        let mut records: Vec<String> = Vec::new();
        let mut asked: Vec<(String, String)> = Vec::new();
        let thumb = self.thumbprint();
        let result = (|| {
            for az in o["authorizations"].as_array().ok_or("the order has no authorizations")? {
                let az = az.as_str().ok_or("bad authorization URL")?;
                let a: Value = serde_json::from_str(&self.post(az, None)?.body).map_err(|e| format!("ACME authorization: {e}"))?;
                if a["status"] == "valid" {
                    continue;
                }
                let ch = a["challenges"].as_array().and_then(|c| c.iter().find(|c| c["type"] == "dns-01")).ok_or("the CA offers no dns-01 challenge")?;
                let token = ch["token"].as_str().ok_or("challenge without a token")?;
                let name = format!("_acme-challenge.{}", a["identifier"]["value"].as_str().ok_or("authorization without a name")?);
                dns.add_txt(&name, &b64(&Sha256::digest(format!("{token}.{thumb}").as_bytes())))?;
                if !records.contains(&name) {
                    records.push(name);
                }
                asked.push((ch["url"].as_str().ok_or("challenge without a URL")?.to_string(), az.to_string()));
            }
            for (ch, _) in &asked {
                self.post(ch, Some(&json!({})))?;
            }
            for (_, az) in &asked {
                let a = self.poll(az, until)?;
                if a["status"] != "valid" {
                    return Err(format!("the CA did not accept the DNS record for {}: {}", a["identifier"]["value"], a["challenges"]));
                }
            }
            let fin = o["finalize"].as_str().ok_or("the order has no finalize URL")?;
            self.post(fin, Some(&json!({ "csr": b64(csr) })))?;
            let o = self.poll(&order_url, until)?;
            if o["status"] != "valid" {
                return Err(format!("the order ended {}: {}", o["status"], o["error"]));
            }
            let cert = o["certificate"].as_str().ok_or("the order has no certificate URL")?;
            pem_chain(&self.post(cert, None)?.body)
        })();
        for r in &records {
            if let Err(e) = dns.clear_txt(r) {
                eprintln!("[spark-gw] acme: {e}");
            }
        }
        result
    }
}

/// What [`Keeper::tick`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Tick {
    /// Nothing due (or the node has no entry or no request yet, or a retry is not due).
    Idle,
    /// A new chain from the CA is on the node, valid until (unix s).
    Renewed { names: Vec<String>, not_after: u64 },
    /// The chain kept from before (this side restarted, the node did not) handed to the node
    /// again, with no CA asked.
    Restored { not_after: u64 },
}

/// When the node's certificate is renewed: a request it has not had one for (its key is new
/// after every reboot until the node keeps it, gap D3 — mind the CA's limits on duplicate
/// certificates), or a third of the certificate's life left. A failure is retried after 10 min,
/// doubling to 6 h. Only names inside `domain` (`domain` itself or one label under it) are
/// asked for: the node does not get a certificate for someone else's names. With `store` the
/// last chain is kept in a file with its request's hash: a restart of this side hands it to the
/// node again instead of asking the CA.
///
/// The request: the one the node said by itself (`NodeCsr`, docs/CONTROL_CHANNEL.md §2.2) when
/// [`Keeper::node_csr`] is on and the node reports; otherwise it is asked for (`EdgeCsr`), as
/// before. The third of the life left is this side's to see, from the certificate's own dates:
/// the node need not say it.
pub struct Keeper {
    pub domain: String,
    /// Take the request the node said by itself rather than ask for it (off: always ask).
    pub node_csr: bool,
    store: Option<PathBuf>,
    last_csr: [u8; 32],
    valid: (u64, u64),
    retry_at: u64,
    backoff: u64,
}

impl Keeper {
    pub fn new(domain: &str, store: Option<PathBuf>) -> Keeper {
        Keeper { domain: domain.trim_end_matches('.').to_ascii_lowercase(), node_csr: false, store, last_csr: [0; 32], valid: (0, 0), retry_at: 0, backoff: 0 }
    }

    fn ours(&self, n: &str) -> bool {
        n == self.domain || n.strip_suffix(&self.domain).and_then(|p| p.strip_suffix('.')).is_some_and(|l| !l.is_empty() && !l.contains('.'))
    }

    /// One look at `now_s` (unix s); a front calls it every few minutes.
    pub fn tick(&mut self, gw: &Gateway, acme: &Acme, dns: &dyn Dns01, now_s: u64) -> Result<Tick, String> {
        if now_s < self.retry_at {
            return Ok(Tick::Idle);
        }
        let r = self.renew(gw, acme, dns, now_s);
        match &r {
            Err(_) => {
                self.backoff = (self.backoff * 2).clamp(600, 6 * 3600);
                self.retry_at = now_s + self.backoff;
            }
            Ok(_) => self.backoff = 0,
        }
        r
    }

    fn third_left((from, to): (u64, u64), now_s: u64) -> bool {
        now_s + to.saturating_sub(from) / 3 >= to
    }

    /// The kept chain, if it is for request `h` and not due.
    fn kept(&self, h: &[u8; 32], now_s: u64) -> Option<(Vec<Vec<u8>>, (u64, u64))> {
        let v: Value = serde_json::from_slice(&std::fs::read(self.store.as_ref()?).ok()?).ok()?;
        if v["csr_sha256"].as_str()? != b64(h) {
            return None;
        }
        let chain: Vec<Vec<u8>> = v["chain"].as_array()?.iter().map(|c| URL_SAFE_NO_PAD.decode(c.as_str()?).ok()).collect::<Option<_>>()?;
        let valid = validity(chain.first()?).ok()?;
        (!Self::third_left(valid, now_s)).then_some((chain, valid))
    }

    fn keep(&self, h: &[u8; 32], chain: &[Vec<u8>]) {
        let Some(p) = &self.store else { return };
        let body = json!({ "csr_sha256": b64(h), "chain": chain.iter().map(|c| b64(c)).collect::<Vec<_>>() }).to_string();
        let tmp = p.with_extension("tmp");
        let r = p.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|_| std::fs::write(&tmp, body)).and_then(|_| std::fs::rename(&tmp, p));
        if let Err(e) = r {
            eprintln!("[spark-gw] acme: keeping the chain in {}: {e}", p.display());
        }
    }

    fn renew(&mut self, gw: &Gateway, acme: &Acme, dns: &dyn Dns01, now_s: u64) -> Result<Tick, String> {
        if !gw.has_edge() {
            return Ok(Tick::Idle);
        }
        let csr = match gw.node_csr().filter(|_| self.node_csr) {
            Some(csr) => csr,
            None => gw.edge_csr()?,
        };
        if csr.is_empty() {
            return Ok(Tick::Idle);
        }
        let h: [u8; 32] = Sha256::digest(&csr).into();
        if h == self.last_csr && !Self::third_left(self.valid, now_s) {
            return Ok(Tick::Idle);
        }
        if h != self.last_csr {
            if let Some((chain, valid)) = self.kept(&h, now_s) {
                gw.edge_cert(chain)?;
                (self.last_csr, self.valid) = (h, valid);
                return Ok(Tick::Restored { not_after: valid.1 });
            }
        }
        let names = csr_names(&csr)?;
        if let Some(n) = names.iter().find(|n| !self.ours(n)) {
            return Err(format!("the node asks for {n}, which is not under {}", self.domain));
        }
        let chain = acme.issue(&csr, dns)?;
        let valid = validity(&chain[0])?;
        self.keep(&h, &chain);
        gw.edge_cert(chain)?;
        (self.last_csr, self.valid) = (h, valid);
        Ok(Tick::Renewed { names, not_after: valid.1 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_inside_the_domain_only() {
        let k = Keeper::new("Spark.Test.", None);
        for (n, ok) in [("spark.test", true), ("*.spark.test", true), ("a.spark.test", true), ("a.b.spark.test", false), ("xspark.test", false), ("spark.test.evil", false), (".spark.test", false), ("evil.test", false)] {
            assert_eq!(k.ours(n), ok, "{n}");
        }
    }

    #[test]
    fn a_pem_chain_in_order() {
        let a = STANDARD.encode([1u8, 2, 3]);
        let b = STANDARD.encode([4u8; 100]);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{a}\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n{}\n{}\n-----END CERTIFICATE-----\n", &b[..64], &b[64..]);
        assert_eq!(pem_chain(&pem).unwrap(), vec![vec![1, 2, 3], vec![4; 100]]);
        assert!(pem_chain("nothing").is_err());
        assert!(pem_chain("-----BEGIN CERTIFICATE-----\nAAAA").is_err());
    }

    #[test]
    fn the_account_key_is_kept_and_its_thumbprint_stable() {
        let dir = std::env::temp_dir().join(format!("acme-key-{}", std::process::id()));
        let cfg = || AcmeConfig { directory: "https://127.0.0.1:1/dir".into(), ca_pem: None, account_key: dir.join("k"), contact: None };
        let a = Acme::new(cfg()).unwrap();
        let b = Acme::new(cfg()).unwrap();
        assert_eq!(a.thumbprint(), b.thumbprint());
        assert_eq!(a.thumbprint().len(), 43);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join("k")).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
