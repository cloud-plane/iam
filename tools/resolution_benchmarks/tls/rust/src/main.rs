//! TLS/mTLS microbenchmark, tokio side. Same endpoints as py/app.py.
use std::{fs, io::BufReader, sync::Arc, time::{SystemTime, UNIX_EPOCH}};

use axum::{extract::State, http::StatusCode, routing::get, Extension, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hyper_util::{rt::{TokioExecutor, TokioIo}, server::conn::auto::Builder, service::TowerToHyperService};
use ring::{digest, rand::SystemRandom, signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey}};
use rustls::{server::WebPkiClientVerifier, RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

struct AppState { token: String, pubkey: Vec<u8> }

#[derive(Clone)]
struct PeerThumb(Option<String>);

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() }

fn verify(st: &AppState) -> Result<Value, ()> {
    let mut p = st.token.split('.');
    let (h, b, s) = (p.next().ok_or(())?, p.next().ok_or(())?, p.next().ok_or(())?);
    let raw = B64.decode(s).map_err(|_| ())?;
    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &st.pubkey)
        .verify(format!("{h}.{b}").as_bytes(), &raw).map_err(|_| ())?;
    let c: Value = serde_json::from_slice(&B64.decode(b).map_err(|_| ())?).map_err(|_| ())?;
    if c["exp"].as_u64().ok_or(())? < now() { return Err(()); }
    Ok(c)
}

async fn noop() -> Json<Value> { Json(json!({"ok": true})) }

async fn bound(State(st): State<Arc<AppState>>, Extension(t): Extension<PeerThumb>)
    -> Result<Json<Value>, StatusCode> {
    let c = verify(&st).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if t.0.as_deref() != c["cnf"]["x5t#S256"].as_str() { return Err(StatusCode::UNAUTHORIZED); }
    Ok(Json(json!({"sub": c["sub"], "exp": c["exp"]})))
}

fn certs(p: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    rustls_pemfile::certs(&mut BufReader::new(fs::File::open(p).unwrap())).map(|c| c.unwrap()).collect()
}

#[tokio::main]
async fn main() {
    let rng = SystemRandom::new();
    let pk = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pk.as_ref(), &rng).unwrap();
    let thumb = fs::read_to_string("/certs/client.thumb").unwrap().trim().to_string();
    let h = B64.encode(json!({"alg": "ES256"}).to_string());
    let b = B64.encode(json!({"sub": "u1", "exp": now() + 3600, "cnf": {"x5t#S256": thumb}}).to_string());
    let sig = key.sign(&rng, format!("{h}.{b}").as_bytes()).unwrap();
    let st = Arc::new(AppState { token: format!("{h}.{b}.{}", B64.encode(sig.as_ref())),
                                 pubkey: key.public_key().as_ref().to_vec() });

    let mut roots = RootCertStore::empty();
    for c in certs("/certs/ca.crt") { roots.add(c).unwrap(); }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_client_cert_verifier(WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap())
        .with_single_cert(certs("/certs/server.crt"),
            rustls_pemfile::private_key(&mut BufReader::new(fs::File::open("/certs/server.key").unwrap())).unwrap().unwrap())
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let app = Router::new().route("/noop", get(noop)).route("/bound", get(bound)).with_state(st);

    let l = tokio::net::TcpListener::bind("0.0.0.0:8443").await.unwrap();
    loop {
        let (tcp, _) = match l.accept().await { Ok(x) => x, Err(_) => continue };
        let acc = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(tls) = acc.accept(tcp).await else { return };
            let t = tls.get_ref().1.peer_certificates().and_then(|c| c.first())
                .map(|c| B64.encode(digest::digest(&digest::SHA256, c.as_ref())));
            let svc = app.layer(Extension(PeerThumb(t))).into_service();
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), TowerToHyperService::new(svc.map_request(|r: hyper::Request<hyper::body::Incoming>| r.map(axum::body::Body::new))))
                .await;
        });
    }
}
