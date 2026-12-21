//! Ed25519 access tokens: issuing, verification and the public JWK set.
pub mod bearer;
pub mod cache;

use crate::httpx::problem::Problem;
use axum::{
    Json,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey, pkcs8::DecodePrivateKey};
use jwt_compact::{AlgorithmExt, Header, UntrustedToken, alg::Ed25519};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};
use uuid::Uuid;

/// The authenticated identity and access token version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub subject: Uuid,
    pub role: String,
    pub version: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    Invalid,
    Expired,
    /// The api target could not obtain usable keys from identity.
    Unavailable,
}

// `iat` and `exp` come from jwt-compact's standard claims; these are the rest.
#[derive(Serialize, Deserialize)]
struct Custom {
    #[serde(default)]
    sub: String,
    #[serde(default)]
    role: String,
    ver: Option<i32>,
}

const LEEWAY: TimeDelta = TimeDelta::seconds(60);

pub fn load_private_key(path: &str) -> Result<SigningKey, &'static str> {
    let pem = std::fs::read_to_string(path).map_err(|_| "could not read private key file")?;
    SigningKey::from_pkcs8_pem(&pem).map_err(|_| "expected one PKCS#8 PEM Ed25519 private key")
}

/// RFC 7638 thumbprint of an Ed25519 public key, used as its `kid`.
pub fn key_id(key: &VerifyingKey) -> String {
    let x = URL_SAFE_NO_PAD.encode(key.as_bytes());
    URL_SAFE_NO_PAD.encode(Sha256::digest(format!(
        r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#
    )))
}

/// Loads previous or future public signing keys from a JWK set. Private
/// material, other key types and a `kid` other than the thumbprint are rejected.
pub fn load_public_keys(path: &str) -> Result<Vec<VerifyingKey>, &'static str> {
    let bytes = std::fs::read(path).map_err(|_| "could not read public keys file")?;
    public_keys(&bytes)
}

pub fn public_keys(bytes: &[u8]) -> Result<Vec<VerifyingKey>, &'static str> {
    const INVALID: &str = "expected a public Ed25519 JWK set";
    let set: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let keys = set["keys"].as_array().ok_or(INVALID)?;
    keys.iter()
        .map(|jwk| {
            if jwk["kty"] != "OKP"
                || jwk["crv"] != "Ed25519"
                || jwk.get("d").is_some()
                || jwk.get("alg").is_some_and(|v| v != "EdDSA" && v != "")
                || jwk.get("use").is_some_and(|v| v != "sig" && v != "")
            {
                return Err(INVALID);
            }
            let x = URL_SAFE_NO_PAD
                .decode(jwk["x"].as_str().ok_or(INVALID)?)
                .map_err(|_| INVALID)?;
            let x = <[u8; 32]>::try_from(x).map_err(|_| INVALID)?;
            let key = VerifyingKey::from_bytes(&x).map_err(|_| INVALID)?;
            if jwk
                .get("kid")
                .is_some_and(|v| v != "" && *v != key_id(&key))
            {
                return Err("public key ID must match its JWK thumbprint");
            }
            Ok(key)
        })
        .collect()
}

/// Signs access tokens with the active private key.
pub struct Issuer {
    key: SigningKey,
    kid: String,
    ttl: Duration,
}

impl Issuer {
    /// `ttl` comes from validated configuration (at least one second).
    pub fn new(key: SigningKey, ttl: Duration) -> Self {
        let kid = key_id(&key.verifying_key());
        Self { key, kid, ttl }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn expires_in(&self) -> u64 {
        self.ttl.as_secs()
    }

    pub fn issue(
        &self,
        claims: &Claims,
        now: DateTime<Utc>,
    ) -> Result<String, jwt_compact::CreationError> {
        let mut wire = jwt_compact::Claims::new(Custom {
            sub: claims.subject.to_string(),
            role: claims.role.clone(),
            ver: Some(claims.version),
        });
        wire.issued_at = Some(now);
        // Timestamps serialize as whole seconds.
        wire.expiration = Some(now + TimeDelta::seconds(self.ttl.as_secs() as i64));
        let header = Header::empty()
            .with_key_id(&self.kid)
            .with_token_type("JWT");
        Ed25519.token(&header, &wire, &self.key)
    }
}

/// An immutable set of trusted public keys indexed by thumbprint.
pub struct Verifier {
    keys: HashMap<String, VerifyingKey>,
    jwks: Value,
}

impl Verifier {
    pub fn new(keys: impl IntoIterator<Item = VerifyingKey>) -> Self {
        let mut map = HashMap::new();
        let mut published = Vec::new();
        for key in keys {
            let kid = key_id(&key);
            if map.insert(kid.clone(), key).is_none() {
                published.push(json!({
                    "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                    "kid": kid, "x": URL_SAFE_NO_PAD.encode(key.as_bytes()),
                }));
            }
        }
        Self {
            keys: map,
            jwks: json!({ "keys": published }),
        }
    }

    pub fn knows(&self, kid: &str) -> bool {
        self.keys.contains_key(kid)
    }

    /// Checks the pinned EdDSA signature, the required claims and the
    /// timestamps with 60 seconds of skew, in the order Go's verifier does.
    pub fn verify(&self, raw: &str, now: DateTime<Utc>) -> Result<Claims, VerifyError> {
        use VerifyError::{Expired, Invalid};
        let token = UntrustedToken::new(raw).map_err(|_| Invalid)?;
        let kid = token.header().key_id.as_deref().ok_or(Invalid)?;
        let key = self.keys.get(kid).ok_or(Invalid)?;
        let token = Ed25519
            .validator::<Custom>(key)
            .validate(&token)
            .map_err(|_| Invalid)?;
        let claims = token.claims();
        let custom = &claims.custom;
        let subject = Uuid::try_parse(&custom.sub)
            .ok()
            .filter(|_| custom.sub.len() == 36)
            .ok_or(Invalid)?;
        let version = custom.ver.filter(|v| *v >= 0).ok_or(Invalid)?;
        let (Some(expiration), Some(issued_at)) = (claims.expiration, claims.issued_at) else {
            return Err(Invalid);
        };
        if !matches!(custom.role.as_str(), "user" | "admin") {
            return Err(Invalid);
        }
        if claims.not_before.is_some_and(|nbf| now + LEEWAY < nbf) {
            return Err(Invalid);
        }
        if now - LEEWAY > expiration {
            return Err(Expired);
        }
        if now + LEEWAY < issued_at {
            return Err(Invalid);
        }
        Ok(Claims {
            subject,
            role: custom.role.clone(),
            version,
        })
    }
}

/// Trusted keys: the process's own (`all`, `identity`) or identity's
/// published set, cached (`api`).
#[derive(Clone)]
pub enum Keys {
    Local(Arc<Verifier>),
    Remote(Arc<cache::RemoteKeys>),
}

impl Keys {
    pub async fn verify(&self, raw: &str) -> Result<Claims, VerifyError> {
        match self {
            Self::Local(verifier) => verifier.verify(raw, Utc::now()),
            Self::Remote(cache) => cache.verify(raw, Utc::now()).await,
        }
    }
}

/// 503 for a bearer or JWKS request while identity's keys are unusable.
pub fn unavailable() -> Response {
    (
        [(header::RETRY_AFTER, "1")],
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Identity service unavailable",
        ),
    )
        .into_response()
}

/// `GET /.well-known/jwks.json`: public signing keys only. The api target
/// republishes the set it trusts.
pub async fn jwks(State(keys): State<Keys>) -> Response {
    let verifier = match keys {
        Keys::Local(verifier) => verifier,
        Keys::Remote(cache) => match cache.verifier().await {
            Some(verifier) => verifier,
            None => return unavailable(),
        },
    };
    Json(verifier.jwks.clone()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, spki::der::pem::LineEnding};

    fn key() -> SigningKey {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        SigningKey::from_bytes(&seed)
    }

    fn sign(key: &SigningKey, kid: &str, claims: Value) -> String {
        let mut header = Header::empty();
        if !kid.is_empty() {
            header = header.with_key_id(kid);
        }
        Ed25519
            .token(&header, &jwt_compact::Claims::new(claims), key)
            .unwrap()
    }

    #[test]
    fn issue_verify_and_rejections() {
        let key = key();
        let issuer = Issuer::new(key.clone(), Duration::from_secs(900));
        let verifier = Verifier::new([issuer.verifying_key()]);
        let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        let want = Claims {
            subject: "f02a4099-5601-4ef3-ab5f-bda5706d16b3".parse().unwrap(),
            role: "user".into(),
            version: 3,
        };
        let raw = issuer.issue(&want, now).unwrap();
        assert_eq!(verifier.verify(&raw, now), Ok(want.clone()));
        assert_eq!(issuer.expires_in(), 900);
        let parts: Vec<_> = raw.split('.').collect();
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(header["kid"], key_id(&issuer.verifying_key()));
        let mut wire: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            wire,
            json!({"sub": want.subject.to_string(), "role": "user", "ver": 3,
                   "iat": now.timestamp(), "exp": now.timestamp() + 900})
        );
        for minutes in [15, 16] {
            assert!(
                verifier
                    .verify(&raw, now + TimeDelta::minutes(minutes))
                    .is_ok()
            );
        }
        assert_eq!(
            verifier.verify(&raw, now + TimeDelta::seconds(16 * 60 + 1)),
            Err(VerifyError::Expired)
        );

        let kid = key_id(&issuer.verifying_key());
        let claims = json!({"sub": want.subject.to_string(), "role": "user", "ver": 3,
                            "iat": now.timestamp(), "exp": now.timestamp() + 60});
        wire["role"] = "admin".into();
        let edited = URL_SAFE_NO_PAD.encode(wire.to_string());
        let without = |field: &str| {
            let mut claims = claims.clone();
            claims.as_object_mut().unwrap().remove(field);
            claims
        };
        let with = |field: &str, value: Value| {
            let mut claims = claims.clone();
            claims[field] = value;
            claims
        };
        let refresh = URL_SAFE_NO_PAD.encode([7u8; 32]);
        for (name, raw) in [
            (
                "tampered payload",
                format!("{}.{edited}.{}", parts[0], parts[2]),
            ),
            ("other key", sign(&self::key(), &kid, claims.clone())),
            (
                "alg none",
                format!(
                    "{}.{}.",
                    URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"none","kid":"{kid}"}}"#)),
                    parts[1]
                ),
            ),
            ("unknown kid", sign(&key, "unknown", claims.clone())),
            ("missing kid", sign(&key, "", claims.clone())),
            ("missing exp", sign(&key, &kid, without("exp"))),
            ("missing iat", sign(&key, &kid, without("iat"))),
            ("missing ver", sign(&key, &kid, without("ver"))),
            ("negative ver", sign(&key, &kid, with("ver", json!(-1)))),
            (
                "invalid sub",
                sign(&key, &kid, with("sub", json!("unknown"))),
            ),
            (
                "invalid role",
                sign(&key, &kid, with("role", json!("root"))),
            ),
            (
                "future iat",
                sign(&key, &kid, with("iat", json!(now.timestamp() + 120))),
            ),
            ("refresh token as bearer", refresh),
        ] {
            assert_eq!(
                verifier.verify(&raw, now),
                Err(VerifyError::Invalid),
                "{name}"
            );
        }
    }

    #[test]
    fn jwks_rotation_and_pem() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key.pem");
        let key = key();
        std::fs::write(&path, key.to_pkcs8_pem(LineEnding::LF).unwrap()).unwrap();
        let loaded = load_private_key(path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.to_bytes(), key.to_bytes());
        let first = Issuer::new(loaded, Duration::from_secs(60));
        let second = Issuer::new(self::key(), Duration::from_secs(60));
        let verifier = Verifier::new([
            first.verifying_key(),
            second.verifying_key(),
            first.verifying_key(),
        ]);
        let keys = verifier.jwks["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 2);
        for jwk in keys {
            let jwk = jwk.as_object().unwrap();
            assert_eq!(jwk.len(), 6);
            assert_eq!(
                (&jwk["kty"], &jwk["crv"], &jwk["alg"], &jwk["use"]),
                (
                    &json!("OKP"),
                    &json!("Ed25519"),
                    &json!("EdDSA"),
                    &json!("sig")
                )
            );
        }
        let public = directory.path().join("jwks.json");
        std::fs::write(&public, verifier.jwks.to_string()).unwrap();
        let rotated = Verifier::new(load_public_keys(public.to_str().unwrap()).unwrap());
        let claims = Claims {
            subject: Uuid::new_v4(),
            role: "admin".into(),
            version: 0,
        };
        for issuer in [&first, &second] {
            let raw = issuer.issue(&claims, Utc::now()).unwrap();
            assert_eq!(rotated.verify(&raw, Utc::now()), Ok(claims.clone()));
        }
        let mut private = verifier.jwks.clone();
        private["keys"][0]["d"] = json!(URL_SAFE_NO_PAD.encode(key.to_bytes()));
        let mut algorithm = verifier.jwks.clone();
        algorithm["keys"][0]["alg"] = json!("HS256");
        let mut kid = verifier.jwks.clone();
        kid["keys"][0]["kid"] = json!("other");
        for set in [private, algorithm, kid, json!({})] {
            std::fs::write(&public, set.to_string()).unwrap();
            assert!(load_public_keys(public.to_str().unwrap()).is_err());
        }
        std::fs::write(&path, "not a key").unwrap();
        assert!(load_private_key(path.to_str().unwrap()).is_err());
    }
}
