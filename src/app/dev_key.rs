//! Local secrets shared by the development launcher and test fixtures.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{
    SigningKey,
    pkcs8::{EncodePrivateKey, spki::der::pem::LineEnding},
};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

pub fn ensure_key(path: &Path) -> io::Result<()> {
    if path.exists() {
        return Ok(());
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| io::Error::other("OS random source failed"))?;
    let pem = SigningKey::from_bytes(&seed)
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| io::Error::other("key encoding failed"))?;
    use zeroize::Zeroize;
    seed.zeroize();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(pem.as_bytes())?;
    file.sync_all()
}

/// A fresh `INTERNAL_TOKEN` (32 random bytes, 43 characters) for a local
/// split deployment.
pub fn internal_token() -> io::Result<String> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("OS random source failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(random))
}
