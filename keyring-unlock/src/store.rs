//! Encrypted keyring password storage with one entry per YubiKey.
//! Encryption keys are derived from hmac-secret and never written to disk.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const VERSION: u32 = 1;
const HKDF_INFO: &[u8] = b"keyring-unlock v1 keyring-password";

#[derive(Serialize, Deserialize)]
pub struct Store {
    pub version: u32,
    pub entries: Vec<Entry>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Entry {
    pub label: String,
    pub created: String,
    #[serde(with = "b64")]
    pub credential_id: Vec<u8>,
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub uv: bool,
}

impl Store {
    pub fn new() -> Self {
        Store { version: VERSION, entries: Vec::new() }
    }

    pub fn credential_ids(&self) -> Vec<&[u8]> {
        self.entries.iter().map(|e| e.credential_id.as_slice()).collect()
    }
}

/// Resolve `KEYRING_UNLOCK_STORE` or the default path under the XDG config directory.
pub fn path() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("KEYRING_UNLOCK_STORE") {
        return Ok(PathBuf::from(p));
    }
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(std::env::var_os("HOME").context(tr!("HOME is not set"))?).join(".config"),
    };
    Ok(base.join("keyring-unlock").join("password.json"))
}

pub fn load(path: &Path) -> Result<Store> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!(tr!("No enrollment store found at %1. Run: keyring-unlock enroll", path.display()))
        }
        Err(e) => return Err(e).with_context(|| tr!("Could not read %1", path.display())),
    };
    let store: Store =
        serde_json::from_slice(&raw).with_context(|| tr!("Invalid enrollment store JSON in %1", path.display()))?;
    if store.version != VERSION {
        bail!(tr!("%1: unsupported store version %2", path.display(), store.version));
    }
    Ok(store)
}

fn verify_owner_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir).with_context(|| tr!("Could not write %1", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("Store parent directory must be a real directory, not a symlink");
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        bail!("Store parent directory must be owned by the current user");
    }
    if meta.mode() & 0o022 != 0 {
        bail!("Store parent directory must not be group- or world-writable");
    }
    Ok(())
}

fn random_tmp_path(dir: &Path) -> Result<PathBuf> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| anyhow::anyhow!(tr!("Could not generate random bytes: %1", e)))?;
    let mut name = String::with_capacity(10 + raw.len() * 2 + 4);
    name.push_str(".password.");
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(name, "{byte:02x}");
    }
    name.push_str(".tmp");
    Ok(dir.join(name))
}

/// Save atomically using a randomly named O_EXCL|O_NOFOLLOW temp file with fchmod 0600.
pub fn save(path: &Path, store: &Store) -> Result<()> {
    let dir = path.parent().context(tr!("Store path has no parent directory"))?;
    if dir.as_os_str().is_empty() {
        bail!(tr!("Store path has no parent directory"));
    }
    if fs::symlink_metadata(dir).is_ok() {
        verify_owner_dir(dir)?;
    } else {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        verify_owner_dir(dir)?;
    }
    if let Ok(target_meta) = fs::symlink_metadata(path) {
        if target_meta.file_type().is_symlink() || !target_meta.is_file() {
            bail!("Store path must be a regular file, not a symlink");
        }
    }
    let payload = serde_json::to_vec_pretty(store)?;
    let mut tmp = None;
    let mut file = None;
    for _ in 0..8 {
        let candidate = random_tmp_path(dir)?;
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(opened) => {
                tmp = Some(candidate);
                file = Some(opened);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| tr!("Could not write %1", candidate.display())),
        }
    }
    let (tmp, mut file) = match (tmp, file) {
        (Some(t), Some(f)) => (t, f),
        _ => bail!(tr!("Could not write %1", path.display())),
    };
    let write_res: Result<()> = (|| {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&payload)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| tr!("Could not write %1", path.display()));
    }
    if let Ok(parent_fd) = fs::File::open(dir) {
        let _ = parent_fd.sync_all();
    }
    Ok(())
}

fn cipher(hmac_secret: &[u8]) -> Result<ChaCha20Poly1305> {
    if hmac_secret.len() != 32 {
        bail!(tr!("Invalid hmac-secret length: %1 bytes; expected 32", hmac_secret.len()));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, hmac_secret)
        .expand(HKDF_INFO, key.as_mut())
        .map_err(|_| anyhow::anyhow!(tr!("HKDF key derivation failed")))?;
    Ok(ChaCha20Poly1305::new(&Key::from(*key)))
}

/// Encrypt the password, binding the credential ID as authenticated associated data.
pub fn seal(hmac_secret: &[u8], credential_id: &[u8], password: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!(tr!("Could not generate random bytes: %1", e)))?;
    let ciphertext = cipher(hmac_secret)?
        .encrypt(&Nonce::from(nonce), Payload { msg: password, aad: credential_id })
        .map_err(|_| anyhow::anyhow!(tr!("Password encryption failed")))?;
    Ok((nonce.to_vec(), ciphertext))
}

pub fn open(entry: &Entry, hmac_secret: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let nonce: [u8; 12] = entry
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!(tr!("Entry '%1': invalid nonce length", entry.label)))?;
    let password = cipher(hmac_secret)?
        .decrypt(&Nonce::from(nonce), Payload { msg: &entry.ciphertext, aad: &entry.credential_id })
        .map_err(|_| anyhow::anyhow!(tr!("Could not decrypt password (wrong key or modified enrollment store)")))?;
    Ok(Zeroizing::new(password))
}

mod b64 {
    use super::{Engine, B64};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        B64.decode(text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_zeroizes_on_drop() {
        // The 0.11 dependency makes this opt-in. Keep the previous key-erasure
        // contract checked at compile time when dependency features change.
        fn requires_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        requires_zeroize_on_drop::<ChaCha20Poly1305>();
    }

    #[test]
    fn legacy_010_store_decrypts() {
        // Synthetic v1 fixture generated with chacha20poly1305 0.10.1:
        // hmac-secret=[1;32], nonce=[7;12], existing HKDF info and credential AAD.
        let store: Store = serde_json::from_value(serde_json::json!({
            "version": 1,
            "entries": [{
                "label": "synthetic legacy fixture",
                "created": "2026-01-01 00:00",
                "credential_id": "c3ludGhldGljLWxlZ2FjeS1jcmVkZW50aWFs",
                "salt": B64.encode([7; 32]),
                "nonce": "BwcHBwcHBwcHBwcH",
                "ciphertext": "adLL4WOtnBbVf8f/zx8yUc758zlZvxGtQkPCetp7mwSu50p/EbUD9j8="
            }]
        }))
        .unwrap();
        assert_eq!(store.version, VERSION);
        let entry = &store.entries[0];
        assert_eq!(open(entry, &[1; 32]).unwrap().as_slice(), b"synthetic legacy password");
        assert!(open(entry, &[2; 32]).is_err());
        let mut changed = entry.clone();
        changed.credential_id = b"other".to_vec();
        assert!(open(&changed, &[1; 32]).is_err());
        changed = entry.clone();
        changed.ciphertext[0] ^= 1;
        assert!(open(&changed, &[1; 32]).is_err());
    }

    fn entry(secret: &[u8], cred: &[u8], password: &[u8]) -> Entry {
        let (nonce, ciphertext) = seal(secret, cred, password).unwrap();
        Entry {
            label: "test".into(),
            created: "2026-01-01 00:00".into(),
            credential_id: cred.to_vec(),
            salt: vec![7; 32],
            nonce,
            ciphertext,
            uv: false,
        }
    }

    #[test]
    fn roundtrip() {
        let e = entry(&[1; 32], b"cred", b"123456");
        assert_eq!(open(&e, &[1; 32]).unwrap().as_slice(), b"123456");
        assert!(!e.ciphertext.windows(6).any(|w| w == b"123456"));
    }

    #[test]
    fn wrong_secret_fails() {
        let e = entry(&[1; 32], b"cred", b"123456");
        assert!(open(&e, &[2; 32]).is_err());
    }

    #[test]
    fn swapped_credential_fails() {
        let mut e = entry(&[1; 32], b"cred", b"123456");
        e.credential_id = b"other".to_vec();
        assert!(open(&e, &[1; 32]).is_err());
    }

    #[test]
    fn short_secret_rejected() {
        assert!(seal(&[1; 16], b"cred", b"123456").is_err());
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("keyring-unlock-test-{}", std::process::id()));
        let path = dir.join("password.json");
        let mut store = Store::new();
        store.entries.push(entry(&[3; 32], b"cred", b"654321"));
        save(&path, &store).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&path).unwrap().permissions());
        let loaded = load(&path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(open(&loaded.entries[0], &[3; 32]).unwrap().as_slice(), b"654321");
    }

    #[test]
    fn save_ignores_predictable_tmp_symlink_and_rejects_symlink_dir_and_target() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("keyring-unlock-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();
        let victim = dir.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        let predictable = dir.join("password.json.tmp");
        symlink(&victim, &predictable).unwrap();

        let path = dir.join("password.json");
        let mut store = Store::new();
        let mut e = entry(&[4; 32], b"cred", b"secret-pw");
        e.uv = true;
        store.entries.push(e);
        save(&path, &store).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert!(load(&path).unwrap().entries[0].uv);

        let link_target = dir.join("link.json");
        symlink(&victim, &link_target).unwrap();
        assert!(save(&link_target, &store).is_err());

        let link_dir = dir.join("linkdir");
        symlink(&dir, &link_dir).unwrap();
        assert!(save(&link_dir.join("password.json"), &store).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }
}
