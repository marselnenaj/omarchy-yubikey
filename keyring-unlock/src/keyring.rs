//! GNOME Keyring access over D-Bus. Unlike `gnome-keyring-daemon --unlock`,
//! which targets the login keyring, `UnlockWithMasterPassword` accepts any collection.

use anyhow::{Context, Result};
use std::collections::HashMap;
use zbus::{block_on, Connection, Proxy};
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant, Variant};
use zeroize::Zeroizing;

#[path = "keyring_crypto.rs"]
mod crypto;
use crypto::{DhKeyPair, SessionCipher};

const DEST: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const GNOME: &str = "org.gnome.keyring.InternalUnsupportedGuiltRiddenInterface";

pub struct Keyring {
    conn: Connection,
}

pub struct Collection {
    pub path: OwnedObjectPath,
    pub label: String,
}

/// An item and its secret, suitable for copying to another collection.
pub struct Item {
    pub label: String,
    pub attributes: HashMap<String, String>,
    pub secret: Zeroizing<Vec<u8>>,
    pub content_type: String,
}

type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

// zbus 6 has an async API. Keep the CLI synchronous using its supported
// block_on entry point; each bus operation completes before returning.
struct BlockingProxy<'a>(Proxy<'a>);

impl BlockingProxy<'_> {
    fn call<B, R>(&self, method: &str, body: &B) -> zbus::Result<R>
    where
        B: serde::Serialize + zbus::DynamicType,
        R: for<'d> zbus::wire::DynamicDeserialize<'d>,
    {
        block_on(self.0.call(method, body))
    }

    fn get_property<T>(&self, name: &str) -> zbus::Result<T>
    where
        T: serde::de::DeserializeOwned + zbus::Type,
    {
        block_on(self.0.get_property(name))
    }
}

impl Keyring {
    /// Connect to the user session bus; service calls can activate the keyring daemon.
    pub fn connect() -> Result<Self> {
        let conn = block_on(Connection::session()).context(tr!("Could not connect to the session bus"))?;
        Ok(Keyring { conn })
    }

    fn proxy<'a>(&'a self, path: &'a str, iface: &'a str) -> Result<BlockingProxy<'a>> {
        block_on(Proxy::new(&self.conn, DEST, path, iface))
            .map(BlockingProxy)
            .context(tr!("Could not connect to Secret Service"))
    }

    /// Resolve the default collection used by browsers to store secrets.
    pub fn default_collection(&self) -> Result<Collection> {
        let path: OwnedObjectPath = self
            .proxy(SERVICE_PATH, SERVICE)?
            .call("ReadAlias", &("default",))
            .context(tr!("ReadAlias(default) failed"))?;
        if path.as_str() == "/" {
            anyhow::bail!(tr!("No default keyring is configured"));
        }
        self.collection(path)
    }

    /// List persistent collections, excluding the transient session collection.
    pub fn collections(&self) -> Result<Vec<Collection>> {
        let paths: Vec<OwnedObjectPath> = self.proxy(SERVICE_PATH, SERVICE)?.get_property("Collections")?;
        paths.into_iter().filter(|p| !p.as_str().ends_with("/session")).map(|p| self.collection(p)).collect()
    }

    fn collection(&self, path: OwnedObjectPath) -> Result<Collection> {
        let label: String = self.proxy(path.as_str(), COLLECTION)?.get_property("Label")?;
        Ok(Collection { path, label })
    }

    pub fn locked(&self, collection: &Collection) -> Result<bool> {
        Ok(self.proxy(collection.path.as_str(), COLLECTION)?.get_property("Locked")?)
    }

    pub fn lock(&self, collection: &Collection) -> Result<()> {
        let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = self
            .proxy(SERVICE_PATH, SERVICE)?
            .call("Lock", &(vec![ObjectPath::from(&collection.path)],))
            .with_context(|| tr!("Could not lock keyring '%1'", collection.label))?;
        if prompt.as_str() != "/" || !self.locked(collection)? {
            anyhow::bail!(tr!("Keyring '%1' did not lock", collection.label));
        }
        Ok(())
    }

    /// Open a DH-encrypted Secret Service session (`dh-ietf1024-sha256-aes128-cbc-pkcs7`)
    /// so passwords and migrated secrets are never sent in plaintext on D-Bus.
    fn with_session<T>(&self, run: impl FnOnce(&OwnedObjectPath, &SessionCipher) -> Result<T>) -> Result<T> {
        let dh = DhKeyPair::generate()?;
        let (output, session): (OwnedVariant, OwnedObjectPath) = self
            .proxy(SERVICE_PATH, SERVICE)?
            .call("OpenSession", &(crypto::ALGORITHM, Variant::from(dh.public_bytes())))
            .context(tr!("OpenSession failed"))?;
        let server_pub = <Vec<u8>>::try_from(output).context(tr!("OpenSession failed"))?;
        let result = dh.derive_cipher(&server_pub).and_then(|cipher| run(&session, &cipher));
        let _: zbus::Result<()> = self.proxy(session.as_str(), "org.freedesktop.Secret.Session")?.call("Close", &());
        result
    }

    /// Unlock a collection using its password over an encrypted Secret Service session.
    pub fn unlock(&self, collection: &Collection, password: &[u8]) -> Result<()> {
        self.with_session(|session, cipher| {
            let (iv, encrypted) = cipher.encrypt(password)?;
            let master = (ObjectPath::from(session), iv, encrypted, "text/plain");
            let result: zbus::Result<()> = self
                .proxy(SERVICE_PATH, GNOME)?
                .call("UnlockWithMasterPassword", &(ObjectPath::from(&collection.path), master));
            result.with_context(|| tr!("Could not unlock keyring '%1' (check the password)", collection.label))
        })
    }

    /// Read all items and their secrets from an unlocked collection.
    pub fn items(&self, collection: &Collection) -> Result<Vec<Item>> {
        let paths: Vec<OwnedObjectPath> = self.proxy(collection.path.as_str(), COLLECTION)?.get_property("Items")?;
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut decrypted: HashMap<OwnedObjectPath, (Zeroizing<Vec<u8>>, String)> =
            self.with_session(|session, cipher| {
                let secrets: HashMap<OwnedObjectPath, Secret> = self
                    .proxy(SERVICE_PATH, SERVICE)?
                    .call("GetSecrets", &(&paths, ObjectPath::from(session)))
                    .with_context(|| tr!("Could not read secrets from keyring '%1'", collection.label))?;
                let mut plain = HashMap::with_capacity(secrets.len());
                for (path, (_, iv, ciphertext, content_type)) in secrets {
                    plain.insert(path, (cipher.decrypt(&iv, &ciphertext)?, content_type));
                }
                Ok(plain)
            })?;
        let mut items = Vec::new();
        for path in paths {
            let item = self.proxy(path.as_str(), ITEM)?;
            let (secret, content_type) =
                decrypted.remove(&path).with_context(|| tr!("No secret returned for %1", path.as_str()))?;
            items.push(Item {
                label: item.get_property("Label")?,
                attributes: item.get_property("Attributes")?,
                secret,
                content_type,
            });
        }
        Ok(items)
    }

    /// Check whether a collection contains an item with exactly these attributes.
    pub fn contains(&self, collection: &Collection, attributes: &HashMap<String, String>) -> Result<bool> {
        if attributes.is_empty() {
            return Ok(false);
        }
        let found: Vec<OwnedObjectPath> =
            self.proxy(collection.path.as_str(), COLLECTION)?.call("SearchItems", &(attributes,))?;
        for path in found {
            let existing: HashMap<String, String> = self.proxy(path.as_str(), ITEM)?.get_property("Attributes")?;
            if existing == *attributes {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn add(&self, collection: &Collection, item: &Item) -> Result<()> {
        self.with_session(|session, cipher| {
            let properties = HashMap::from([
                ("org.freedesktop.Secret.Item.Label", Variant::from(item.label.as_str())),
                ("org.freedesktop.Secret.Item.Attributes", Variant::from(item.attributes.clone())),
            ]);
            let (iv, encrypted) = cipher.encrypt(item.secret.as_slice())?;
            let secret = (ObjectPath::from(session), iv, encrypted, item.content_type.as_str());
            let _: (OwnedObjectPath, OwnedObjectPath) = self
                .proxy(collection.path.as_str(), COLLECTION)?
                .call("CreateItem", &(properties, secret, false))
                .with_context(|| tr!("Could not copy item '%1'", item.label))?;
            Ok(())
        })
    }

    /// Delete a collection only if the daemon does not require an interactive prompt.
    pub fn delete(&self, collection: &Collection) -> Result<()> {
        let prompt: OwnedObjectPath = self
            .proxy(collection.path.as_str(), COLLECTION)?
            .call("Delete", &())
            .with_context(|| tr!("Could not delete keyring '%1'", collection.label))?;
        if prompt.as_str() != "/" {
            anyhow::bail!(tr!(
                "Keyring '%1': deletion requires confirmation; collection was not deleted",
                collection.label
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "keyring_tests.rs"]
mod tests;
