//! Vectors for blob encryption.

use latch_crypto::blob;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fixtures;
use crate::manual;
use crate::parts::{crypto_error_name, join, unhex, unhex_n, Part, Parts};

/// Contents of `vectors/blob.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Blobs that MUST open.
    pub vectors: Vec<BlobVector>,
    /// Blobs that MUST NOT open.
    pub rejections: Vec<BlobRejection>,
}

/// One encrypted blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The blob's 32-byte key (fake).
    pub key_hex: String,
    /// The 24-byte nonce (fixed for the vector).
    pub nonce_hex: String,
    /// The associated data, the same for every blob.
    pub associated_data_hex: String,
    /// The plaintext.
    pub plaintext_hex: String,
    /// The plaintext as text, when it is text.
    pub plaintext_text: Option<String>,
    /// The stored bytes, split into nonce, ciphertext and tag.
    pub ciphertext_parts: Vec<Part>,
    /// The stored bytes.
    pub ciphertext_hex: String,
    /// SHA-256 of the stored bytes.
    pub ciphertext_sha256_hex: String,
}

/// One blob that must be refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The key given to `open`.
    pub key_hex: String,
    /// The stored bytes given to `open`.
    pub ciphertext_hex: String,
    /// The error `open` returns.
    pub expected_error: String,
}

/// Key of the example blob.
pub const KEY: [u8; 32] = [0x0b; 32];

/// The example blob as stored: nonce, ciphertext, tag.
pub fn sample_ciphertext() -> Vec<u8> {
    blob::seal_with(&KEY, &fixtures::counting(0xc0), fixtures::SAMPLE_DIFF.as_bytes()).into_ciphertext()
}

fn vector(name: &str, description: &str, plaintext: &[u8]) -> BlobVector {
    let nonce: [u8; 24] = fixtures::counting(0xc0);
    let ciphertext = blob::seal_with(&KEY, &nonce, plaintext).into_ciphertext();
    let split = ciphertext.len() - 16;
    let parts = Parts::new()
        .raw("nonce", &ciphertext[..24])
        .raw("ciphertext", &ciphertext[24..split])
        .raw("tag", &ciphertext[split..]);
    BlobVector {
        name: name.into(),
        description: description.into(),
        key_hex: hex::encode(KEY),
        nonce_hex: hex::encode(nonce),
        associated_data_hex: hex::encode(manual::BLOB_AAD),
        plaintext_hex: hex::encode(plaintext),
        plaintext_text: String::from_utf8(plaintext.to_vec()).ok(),
        ciphertext_parts: parts.into_vec(),
        ciphertext_sha256_hex: hex::encode(Sha256::digest(&ciphertext)),
        ciphertext_hex: hex::encode(ciphertext),
    }
}

/// Builds the file.
pub fn generate() -> BlobFile {
    let good = sample_ciphertext();
    let reject = |name: &str, description: &str, key: &[u8], ciphertext: Vec<u8>, expected_error: &str| BlobRejection {
        name: name.into(),
        description: description.into(),
        key_hex: hex::encode(key),
        ciphertext_hex: hex::encode(ciphertext),
        expected_error: expected_error.into(),
    };
    let flipped = |index: usize| {
        let mut bad = good.clone();
        bad[index] ^= 0x01;
        bad
    };
    BlobFile {
        description: "Encryption of diffs stored on the relay (docs/protocol/03-envelope.md, section Blobs).".into(),
        notes: vec![
            "A stored blob is a 24-byte nonce followed by XChaCha20-Poly1305(key, nonce, plaintext, associated data)."
                .into(),
            "The associated data is the 13 ASCII bytes `latch/v0/blob`, with no terminating zero byte.".into(),
            "A real blob has a random key and a random nonce. These have fixed ones, so that the ciphertext can be \
             compared byte for byte."
                .into(),
            "All keys are fake test values.".into(),
        ],
        vectors: vec![
            vector("diff", "A small unified diff.", fixtures::SAMPLE_DIFF.as_bytes()),
            vector("empty", "An empty plaintext gives a 40-byte blob: nonce and tag.", b""),
        ],
        rejections: vec![
            reject("nonce_altered", "One bit of the nonce is flipped.", &KEY, flipped(0), "authentication"),
            reject("ciphertext_altered", "One bit of the ciphertext is flipped.", &KEY, flipped(24), "authentication"),
            reject("tag_altered", "One bit of the tag is flipped.", &KEY, flipped(good.len() - 1), "authentication"),
            reject("other_key", "The key differs.", &[0x0c; 32], good.clone(), "authentication"),
            reject("short_key", "The key is 31 bytes.", &KEY[..31], good.clone(), "key"),
            reject(
                "too_short",
                "39 bytes: one less than a nonce and a tag.",
                &KEY,
                good[..39].to_vec(),
                "envelope: blob is too short",
            ),
        ],
    }
}

/// Checks every case in the file against `latch-crypto`.
pub fn verify(file: &BlobFile) -> Result<(), String> {
    for v in &file.vectors {
        let key: [u8; 32] = unhex_n(&v.key_hex)?;
        let plaintext = unhex(&v.plaintext_hex)?;
        let ciphertext = unhex(&v.ciphertext_hex)?;
        if join(&v.ciphertext_parts)? != ciphertext {
            return Err(format!("{}: parts do not join to the ciphertext", v.name));
        }
        let nonce: [u8; 24] = unhex_n(&v.nonce_hex)?;
        let sealed = blob::seal_with(&key, &nonce, &plaintext);
        if sealed.ciphertext != ciphertext || sealed.key() != &key {
            return Err(format!("{}: the library seals to another ciphertext", v.name));
        }
        if hex::encode(sealed.ciphertext_sha256) != v.ciphertext_sha256_hex {
            return Err(format!("{}: the library gives another hash", v.name));
        }
        // The construction in the specification, written a second time.
        if manual::seal_blob(&key, &nonce, &plaintext) != ciphertext {
            return Err(format!("{}: the documented construction gives another ciphertext", v.name));
        }
        if unhex(&v.associated_data_hex)? != manual::BLOB_AAD {
            return Err(format!("{}: associated data differs", v.name));
        }
        if hex::encode(Sha256::digest(&ciphertext)) != v.ciphertext_sha256_hex {
            return Err(format!("{}: hash differs", v.name));
        }
        let opened = blob::open(&key, &ciphertext).map_err(|e| format!("{}: library cannot open: {e}", v.name))?;
        if opened != plaintext {
            return Err(format!("{}: library opened another plaintext", v.name));
        }
        if v.plaintext_text.as_ref().is_some_and(|text| text.as_bytes() != plaintext) {
            return Err(format!("{}: plaintext_text differs from plaintext_hex", v.name));
        }
    }
    for r in &file.rejections {
        match blob::open(&unhex(&r.key_hex)?, &unhex(&r.ciphertext_hex)?) {
            Ok(_) => return Err(format!("{}: opened, but must be refused", r.name)),
            Err(e) if crypto_error_name(&e) == r.expected_error => {}
            Err(e) => {
                return Err(format!(
                    "{}: refused with {}, expected {}",
                    r.name,
                    crypto_error_name(&e),
                    r.expected_error
                ))
            }
        }
    }
    // The library's own output must have the same shape and open again.
    let sealed = blob::seal(b"round trip");
    if sealed.ciphertext.len() != 24 + 10 + 16
        || Sha256::digest(&sealed.ciphertext).as_slice() != sealed.ciphertext_sha256
        || blob::open(sealed.key(), &sealed.ciphertext).as_deref() != Ok(b"round trip".as_slice())
    {
        return Err("the library's sealed blob does not have the documented shape".into());
    }
    // A random key and nonce each time: two blobs never share either.
    let again = blob::seal(b"round trip");
    if again.key() == sealed.key() || again.ciphertext[..24] == sealed.ciphertext[..24] {
        return Err("the library reused a blob key or nonce".into());
    }
    Ok(())
}
