use crate::client::LedgerError;
use crate::entry::LedgerEntry;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Serializes a `LedgerEntry` into CBOR bytes (used for Merkle leaf hashing and wire format).
pub fn serialize_entry_cbor(entry: &LedgerEntry) -> Result<Vec<u8>, LedgerError> {
    let mut buf = Vec::new();
    ciborium::into_writer(entry, &mut buf)
        .map_err(|e| LedgerError::Serialization(e.to_string()))?;
    Ok(buf)
}

/// Deserializes a `LedgerEntry` from CBOR bytes.
pub fn deserialize_entry_cbor(bytes: &[u8]) -> Result<LedgerEntry, LedgerError> {
    ciborium::from_reader(bytes).map_err(|e| LedgerError::Serialization(e.to_string()))
}

/// Serializes a `LedgerEntry` into JSON.
pub fn serialize_entry_json(entry: &LedgerEntry) -> Result<String, LedgerError> {
    serde_json::to_string(entry).map_err(|e| LedgerError::Serialization(e.to_string()))
}

/// Deserializes a `LedgerEntry` from JSON.
pub fn deserialize_entry_json(json: &str) -> Result<LedgerEntry, LedgerError> {
    serde_json::from_str(json).map_err(|e| LedgerError::Serialization(e.to_string()))
}

/// Computes `SHA256(CBOR(entry))` as the Merkle tree leaf hash.
pub fn hash_entry_cbor(entry: &LedgerEntry) -> Result<[u8; 32], LedgerError> {
    let bytes = serialize_entry_cbor(entry)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.into())
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// Decodes a hexadecimal string into raw bytes.
pub fn hex_to_bytes(hex_str: &str) -> Result<Vec<u8>, LedgerError> {
    let s = hex_str.trim();
    if s.len() % 2 != 0 {
        return Err(LedgerError::InvalidInput("Hex string must have even length".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|e| LedgerError::InvalidInput(format!("Invalid hex at byte {}: {}", i / 2, e)))?;
        out.push(byte);
    }
    Ok(out)
}

/// Loads a 32-byte key from a file accepting either 32 raw bytes or a 64-character hex string.
pub fn load_key32_from_file(path: &Path) -> Result<[u8; 32], LedgerError> {
    let raw = std::fs::read(path)?;
    if raw.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| LedgerError::InvalidInput("Key file must be 32 raw bytes or 64 hex chars".into()))?;
    let decoded = hex_to_bytes(text)?;
    decoded
        .try_into()
        .map_err(|_| LedgerError::InvalidInput("Decoded hex key must be exactly 32 bytes".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wm_core::PHash256;
    use wm_keys::{
        derive_device_key, derive_device_pub, ed25519_sign, generate_device_certificate,
        generate_master_keypair,
    };

    fn sample_entry() -> LedgerEntry {
        let (master_priv, _) = generate_master_keypair();
        let dev_priv = derive_device_key(&master_priv, b"dev-1", &[7u8; 32]);
        let dev_pub = derive_device_pub(&dev_priv);
        let cert = generate_device_certificate(
            &master_priv,
            &dev_pub,
            "Aluvex",
            b"dev-1",
            9_999_999_999_999,
            &[7u8; 32],
        );
        let mut entry = LedgerEntry {
            phash_original: PHash256([10u8; 32]),
            phash_watermarked: PHash256([20u8; 32]),
            tile_phashes: vec![PHash256([30u8; 32])],
            tiles_x: 1,
            tiles_y: 1,
            original_width: 256,
            original_height: 256,
            timestamp_ms: 1_700_000_000_000,
            device_pub_key: dev_pub.0,
            org_name: "Aluvex".to_string(),
            device_signature: [0u8; 64],
            authority_cert: cert,
        };
        entry.device_signature = ed25519_sign(&dev_priv.0, &entry.to_signing_bytes());
        entry
    }

    #[test]
    fn test_cbor_and_json_round_trip() {
        let entry = sample_entry();

        let cbor = serialize_entry_cbor(&entry).unwrap();
        let from_cbor = deserialize_entry_cbor(&cbor).unwrap();
        assert_eq!(entry, from_cbor);

        let json = serialize_entry_json(&entry).unwrap();
        let from_json = deserialize_entry_json(&json).unwrap();
        assert_eq!(entry, from_json);

        let h1 = hash_entry_cbor(&entry).unwrap();
        let h2 = hash_entry_cbor(&from_json).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_hex_round_trip() {
        let bytes = [0x00u8, 0xab, 0xcd, 0xef, 0x12];
        let hex = bytes_to_hex(&bytes);
        assert_eq!(hex, "00abcdef12");
        assert_eq!(hex_to_bytes(&hex).unwrap(), bytes);
    }
}
