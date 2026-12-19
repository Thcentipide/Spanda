use serde::{Deserialize, Serialize};
use thiserror::Error;
use wm_core::PHash256;
use wm_keys::{ed25519_verify, AuthorityCertificate};

mod signature_serde {
    use serde::de::{self, SeqAccess, Visitor};
    use serde::{self, Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SigVisitor;

        impl<'de> Visitor<'de> for SigVisitor {
            type Value = [u8; 64];

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a 64-byte Ed25519 signature")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                v.try_into().map_err(|_| {
                    E::custom(format!("Expected signature of length 64, got {}", v.len()))
                })
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.visit_bytes(&v)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut arr = [0u8; 64];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(arr)
            }
        }

        deserializer.deserialize_any(SigVisitor)
    }
}

/// A single entry in the transparency ledger representing one watermarked image.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    /// 256-bit pHash of the original image before watermark embedding.
    /// Retained for Layer 3 / Layer 4 seed and payload re-derivation.
    pub phash_original: PHash256,

    /// 256-bit pHash of the watermarked image after embedding.
    pub phash_watermarked: PHash256,

    /// Per-tile 256-bit pHashes computed on the watermarked image (length = tiles_x * tiles_y).
    pub tile_phashes: Vec<PHash256>,

    /// Tile grid column count.
    pub tiles_x: u16,

    /// Tile grid row count.
    pub tiles_y: u16,

    /// Original image width in pixels.
    pub original_width: u32,

    /// Original image height in pixels.
    pub original_height: u32,

    /// Embedding timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: u64,

    /// Ed25519 public key of the embedding device (32 bytes).
    pub device_pub_key: [u8; 32],

    /// Provisioned organization name.
    pub org_name: String,

    /// Ed25519 signature over `to_signing_bytes()`, excluded from the signing payload.
    #[serde(with = "signature_serde")]
    pub device_signature: [u8; 64],

    /// Authority certificate binding the device public key to an organization.
    pub authority_cert: AuthorityCertificate,
}

impl LedgerEntry {
    /// Produces the deterministic canonical byte sequence signed by `K_device_secret`.
    ///
    /// Field order (little-endian integers, `u32` LE length prefixes):
    /// `phash_original (32) || phash_watermarked (32) || len(tile_phashes) || tile_phashes...`
    /// `|| tiles_x (u16) || tiles_y (u16) || original_width (u32) || original_height (u32)`
    /// `|| timestamp_ms (u64) || device_pub_key (32) || len(org_name) || org_name`.
    ///
    /// Excludes `device_signature` and `authority_cert` (independently signed by `K_master_secret`).
    pub fn to_signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            32 + 32
                + 4
                + self.tile_phashes.len() * 32
                + 2
                + 2
                + 4
                + 4
                + 8
                + 32
                + 4
                + self.org_name.len(),
        );
        bytes.extend_from_slice(&self.phash_original.0);
        bytes.extend_from_slice(&self.phash_watermarked.0);
        bytes.extend_from_slice(&(self.tile_phashes.len() as u32).to_le_bytes());
        for ph in &self.tile_phashes {
            bytes.extend_from_slice(&ph.0);
        }
        bytes.extend_from_slice(&self.tiles_x.to_le_bytes());
        bytes.extend_from_slice(&self.tiles_y.to_le_bytes());
        bytes.extend_from_slice(&self.original_width.to_le_bytes());
        bytes.extend_from_slice(&self.original_height.to_le_bytes());
        bytes.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        bytes.extend_from_slice(&self.device_pub_key);
        bytes.extend_from_slice(&(self.org_name.len() as u32).to_le_bytes());
        bytes.extend_from_slice(self.org_name.as_bytes());
        bytes
    }
}

/// Reason a ledger node rejected a submitted entry.
#[derive(Error, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerRejection {
    #[error("certificate signature is invalid against K_master_pub")]
    InvalidCertificateSignature,
    #[error("device certificate has expired")]
    CertificateExpired,
    #[error("device signature is invalid against certificate device_pub")]
    InvalidDeviceSignature,
    #[error("entry device_pub_key does not match certificate device_pub")]
    DeviceKeyMismatch,
    #[error("entry org_name does not match certificate org_name")]
    OrgNameMismatch,
    #[error("entry tile_phashes length does not match tiles_x * tiles_y")]
    InvalidTileGrid,
}

/// Result of Layer 2 ledger authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer2Result {
    Authenticated(LedgerEntry),
    NoMatch,
}

/// Validates a submitted `LedgerEntry` before appending it to the transparency ledger.
pub fn verify_entry_for_acceptance(
    entry: &LedgerEntry,
    k_master_pub: &[u8; 32],
    current_time_ms: u64,
) -> Result<(), LedgerRejection> {
    // 1. Verify certificate signature against K_master_pub.
    let cert_payload = entry.authority_cert.to_signing_bytes();
    if !ed25519_verify(k_master_pub, &cert_payload, &entry.authority_cert.signature) {
        return Err(LedgerRejection::InvalidCertificateSignature);
    }

    // 2. Verify certificate has not expired.
    if entry.authority_cert.expiry_ms < current_time_ms {
        return Err(LedgerRejection::CertificateExpired);
    }

    // 3. Verify device_pub_key and org_name in entry match the master-signed certificate.
    if entry.device_pub_key != entry.authority_cert.device_pub {
        return Err(LedgerRejection::DeviceKeyMismatch);
    }
    if entry.org_name != entry.authority_cert.org_name {
        return Err(LedgerRejection::OrgNameMismatch);
    }

    // 4. Verify tile grid consistency.
    let expected_tiles = (entry.tiles_x as usize).saturating_mul(entry.tiles_y as usize);
    if expected_tiles == 0 || entry.tile_phashes.len() != expected_tiles {
        return Err(LedgerRejection::InvalidTileGrid);
    }

    // 5. Verify device_signature over canonical signing bytes.
    let signing_bytes = entry.to_signing_bytes();
    if !ed25519_verify(
        &entry.authority_cert.device_pub,
        &signing_bytes,
        &entry.device_signature,
    ) {
        return Err(LedgerRejection::InvalidDeviceSignature);
    }

    Ok(())
}

/// Verifies cryptographic signatures on a retrieved ledger entry during Layer 2 verification.
/// Checks cert signature against `k_master_pub`, key binding, historical expiry (`timestamp_ms <= expiry_ms`),
/// and `device_signature` against `cert.device_pub`.
pub fn verify_entry_signatures(entry: &LedgerEntry, k_master_pub: &[u8; 32]) -> bool {
    let cert_valid = ed25519_verify(
        k_master_pub,
        &entry.authority_cert.to_signing_bytes(),
        &entry.authority_cert.signature,
    );
    if !cert_valid {
        return false;
    }
    if entry.device_pub_key != entry.authority_cert.device_pub {
        return false;
    }
    if entry.org_name != entry.authority_cert.org_name {
        return false;
    }
    if entry.timestamp_ms > entry.authority_cert.expiry_ms {
        return false;
    }
    ed25519_verify(
        &entry.authority_cert.device_pub,
        &entry.to_signing_bytes(),
        &entry.device_signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use wm_keys::{
        derive_device_key, derive_device_pub, ed25519_sign, generate_device_certificate,
        generate_master_keypair,
    };

    fn make_signed_entry(expiry_ms: u64, timestamp_ms: u64) -> ([u8; 32], LedgerEntry) {
        let (master_priv, master_pub) = generate_master_keypair();
        let device_id = b"dev-test-01";
        let nonce = [11u8; 32];
        let dev_priv = derive_device_key(&master_priv, device_id, &nonce);
        let dev_pub = derive_device_pub(&dev_priv);
        let cert = generate_device_certificate(
            &master_priv,
            &dev_pub,
            "Aluvex Labs",
            device_id,
            expiry_ms,
            &nonce,
        );
        let mut entry = LedgerEntry {
            phash_original: PHash256([1u8; 32]),
            phash_watermarked: PHash256([2u8; 32]),
            tile_phashes: vec![PHash256([3u8; 32]), PHash256([4u8; 32])],
            tiles_x: 2,
            tiles_y: 1,
            original_width: 512,
            original_height: 256,
            timestamp_ms,
            device_pub_key: dev_pub.0,
            org_name: cert.org_name.clone(),
            device_signature: [0u8; 64],
            authority_cert: cert,
        };
        entry.device_signature = ed25519_sign(&dev_priv.0, &entry.to_signing_bytes());
        (master_pub.0, entry)
    }

    #[test]
    fn test_signing_bytes_deterministic_and_excludes_signature() {
        let (_k_pub, mut entry) = make_signed_entry(2_000_000, 1_000_000);
        let b1 = entry.to_signing_bytes();
        entry.device_signature[0] ^= 0xFF;
        let b2 = entry.to_signing_bytes();
        assert_eq!(b1, b2);

        entry.timestamp_ms += 1;
        assert_ne!(b1, entry.to_signing_bytes());
    }

    #[test]
    fn test_verify_entry_for_acceptance_and_rejections() {
        let (k_pub, entry) = make_signed_entry(2_000_000, 1_000_000);
        assert!(verify_entry_for_acceptance(&entry, &k_pub, 1_500_000).is_ok());
        assert!(verify_entry_signatures(&entry, &k_pub));

        // Wrong master key
        let wrong_pub = [9u8; 32];
        assert_eq!(
            verify_entry_for_acceptance(&entry, &wrong_pub, 1_500_000),
            Err(LedgerRejection::InvalidCertificateSignature)
        );
        assert!(!verify_entry_signatures(&entry, &wrong_pub));

        // Expired certificate
        assert_eq!(
            verify_entry_for_acceptance(&entry, &k_pub, 2_500_000),
            Err(LedgerRejection::CertificateExpired)
        );

        // Device key mismatch
        let mut mismatch = entry.clone();
        mismatch.device_pub_key[0] ^= 1;
        assert_eq!(
            verify_entry_for_acceptance(&mismatch, &k_pub, 1_500_000),
            Err(LedgerRejection::DeviceKeyMismatch)
        );

        // Organization name mismatch (even if re-signed by the valid device key)
        let mut org_mismatch = entry.clone();
        org_mismatch.org_name = "Other Org".to_string();
        assert_eq!(
            verify_entry_for_acceptance(&org_mismatch, &k_pub, 1_500_000),
            Err(LedgerRejection::OrgNameMismatch)
        );
        assert!(!verify_entry_signatures(&org_mismatch, &k_pub));

        // Invalid device signature
        let mut bad_sig = entry.clone();
        bad_sig.device_signature[0] ^= 1;
        assert_eq!(
            verify_entry_for_acceptance(&bad_sig, &k_pub, 1_500_000),
            Err(LedgerRejection::InvalidDeviceSignature)
        );

        // Mismatched tile grid
        let mut bad_grid = entry;
        bad_grid.tiles_y = 2;
        assert_eq!(
            verify_entry_for_acceptance(&bad_grid, &k_pub, 1_500_000),
            Err(LedgerRejection::InvalidTileGrid)
        );
    }
}
