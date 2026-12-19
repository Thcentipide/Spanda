use image::{DynamicImage, Rgb, RgbImage};
use std::collections::HashSet;
use wm_core::{
    chacha20_select_coefficients, compute_grid, compute_phash256, compute_spreading_seed,
    dct_8x8, extract_8x8_block, extract_grid_metadata_from_bytes, extract_tile_at,
    extract_tile_y_channel, generate_payload, hamming_distance, qim_decode_single, rgb_to_ycbcr,
    zigzag_to_rowcol, PHash256, TILE_SIZE,
};
use wm_keys::{derive_device_key, hmac_sha256, MasterPrivateKey};
use wm_ledger::{
    query_by_tile_hashes, verify_entry_signatures, LedgerClient, LedgerEntry,
    DEFAULT_MAX_HAMMING_DISTANCE,
};

/// Default compiled-in master public key (`K_master_pub.const` at workspace root).
/// Overridable at runtime via `--master-pub <path>`.
pub const DEFAULT_MASTER_PUB: [u8; 32] = *include_bytes!("../../../K_master_pub.const");

/// Batch size for grouping tile pHashes per HTTP query during Stage 0/1/2 searches.
const QUERY_BATCH_SIZE: usize = 16;

/// Maximum number of unique in-bounds tile positions inspected during Stage 0 metadata fast-path.
/// Bounds CPU and ledger query work against crafted metadata chunks in untrusted images.
pub const MAX_STAGE0_POSITIONS: usize = 64;

/// Successful Layer 2 authentication match along with the search stage that found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer2Match {
    pub entry: LedgerEntry,
    pub stage: String,
}

/// Options controlling Layer 2 tile search behavior.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyLayer2Options {
    /// Enable opt-in Stage 2 rotation fallback (16px stride × 24 candidate angles).
    pub enable_rotation: bool,
}

/// Result for a single tile during Layer 3 / Layer 4 payload extraction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TileResult {
    pub tile_idx: u32,
    pub match_count: u32,
    pub avg_confidence: f64,
}

/// Result of Layer 3 device-key extraction or Layer 4 authority extraction.
#[derive(Debug, Clone, PartialEq)]
pub struct ExtractionResult {
    pub tile_results: Vec<TileResult>,
    pub phash_used: PHash256,
}

/// Stage 1 default offset generator: 8px stride across `[0, 256)` (`32 × 32 = 1,024` offsets).
pub fn search_offsets_8px() -> Vec<(u32, u32)> {
    let mut offsets = Vec::with_capacity(1024);
    for y in (0..256).step_by(8) {
        for x in (0..256).step_by(8) {
            offsets.push((x, y));
        }
    }
    offsets
}

/// Stage 2 rotation fallback offset generator: 16px stride across `[0, 256)` (`16 × 16 = 256` offsets).
pub fn search_offsets_16px() -> Vec<(u32, u32)> {
    let mut offsets = Vec::with_capacity(256);
    for y in (0..256).step_by(16) {
        for x in (0..256).step_by(16) {
            offsets.push((x, y));
        }
    }
    offsets
}

/// Candidate rotation angles for Stage 2 fallback: 4 cardinal + 20 fine steps (`-5..+5°` by `0.5°`).
pub fn get_rotation_candidates() -> Vec<f64> {
    vec![
        0.0, 90.0, 180.0, 270.0, -5.0, -4.5, -4.0, -3.5, -3.0, -2.5, -2.0, -1.5, -1.0, -0.5, 0.5,
        1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 4.5, 5.0,
    ]
}

/// Rotates an image clockwise by `angle_deg` degrees around its center using exact pixel ops
/// for cardinal angles and bilinear interpolation for arbitrary fine angles.
pub fn rotate_image(image: &DynamicImage, angle_deg: f64) -> DynamicImage {
    let normalized = angle_deg.rem_euclid(360.0);
    if normalized == 0.0 {
        return image.clone();
    }
    if (normalized - 90.0).abs() < 1e-9 {
        return image.rotate90();
    }
    if (normalized - 180.0).abs() < 1e-9 {
        return image.rotate180();
    }
    if (normalized - 270.0).abs() < 1e-9 {
        return image.rotate270();
    }

    let rgb = image.to_rgb8();
    let (w, h) = (rgb.width(), rgb.height());
    let mut out = RgbImage::new(w, h);
    let cx = (w as f64 - 1.0) / 2.0;
    let cy = (h as f64 - 1.0) / 2.0;
    let rad = -normalized.to_radians();
    let cos_a = rad.cos();
    let sin_a = rad.sin();

    for y in 0..h {
        let dy = y as f64 - cy;
        for x in 0..w {
            let dx = x as f64 - cx;
            let sx = cos_a * dx - sin_a * dy + cx;
            let sy = sin_a * dx + cos_a * dy + cy;

            if sx >= 0.0 && sy >= 0.0 && sx <= (w - 1) as f64 && sy <= (h - 1) as f64 {
                let x0 = sx.floor() as u32;
                let y0 = sy.floor() as u32;
                let x1 = (x0 + 1).min(w - 1);
                let y1 = (y0 + 1).min(h - 1);
                let tx = sx - x0 as f64;
                let ty = sy - y0 as f64;

                let p00 = rgb.get_pixel(x0, y0);
                let p10 = rgb.get_pixel(x1, y0);
                let p01 = rgb.get_pixel(x0, y1);
                let p11 = rgb.get_pixel(x1, y1);

                let mut px = [0u8; 3];
                for c in 0..3 {
                    let v = (1.0 - tx) * (1.0 - ty) * p00[c] as f64
                        + tx * (1.0 - ty) * p10[c] as f64
                        + (1.0 - tx) * ty * p01[c] as f64
                        + tx * ty * p11[c] as f64;
                    px[c] = v.round().clamp(0.0, 255.0) as u8;
                }
                out.put_pixel(x, y, Rgb(px));
            }
        }
    }

    DynamicImage::ImageRgb8(out)
}

/// Returns true iff at least one tile pHash in `entry` lies within `max_distance`
/// Hamming bits of at least one queried hash in `hashes`.
pub fn entry_matches_queried_hashes(
    entry: &LedgerEntry,
    hashes: &[PHash256],
    max_distance: u32,
) -> bool {
    entry.tile_phashes.iter().any(|eh| {
        hashes
            .iter()
            .any(|qh| hamming_distance(eh, qh) <= max_distance)
    })
}

async fn query_and_verify_batch(
    hashes: &[PHash256],
    ledger_client: &LedgerClient,
    k_master_pub: &[u8; 32],
) -> Option<LedgerEntry> {
    if hashes.is_empty() {
        return None;
    }
    if let Ok(entries) = query_by_tile_hashes(hashes, ledger_client, 5).await {
        for entry in entries {
            if entry_matches_queried_hashes(&entry, hashes, DEFAULT_MAX_HAMMING_DISTANCE)
                && verify_entry_signatures(&entry, k_master_pub)
            {
                return Some(entry);
            }
        }
    }
    None
}

/// Runs Layer 2 ledger authentication with Stage 0 (metadata fast-path), Stage 1
/// (default 8px stride search), and optional Stage 2 (16px stride × 24 angles rotation fallback).
pub async fn verify_layer2(
    image: &DynamicImage,
    raw_file_bytes: Option<&[u8]>,
    k_master_pub: &[u8; 32],
    ledger_client: &LedgerClient,
    opts: VerifyLayer2Options,
) -> Option<Layer2Match> {
    // Stage 0: Bounded metadata fast-path (PNG tEXt or JPEG COM).
    if let Some(bytes) = raw_file_bytes {
        if let Some(grid_meta) = extract_grid_metadata_from_bytes(bytes) {
            if grid_meta.tile_size == TILE_SIZE {
                let mut seen = HashSet::new();
                let mut batch = Vec::with_capacity(QUERY_BATCH_SIZE);
                let mut checked = 0usize;
                for &[x, y] in &grid_meta.positions {
                    if checked >= MAX_STAGE0_POSITIONS {
                        break;
                    }
                    if !seen.insert([x, y]) {
                        continue;
                    }
                    if let Some(tile) = extract_tile_at(image, (x, y)) {
                        checked += 1;
                        batch.push(compute_phash256(&tile));
                        if batch.len() >= QUERY_BATCH_SIZE {
                            if let Some(entry) =
                                query_and_verify_batch(&batch, ledger_client, k_master_pub).await
                            {
                                return Some(Layer2Match {
                                    entry,
                                    stage: "metadata-fast-path".to_string(),
                                });
                            }
                            batch.clear();
                        }
                    }
                }
                if let Some(entry) =
                    query_and_verify_batch(&batch, ledger_client, k_master_pub).await
                {
                    return Some(Layer2Match {
                        entry,
                        stage: "metadata-fast-path".to_string(),
                    });
                }
            }
        }
    }

    // Stage 1: Default 8px stride search across candidate tile offsets.
    let mut batch = Vec::with_capacity(QUERY_BATCH_SIZE);
    for offset in search_offsets_8px() {
        if let Some(tile) = extract_tile_at(image, offset) {
            batch.push(compute_phash256(&tile));
            if batch.len() >= QUERY_BATCH_SIZE {
                if let Some(entry) =
                    query_and_verify_batch(&batch, ledger_client, k_master_pub).await
                {
                    return Some(Layer2Match {
                        entry,
                        stage: "stride-8px".to_string(),
                    });
                }
                batch.clear();
            }
        }
    }
    if let Some(entry) = query_and_verify_batch(&batch, ledger_client, k_master_pub).await {
        return Some(Layer2Match {
            entry,
            stage: "stride-8px".to_string(),
        });
    }

    // Stage 2: Opt-in rotation fallback (16px stride × 24 candidate angles).
    if opts.enable_rotation {
        for angle in get_rotation_candidates() {
            let rotated = rotate_image(image, angle);
            let mut r_batch = Vec::with_capacity(QUERY_BATCH_SIZE);
            for offset in search_offsets_16px() {
                if let Some(tile) = extract_tile_at(&rotated, offset) {
                    r_batch.push(compute_phash256(&tile));
                    if r_batch.len() >= QUERY_BATCH_SIZE {
                        if let Some(entry) =
                            query_and_verify_batch(&r_batch, ledger_client, k_master_pub).await
                        {
                            return Some(Layer2Match {
                                entry,
                                stage: format!("rotation-fallback({:.1}deg)", angle),
                            });
                        }
                        r_batch.clear();
                    }
                }
            }
            if let Some(entry) =
                query_and_verify_batch(&r_batch, ledger_client, k_master_pub).await
            {
                return Some(Layer2Match {
                    entry,
                    stage: format!("rotation-fallback({:.1}deg)", angle),
                });
            }
        }
    }

    None
}

/// Layer 3: Extracts and verifies per-tile 256-bit DCT payload using `k_device_secret`.
///
/// Uses `phash_original` (typically from the matched `LedgerEntry`) when provided so that
/// HMAC-SHA256 seed and payload derivation are immune to post-watermark pHash drift.
pub fn extract_watermark_device(
    image: &DynamicImage,
    k_device_secret: &[u8; 32],
    phash_original: Option<PHash256>,
    delta_dct: f64,
) -> Option<ExtractionResult> {
    let grid = compute_grid(image.width(), image.height())?;
    let phash_used = phash_original.unwrap_or_else(|| compute_phash256(image));
    let spreading_seed = compute_spreading_seed(k_device_secret, &phash_used);
    let expected_payload = generate_payload(k_device_secret, &phash_used);

    let ycbcr = rgb_to_ycbcr(image);
    let mut tile_results = Vec::with_capacity(grid.total_tiles as usize);

    for tile_idx in 0..grid.total_tiles {
        let tx = (tile_idx % grid.tiles_x) * TILE_SIZE;
        let ty = (tile_idx / grid.tiles_x) * TILE_SIZE;
        let tile_y = extract_tile_y_channel(&ycbcr, tx, ty);

        let mut decoded_bits = [0u8; 32];
        let mut conf_sum = 0.0f64;

        for bit_idx in 0u16..256 {
            let seed_tb = hmac_sha256(
                &spreading_seed,
                &[
                    tile_idx.to_le_bytes().as_slice(),
                    bit_idx.to_le_bytes().as_slice(),
                ]
                .concat(),
            );
            let coeff_indices = chacha20_select_coefficients(&seed_tb, 20, 5, 13);

            let mut votes_0 = 0u32;
            let mut votes_1 = 0u32;
            for &(block_row, block_col, coeff_zigzag) in &coeff_indices {
                let block = extract_8x8_block(&tile_y, block_row, block_col);
                let dct_block = dct_8x8(&block);
                let (r, c) = zigzag_to_rowcol(coeff_zigzag);
                if qim_decode_single(dct_block[r][c], delta_dct, 0.0) == 0 {
                    votes_0 += 1;
                } else {
                    votes_1 += 1;
                }
            }

            let bit_value = if votes_0 > votes_1 { 0u8 } else { 1u8 };
            if bit_value == 1 {
                decoded_bits[bit_idx as usize / 8] |= 1 << (7 - (bit_idx % 8));
            }
            conf_sum += votes_0.max(votes_1) as f64 / 20.0;
        }

        let match_count = (0..256)
            .filter(|&i| {
                let decoded_bit = (decoded_bits[i / 8] >> (7 - (i % 8))) & 1;
                let expected_bit = (expected_payload[i / 8] >> (7 - (i % 8))) & 1;
                decoded_bit == expected_bit
            })
            .count() as u32;

        tile_results.push(TileResult {
            tile_idx,
            match_count,
            avg_confidence: conf_sum / 256.0,
        });
    }

    Some(ExtractionResult {
        tile_results,
        phash_used,
    })
}

/// Layer 4: Authority-side extraction using `K_master_secret` and certificate metadata.
///
/// Re-derives `K_device_secret` via `wm_keys::derive_device_key` (`salt = nonce`,
/// `info = "aluvex-device-key-v1" || device_id`) and runs Layer 3 extraction against
/// `ledger_entry.phash_original`.
///
/// Restricted strictly to exceptional legal / court-order cases.
pub fn extract_watermark_authority(
    image: &DynamicImage,
    k_master_secret: &[u8; 32],
    ledger_entry: &LedgerEntry,
    delta_dct: f64,
) -> Option<ExtractionResult> {
    let device_priv = derive_device_key(
        &MasterPrivateKey(*k_master_secret),
        &ledger_entry.authority_cert.device_id,
        &ledger_entry.authority_cert.nonce,
    );
    extract_watermark_device(
        image,
        &device_priv.0,
        Some(ledger_entry.phash_original),
        delta_dct,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_search_offsets_and_rotation_candidates() {
        let o8 = search_offsets_8px();
        assert_eq!(o8.len(), 1024);
        assert_eq!(o8[0], (0, 0));
        assert_eq!(*o8.last().unwrap(), (248, 248));

        let o16 = search_offsets_16px();
        assert_eq!(o16.len(), 256);
        assert_eq!(o16[0], (0, 0));
        assert_eq!(*o16.last().unwrap(), (240, 240));

        let angles = get_rotation_candidates();
        assert_eq!(angles.len(), 24);
        assert_eq!(&angles[..4], &[0.0, 90.0, 180.0, 270.0]);
    }

    #[test]
    fn test_entry_matches_queried_hashes_rejects_unrelated_entry() {
        let (master_priv, _master_pub) = wm_keys::generate_master_keypair();
        let dev_priv = wm_keys::derive_device_key(&master_priv, b"dev-test", &[1u8; 32]);
        let dev_pub = wm_keys::derive_device_pub(&dev_priv);
        let cert = wm_keys::generate_device_certificate(
            &master_priv,
            &dev_pub,
            "Aluvex Labs",
            b"dev-test",
            9_999_999_999_999,
            &[1u8; 32],
        );
        let entry = LedgerEntry {
            phash_original: PHash256([0xAA; 32]),
            phash_watermarked: PHash256([0xAA; 32]),
            tile_phashes: vec![PHash256([0xAA; 32])],
            tiles_x: 1,
            tiles_y: 1,
            original_width: 256,
            original_height: 256,
            timestamp_ms: 1_000,
            device_pub_key: dev_pub.0,
            org_name: cert.org_name.clone(),
            device_signature: [0u8; 64],
            authority_cert: cert,
        };

        // Exact and within d=40 match
        assert!(entry_matches_queried_hashes(
            &entry,
            &[PHash256([0xAA; 32])],
            DEFAULT_MAX_HAMMING_DISTANCE
        ));
        let mut near = [0xAA; 32];
        near[0] ^= 0xFF;
        near[1] ^= 0xFF; // 16 bit flips <= 40
        assert!(entry_matches_queried_hashes(
            &entry,
            &[PHash256(near)],
            DEFAULT_MAX_HAMMING_DISTANCE
        ));

        // Unrelated hash (256 bit flips) must be rejected
        assert!(!entry_matches_queried_hashes(
            &entry,
            &[PHash256([0x55; 32])],
            DEFAULT_MAX_HAMMING_DISTANCE
        ));
    }
}
