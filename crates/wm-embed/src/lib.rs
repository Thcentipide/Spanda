use image::{codecs::jpeg::JpegEncoder, codecs::png::PngEncoder, DynamicImage, ImageEncoder, ImageFormat};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use wm_core::{
    chacha20_select_coefficients, compute_2d_dft, compute_2d_idft, compute_grid,
    compute_phash256, compute_qim_offset, compute_radial_profile, compute_spreading_seed,
    dct_8x8, dft_to_polar, embed_grid_metadata_in_bytes, extract_8x8_block, extract_tile_at,
    extract_tile_y_channel, generate_payload, get_perceptual_delta, idct_8x8, polar_to_dft,
    qim_embed, qim_embed_aligned, reconstruct_polar_magnitude, rgb_to_ycbcr, write_8x8_block,
    write_tile_y_channel, ycbcr_to_rgb, zigzag_to_rowcol, GridMetadata, PHash256, TILE_SIZE,
};
use wm_detect::{
    compute_coarse_hash, default_frequency_band, generate_reference_vectors,
    DEFAULT_NUM_PROJECTIONS,
};
use wm_keys::{ed25519_sign, hmac_sha256, AuthorityCertificate};
use wm_ledger::{LedgerEntry, LedgerError};

/// Default compiled-in master public key (`K_master_pub.const` at workspace root).
/// Overridable at runtime via `--master-pub <path>`.
pub const DEFAULT_MASTER_PUB: [u8; 32] = *include_bytes!("../../../K_master_pub.const");

/// Default per-tile DCT QIM step calibrated in Phase 3 integration tests (`~44 dB` combined PSNR).
pub const DEFAULT_DELTA_DCT: f64 = 16.0;

#[derive(Error, Debug)]
pub enum EmbedError {
    #[error("Image must be at least 256x256 pixels, got {0}x{1}")]
    ImageTooSmall(u32, u32),
    #[error("Image error: {0}")]
    Image(#[from] image::ImageError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Ledger error: {0}")]
    Ledger(#[from] LedgerError),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
}

/// Provisioned device credentials JSON bundle consumed by `wm-embed` (and Layer 3 `wm-verify`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DeviceCredentials {
    pub device_secret: [u8; 32],
    pub device_pub: [u8; 32],
    pub authority_cert: AuthorityCertificate,
}

impl DeviceCredentials {
    pub fn save_to_file(&self, path: &Path) -> Result<(), EmbedError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| EmbedError::Serialization(e.to_string()))?;
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn load_from_file(path: &Path) -> Result<Self, EmbedError> {
        let json = std::fs::read_to_string(path)?;
        serde_json::from_str(&json).map_err(|e| EmbedError::Serialization(e.to_string()))
    }
}

/// Configurable embedding parameters.
#[derive(Debug, Clone, Copy)]
pub struct EmbedOptions {
    pub delta_dct: f64,
    pub jpeg_quality: u8,
}

impl Default for EmbedOptions {
    fn default() -> Self {
        Self {
            delta_dct: DEFAULT_DELTA_DCT,
            jpeg_quality: 90,
        }
    }
}

/// Output produced by the complete embedding + signing pipeline (before HTTP submission).
pub struct EmbedOutput {
    pub image: DynamicImage,
    pub encoded_bytes: Vec<u8>,
    pub grid_metadata: GridMetadata,
    pub entry: LedgerEntry,
    pub psnr_rgb_db: f64,
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Computes RGB PSNR (in dB) between two images of identical dimensions.
pub fn compute_psnr_rgb(original: &DynamicImage, modified: &DynamicImage) -> f64 {
    let a = original.to_rgb8();
    let b = modified.to_rgb8();
    let mut mse = 0.0f64;
    let mut count = 0usize;
    for (p1, p2) in a.pixels().zip(b.pixels()) {
        for c in 0..3 {
            let d = p1[c] as f64 - p2[c] as f64;
            mse += d * d;
            count += 1;
        }
    }
    if count == 0 {
        return 0.0;
    }
    mse /= count as f64;
    if mse == 0.0 {
        f64::INFINITY
    } else {
        20.0 * 255.0_f64.log10() - 10.0 * mse.log10()
    }
}

/// Embeds both Layer 1 (global radial DFT QIM with consensus alignment) and Layer 3
/// (per-tile 8x8 DCT QIM spreading sequence) signals into `img`.
///
/// Returns `(watermarked_image, phash_original, payload, spreading_seed, psnr_rgb_db)`.
pub fn embed_watermark_pixels(
    img: &DynamicImage,
    k_master_pub: &[u8; 32],
    k_device_secret: &[u8; 32],
    delta_dct: f64,
) -> Result<(DynamicImage, PHash256, [u8; 32], [u8; 32], f64), EmbedError> {
    let grid = compute_grid(img.width(), img.height())
        .ok_or_else(|| EmbedError::ImageTooSmall(img.width(), img.height()))?;

    let phash_original = compute_phash256(img);
    let payload = generate_payload(k_device_secret, &phash_original);
    let spreading_seed = compute_spreading_seed(k_device_secret, &phash_original);
    let coarse_hash = compute_coarse_hash(img);

    // Layer 1: Global radial DFT QIM with public reference consensus alignment.
    let ycbcr_orig = rgb_to_ycbcr(img);
    let dft = compute_2d_dft(&ycbcr_orig);
    let mut polar = dft_to_polar(&dft);
    let old_profile = compute_radial_profile(&polar);
    let mut new_profile = old_profile.clone();

    let (f_low, f_high) = default_frequency_band(old_profile.values.len());
    let band_len = f_high - f_low + 1;
    let ref_vectors =
        generate_reference_vectors(k_master_pub, coarse_hash, DEFAULT_NUM_PROJECTIONS, band_len);

    let sqrt_m = (DEFAULT_NUM_PROJECTIONS as f64).sqrt();
    for (idx, f) in (f_low..=f_high).enumerate() {
        let consensus: f64 = ref_vectors.iter().map(|r| r[idx]).sum();
        let bit_idx = idx % 256;
        let bit = (payload[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let delta = (old_profile.values[f] * 0.10).max(get_perceptual_delta(f as u32));
        let offset = compute_qim_offset(k_master_pub, coarse_hash, f as u32, delta);
        // Matched-filter power allocation concentrates radial energy on high-consensus bins.
        let shift = old_profile.values[f] * (0.50 * consensus.abs() / sqrt_m).min(0.75);
        new_profile.values[f] =
            qim_embed_aligned(old_profile.values[f], bit, delta, offset, consensus, shift).max(0.0);
    }

    reconstruct_polar_magnitude(&mut polar, &new_profile, &old_profile);
    let new_dft = polar_to_dft(&polar);
    let mut ycbcr = compute_2d_idft(&new_dft);

    // Layer 3: Per-tile 8x8 DCT QIM across zig-zag band [5, 13] with spreading factor 20.
    for tile_idx in 0..grid.total_tiles {
        let tx = (tile_idx % grid.tiles_x) * TILE_SIZE;
        let ty = (tile_idx / grid.tiles_x) * TILE_SIZE;
        let mut tile_y = extract_tile_y_channel(&ycbcr, tx, ty);

        for bit_idx in 0u16..256 {
            let bit_value = (payload[bit_idx as usize / 8] >> (7 - (bit_idx % 8))) & 1;
            let seed_tb = hmac_sha256(
                &spreading_seed,
                &[
                    tile_idx.to_le_bytes().as_slice(),
                    bit_idx.to_le_bytes().as_slice(),
                ]
                .concat(),
            );
            let coeff_indices = chacha20_select_coefficients(&seed_tb, 20, 5, 13);
            for &(block_row, block_col, coeff_zigzag) in &coeff_indices {
                let block = extract_8x8_block(&tile_y, block_row, block_col);
                let mut dct_block = dct_8x8(&block);
                let (r, c) = zigzag_to_rowcol(coeff_zigzag);
                dct_block[r][c] = qim_embed(dct_block[r][c], bit_value, delta_dct, 0.0);
                let new_block = idct_8x8(&dct_block);
                write_8x8_block(&mut tile_y, block_row, block_col, &new_block);
            }
        }

        write_tile_y_channel(&mut ycbcr, tx, ty, &tile_y);
    }

    let wm_img = ycbcr_to_rgb(&ycbcr);
    let psnr = compute_psnr_rgb(img, &wm_img);
    Ok((wm_img, phash_original, payload, spreading_seed, psnr))
}

/// Computes `GridMetadata` and tile pHashes for `wm_img`, then constructs and signs a `LedgerEntry`.
pub fn build_signed_entry(
    original_width: u32,
    original_height: u32,
    phash_original: PHash256,
    wm_img: &DynamicImage,
    creds: &DeviceCredentials,
    timestamp_ms: u64,
) -> Result<(LedgerEntry, GridMetadata), EmbedError> {
    let grid = compute_grid(wm_img.width(), wm_img.height())
        .ok_or_else(|| EmbedError::ImageTooSmall(wm_img.width(), wm_img.height()))?;

    let phash_watermarked = compute_phash256(wm_img);
    let mut tile_phashes = Vec::with_capacity(grid.total_tiles as usize);
    let mut positions = Vec::with_capacity(grid.total_tiles as usize);

    for ty in 0..grid.tiles_y {
        for tx in 0..grid.tiles_x {
            let x = tx * TILE_SIZE;
            let y = ty * TILE_SIZE;
            let tile = extract_tile_at(wm_img, (x, y))
                .ok_or_else(|| EmbedError::ImageTooSmall(wm_img.width(), wm_img.height()))?;
            tile_phashes.push(compute_phash256(&tile));
            positions.push([x, y]);
        }
    }

    let grid_metadata = GridMetadata {
        tiles_x: grid.tiles_x,
        tiles_y: grid.tiles_y,
        tile_size: TILE_SIZE,
        positions,
    };

    let mut entry = LedgerEntry {
        phash_original,
        phash_watermarked,
        tile_phashes,
        tiles_x: grid.tiles_x as u16,
        tiles_y: grid.tiles_y as u16,
        original_width,
        original_height,
        timestamp_ms,
        device_pub_key: creds.device_pub,
        org_name: creds.authority_cert.org_name.clone(),
        device_signature: [0u8; 64],
        authority_cert: creds.authority_cert.clone(),
    };
    entry.device_signature = ed25519_sign(&creds.device_secret, &entry.to_signing_bytes());

    Ok((entry, grid_metadata))
}

/// Runs the full embedding, metadata insertion, and entry-signing pipeline in memory.
/// For JPEG output, hashes are computed over the decoded JPEG pixels so ledger hashes
/// match the exact bytes written to disk.
pub fn embed_and_sign(
    img: &DynamicImage,
    creds: &DeviceCredentials,
    k_master_pub: &[u8; 32],
    is_jpeg: bool,
    opts: EmbedOptions,
) -> Result<EmbedOutput, EmbedError> {
    let (wm_img, phash_original, _payload, _sseed, psnr_rgb_db) =
        embed_watermark_pixels(img, k_master_pub, &creds.device_secret, opts.delta_dct)?;

    let rgb = wm_img.to_rgb8();
    let mut raw_bytes = Vec::new();
    let final_img = if is_jpeg {
        let encoder = JpegEncoder::new_with_quality(&mut raw_bytes, opts.jpeg_quality);
        encoder.write_image(
            rgb.as_raw(),
            rgb.width(),
            rgb.height(),
            image::ExtendedColorType::Rgb8,
        )?;
        image::load_from_memory_with_format(&raw_bytes, ImageFormat::Jpeg)?
    } else {
        let encoder = PngEncoder::new(&mut raw_bytes);
        encoder.write_image(
            rgb.as_raw(),
            rgb.width(),
            rgb.height(),
            image::ExtendedColorType::Rgb8,
        )?;
        wm_img
    };

    let (entry, grid_metadata) = build_signed_entry(
        img.width(),
        img.height(),
        phash_original,
        &final_img,
        creds,
        current_time_ms(),
    )?;

    let encoded_bytes = embed_grid_metadata_in_bytes(&raw_bytes, &grid_metadata)?;
    Ok(EmbedOutput {
        image: final_img,
        encoded_bytes,
        grid_metadata,
        entry,
        psnr_rgb_db,
    })
}
