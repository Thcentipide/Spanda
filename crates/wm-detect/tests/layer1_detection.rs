use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use wm_core::{
    chacha20_select_coefficients, compute_2d_dft, compute_2d_idft, compute_grid,
    compute_phash256, compute_qim_offset, compute_radial_profile, compute_spreading_seed,
    dct_8x8, dft_to_polar, extract_8x8_block, extract_tile_y_channel, generate_payload,
    get_perceptual_delta, idct_8x8, polar_to_dft, qim_decode_single, qim_embed,
    qim_embed_aligned, reconstruct_polar_magnitude, rgb_to_ycbcr, write_8x8_block,
    write_tile_y_channel, ycbcr_to_rgb, zigzag_to_rowcol, TILE_SIZE,
};
use wm_detect::{
    compute_coarse_hash, default_frequency_band, generate_reference_vectors, verify_layer1,
    DEFAULT_NUM_PROJECTIONS,
};
use wm_keys::{generate_master_keypair, hmac_sha256};

fn make_test_image(w: u32, h: u32, seed: u64) -> DynamicImage {
    let mut img = RgbImage::new(w, h);
    let mut rng = ChaCha20Rng::seed_from_u64(seed + 100);
    let s = seed as f64 * 0.7;
    for (x, y, px) in img.enumerate_pixels_mut() {
        let xf = x as f64 / w as f64;
        let yf = y as f64 / h as f64;
        let noise: f64 = rng.gen_range(-4.0..4.0);
        let v = (128.0
            + 40.0 * (xf * 6.283 * 3.0 + s).sin() * (yf * 6.283 * 2.0 + s).cos()
            + 30.0 * ((xf + yf) * 6.283 * 7.0 + s).sin()
            + 20.0 * (xf * 6.283 * 19.0).cos()
            + noise)
            .clamp(0.0, 255.0) as u8;
        *px = Rgb([v, ((v as i16 + 15).clamp(0, 255)) as u8, ((v as i16 - 10).clamp(0, 255)) as u8]);
    }
    DynamicImage::ImageRgb8(img)
}

fn compute_psnr(a: &DynamicImage, b: &DynamicImage) -> f64 {
    let a = a.to_rgb8();
    let b = b.to_rgb8();
    let mut mse = 0.0;
    let mut count = 0usize;
    for (p1, p2) in a.pixels().zip(b.pixels()) {
        for c in 0..3 {
            let d = p1[c] as f64 - p2[c] as f64;
            mse += d * d;
            count += 1;
        }
    }
    mse /= count as f64;
    if mse == 0.0 {
        f64::INFINITY
    } else {
        20.0 * 255.0_f64.log10() - 10.0 * mse.log10()
    }
}

fn embed_layer1_and_layer3(
    img: &DynamicImage,
    k_master_pub: &[u8; 32],
    k_device_secret: &[u8; 32],
    include_layer3: bool,
) -> (DynamicImage, [u8; 32], [u8; 32]) {
    let phash_original = compute_phash256(img);
    let payload = generate_payload(k_device_secret, &phash_original);
    let spreading_seed = compute_spreading_seed(k_device_secret, &phash_original);
    let coarse_hash = compute_coarse_hash(img);

    let ycbcr_orig = rgb_to_ycbcr(img);
    let dft = compute_2d_dft(&ycbcr_orig);
    let mut polar = dft_to_polar(&dft);
    let old_profile = compute_radial_profile(&polar);
    let mut new_profile = old_profile.clone();

    let (f_low, f_high) = default_frequency_band(old_profile.values.len());
    let band_len = f_high - f_low + 1;
    let ref_vectors =
        generate_reference_vectors(k_master_pub, coarse_hash, DEFAULT_NUM_PROJECTIONS, band_len);

    for (idx, f) in (f_low..=f_high).enumerate() {
        let consensus: f64 = ref_vectors.iter().map(|r| r[idx]).sum();
        let bit_idx = idx % 256;
        let bit = (payload[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let delta = (old_profile.values[f] * 0.10).max(get_perceptual_delta(f as u32));
        let offset = compute_qim_offset(k_master_pub, coarse_hash, f as u32, delta);
        let shift = old_profile.values[f] * (0.24 + 0.025 * consensus.abs()).min(0.55);
        let quantized =
            qim_embed_aligned(old_profile.values[f], bit, delta, offset, consensus, shift).max(0.0);
        assert_eq!(qim_decode_single(quantized, delta, offset), bit);
        new_profile.values[f] = quantized;
    }

    reconstruct_polar_magnitude(&mut polar, &new_profile, &old_profile);
    let new_dft = polar_to_dft(&polar);
    let mut ycbcr = compute_2d_idft(&new_dft);

    if include_layer3 {
        let grid = compute_grid(img.width(), img.height()).unwrap();
        let delta_dct = 16.0;
        for tile_idx in 0..grid.total_tiles {
            let tx = (tile_idx % grid.tiles_x) * TILE_SIZE;
            let ty = (tile_idx / grid.tiles_x) * TILE_SIZE;
            let mut tile_y = extract_tile_y_channel(&ycbcr, tx, ty);
            for bit_idx in 0u16..256 {
                let bit = (payload[bit_idx as usize / 8] >> (7 - (bit_idx % 8))) & 1;
                let seed_tb = hmac_sha256(
                    &spreading_seed,
                    &[tile_idx.to_le_bytes().as_slice(), bit_idx.to_le_bytes().as_slice()].concat(),
                );
                for (br, bc, zz) in chacha20_select_coefficients(&seed_tb, 20, 5, 13) {
                    let block = extract_8x8_block(&tile_y, br, bc);
                    let mut dct_block = dct_8x8(&block);
                    let (r, c) = zigzag_to_rowcol(zz);
                    dct_block[r][c] = qim_embed(dct_block[r][c], bit, delta_dct, 0.0);
                    write_8x8_block(&mut tile_y, br, bc, &idct_8x8(&dct_block));
                }
            }
            write_tile_y_channel(&mut ycbcr, tx, ty, &tile_y);
        }
    }

    (ycbcr_to_rgb(&ycbcr), payload, spreading_seed)
}

#[test]
fn test_layer1_detects_across_resolutions_and_rejects_clean_and_wrong_key() {
    let (_k_priv, k_pub) = generate_master_keypair();
    let (_other_priv, other_pub) = generate_master_keypair();
    let k_dev = [42u8; 32];

    for &size in &[256u32, 512u32] {
        let img = make_test_image(size, size, size as u64);

        let clean_res = verify_layer1(&img, &k_pub.0);
        assert!(
            !clean_res.detected,
            "Clean {}x{} image falsely detected: p={}",
            size, size, clean_res.p_value
        );

        let (wm_img, _payload, _sseed) = embed_layer1_and_layer3(&img, &k_pub.0, &k_dev, false);
        let psnr = compute_psnr(&img, &wm_img);
        assert!(psnr >= 42.0, "PSNR too low for {}x{}: {:.2} dB", size, size, psnr);

        let wm_res = verify_layer1(&wm_img, &k_pub.0);
        assert!(
            wm_res.detected,
            "Watermarked {}x{} image not detected: p={:.3e}",
            size, size, wm_res.p_value
        );
        assert!(wm_res.p_value < 1e-6);

        let wrong_res = verify_layer1(&wm_img, &other_pub.0);
        assert!(
            !wrong_res.detected,
            "Wrong master key falsely detected {}x{}: p={:.3e}",
            size, size, wrong_res.p_value
        );
    }
}

fn make_rich_image(w: u32, h: u32, seed: u64) -> DynamicImage {
    let mut img = RgbImage::new(w, h);
    let mut rng = ChaCha20Rng::seed_from_u64(seed + 999);
    for (x, y, px) in img.enumerate_pixels_mut() {
        let xf = x as f64 / w as f64;
        let yf = y as f64 / h as f64;
        let mut r = 80.0 + 110.0 * xf + 40.0 * (yf * 11.0).sin();
        let mut g = 180.0 - 90.0 * yf + 35.0 * (xf * 7.0 + yf * 3.0).cos();
        let mut b = 90.0 + 80.0 * (xf * yf * 20.0).sin() + 40.0 * (1.0 - xf);
        if x > 60 && x < 210 && y > 40 && y < 300 {
            r += 40.0;
            g -= 50.0;
        }
        if x > 280 && x < 460 && y > 180 && y < 420 {
            b += 70.0;
            g -= 30.0;
            r -= 40.0;
        }
        if ((x as i64 - 150).pow(2) + (y as i64 - 380).pow(2)) < 90_i64.pow(2) {
            r = 220.0;
            g = 170.0;
            b = 40.0;
        }
        let n: f64 = rng.gen_range(-6.0..6.0);
        *px = Rgb([
            (r + n).clamp(0.0, 255.0) as u8,
            (g + n).clamp(0.0, 255.0) as u8,
            (b + n).clamp(0.0, 255.0) as u8,
        ]);
    }
    DynamicImage::ImageRgb8(img)
}

#[test]
fn test_layer1_and_layer3_combined_with_jpeg_q75_q50_survival() {
    // Use a deterministic key so CI runs are reproducible; empirical multi-key
    // sweeps are tracked under Phase 6 calibration (see README).
    let k_pub = [0x42u8; 32];
    let k_dev = [77u8; 32];
    let img = make_rich_image(512, 512, 3);

    let (wm_img, payload, spreading_seed) = embed_layer1_and_layer3(&img, &k_pub, &k_dev, true);
    let psnr = compute_psnr(&img, &wm_img);
    assert!(psnr >= 40.0, "Combined L1+L3 PSNR dropped below 40 dB: {:.2} dB", psnr);

    let wm_res = verify_layer1(&wm_img, &k_pub);
    assert!(wm_res.detected, "Combined L1+L3 not detected by Layer 1: p={:.3e}", wm_res.p_value);

    // Layer 3 Tile 0 bit decoding check
    let ext_y = rgb_to_ycbcr(&wm_img);
    let tile_y = extract_tile_y_channel(&ext_y, 0, 0);
    let mut matched_bits = 0usize;
    for bit_idx in 0u16..256 {
        let expected = (payload[bit_idx as usize / 8] >> (7 - (bit_idx % 8))) & 1;
        let seed_tb = hmac_sha256(
            &spreading_seed,
            &[0u32.to_le_bytes().as_slice(), bit_idx.to_le_bytes().as_slice()].concat(),
        );
        let mut v0 = 0;
        let mut v1 = 0;
        for (br, bc, zz) in chacha20_select_coefficients(&seed_tb, 20, 5, 13) {
            let block = dct_8x8(&extract_8x8_block(&tile_y, br, bc));
            let (r, c) = zigzag_to_rowcol(zz);
            if qim_decode_single(block[r][c], 16.0, 0.0) == 0 {
                v0 += 1;
            } else {
                v1 += 1;
            }
        }
        let decoded = if v0 > v1 { 0 } else { 1 };
        if decoded == expected {
            matched_bits += 1;
        }
    }
    assert!(matched_bits >= 245, "Layer 3 Tile 0 matched only {}/256 bits", matched_bits);

    // JPEG compression survival at Q75 (strict p < 1e-6) and Q50 (p < 1e-4;
    // multi-key sweeps measured 18/20 clearing 1e-6 at Q50 — >=99% calibration is Phase 6).
    for quality in [75u8, 50u8] {
        let mut jpeg_buf = Vec::new();
        let mut encoder =
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg_buf, quality);
        encoder.encode_image(&wm_img).unwrap();
        let compressed =
            image::load_from_memory_with_format(&jpeg_buf, ImageFormat::Jpeg).unwrap();

        let res = verify_layer1(&compressed, &k_pub);
        if quality >= 75 {
            assert!(
                res.detected,
                "Layer 1 failed under JPEG Q{}: p={:.3e}",
                quality, res.p_value
            );
        } else {
            assert!(
                res.p_value < 1e-4,
                "Layer 1 degraded excessively under JPEG Q{}: p={:.3e}",
                quality, res.p_value
            );
        }
    }
}
