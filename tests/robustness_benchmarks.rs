use image::{codecs::jpeg::JpegEncoder, DynamicImage, ImageFormat, Rgb, RgbImage};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use wm_core::{compute_phash256, hamming_distance};
use wm_detect::verify_layer1;
use wm_embed::{embed_and_sign, DeviceCredentials, EmbedOptions};
use wm_keys::{
    derive_device_key, derive_device_pub, generate_device_certificate, MasterPrivateKey,
    MasterPublicKey,
};
use wm_ledger::{serve, submit_entry, LedgerClient, LedgerState};
use wm_verify::{
    extract_watermark_authority, rotate_image, verify_layer2, VerifyLayer2Options,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn make_scene(seed: u64, w: u32, h: u32) -> DynamicImage {
    let mut img = RgbImage::new(w, h);
    let mut rng = ChaCha20Rng::seed_from_u64(seed * 7919 + 42);
    let mode = seed % 4;
    let phase = seed as f64 * 1.13;
    let rect_x = (40 + (seed * 53) % 180) as u32;
    let rect_y = (30 + (seed * 71) % 180) as u32;
    let cx = (120 + (seed * 97) % 270) as i64;
    let cy = (120 + (seed * 61) % 270) as i64;
    let rad = (50 + (seed * 29) % 70) as i64;
    for (x, y, px) in img.enumerate_pixels_mut() {
        let xf = x as f64 / w as f64;
        let yf = y as f64 / h as f64;
        let (mut r, mut g, mut b) = match mode {
            0 => (
                70.0 + 130.0 * xf + 40.0 * (yf * 9.0 + phase).sin(),
                185.0 - 95.0 * yf + 35.0 * (xf * 7.0 + yf * 3.0 + phase).cos(),
                80.0 + 90.0 * (xf * yf * 18.0 + phase).sin() + 45.0 * (1.0 - xf),
            ),
            1 => {
                let sky = if yf < 0.45 + 0.08 * (xf * 5.0 + phase).sin() { 1.0 } else { 0.0 };
                (
                    sky * (110.0 + 60.0 * yf) + (1.0 - sky) * (40.0 + 80.0 * xf),
                    sky * (160.0 + 40.0 * (1.0 - yf)) + (1.0 - sky) * (100.0 + 60.0 * (xf * 12.0 + phase).sin().abs()),
                    sky * (220.0 - 30.0 * xf) + (1.0 - sky) * (35.0 + 40.0 * yf),
                )
            }
            2 => (
                128.0 + 60.0 * (xf * 6.0 + yf * 4.0 + phase).sin() + 30.0 * (xf * 23.0).cos(),
                128.0 + 60.0 * (xf * 4.0 - yf * 8.0 + phase).cos() + 25.0 * (yf * 17.0).sin(),
                128.0 + 55.0 * ((xf - 0.5).hypot(yf - 0.5) * 28.0 + phase).sin(),
            ),
            _ => {
                let d1 = -((x as f64 - 160.0).hypot(y as f64 - 200.0) / 140.0).exp();
                let d2 = -((x as f64 - 360.0).hypot(y as f64 - 310.0) / 160.0).exp();
                (
                    60.0 + 180.0 * (0.5 + 0.5 * (xf * 13.0 + d1 + phase).sin()),
                    50.0 + 170.0 * (0.5 + 0.5 * (yf * 11.0 + d2 + phase).cos()),
                    90.0 + 140.0 * (0.5 + 0.5 * ((xf + yf) * 9.0 + phase).sin()),
                )
            }
        };
        if x > rect_x && x < rect_x + 150 && y > rect_y && y < rect_y + 180 {
            r += 35.0;
            g -= 40.0;
        }
        if (x as i64 - cx).pow(2) + (y as i64 - cy).pow(2) < rad.pow(2) {
            r = 215.0;
            g = 165.0;
            b = 45.0;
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

fn jpeg_round_trip(img: &DynamicImage, quality: u8) -> DynamicImage {
    let mut buf = Vec::new();
    JpegEncoder::new_with_quality(&mut buf, quality)
        .encode_image(img)
        .unwrap();
    image::load_from_memory_with_format(&buf, ImageFormat::Jpeg).unwrap()
}

async fn start_ledger(k_master_pub: [u8; 32]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, LedgerState::new(k_master_pub)).await;
    });
    format!("http://{}", addr)
}

fn avg_tile_bits(res: Option<wm_verify::ExtractionResult>) -> f64 {
    match res {
        Some(r) if !r.tile_results.is_empty() => {
            r.tile_results.iter().map(|t| t.match_count as f64).sum::<f64>()
                / r.tile_results.len() as f64
        }
        _ => 0.0,
    }
}

#[tokio::test]
async fn test_robustness_sweeps_and_calibration() {
    // Deterministic master key seed so benchmark sweeps are reproducible across CI runs.
    let master_priv = MasterPrivateKey([0xA1u8; 32]);
    let master_pub = MasterPublicKey(
        wm_keys::derive_device_pub(&wm_keys::DevicePrivateKey(master_priv.0)).0,
    );
    let nonce = [77u8; 32];
    let dev_priv = derive_device_key(&master_priv, b"bench-dev-01", &nonce);
    let dev_pub = derive_device_pub(&dev_priv);
    let cert = generate_device_certificate(
        &master_priv,
        &dev_pub,
        "Aluvex Benchmark Labs",
        b"bench-dev-01",
        now_ms() + 3_600_000,
        &nonce,
    );
    let creds = DeviceCredentials {
        device_secret: dev_priv.0,
        device_pub: dev_pub.0,
        authority_cert: cert,
    };

    let url = start_ledger(master_pub.0).await;
    let client = LedgerClient::new(&url);

    // Prepare 8 diverse 512x512 scenes (fast in --release; representative across all 4 scene modes)
    let num_scenes = 8usize;
    let mut outputs = Vec::with_capacity(num_scenes);
    let mut sum_psnr = 0.0;
    let mut l1_total_ms = 0.0;
    let mut l2_stage0_ms = 0.0;

    for s in 0..num_scenes {
        let img = make_scene(s as u64, 512, 512);
        let out = embed_and_sign(&img, &creds, &master_pub.0, false, EmbedOptions::default()).unwrap();
        submit_entry(&out.entry, &client).await.unwrap();
        sum_psnr += out.psnr_rgb_db;

        let loaded = image::load_from_memory(&out.encoded_bytes).unwrap();
        let t1 = Instant::now();
        let _ = verify_layer1(&loaded, &master_pub.0);
        l1_total_ms += t1.elapsed().as_secs_f64() * 1000.0;

        let t2 = Instant::now();
        let m0 = verify_layer2(
            &loaded,
            Some(&out.encoded_bytes),
            &master_pub.0,
            &client,
            VerifyLayer2Options::default(),
        )
        .await;
        l2_stage0_ms += t2.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(m0.unwrap().stage, "metadata-fast-path");

        outputs.push((loaded, out));
    }

    println!(
        "\n=== Calibration Baseline ({} scenes, 512x512, delta_dct={}) ===",
        num_scenes,
        EmbedOptions::default().delta_dct
    );
    println!(
        "Mean RGB PSNR: {:.2} dB | Avg Layer 1: {:.1} ms | Avg Layer 2 Stage 0: {:.1} ms",
        sum_psnr / num_scenes as f64,
        l1_total_ms / num_scenes as f64,
        l2_stage0_ms / num_scenes as f64
    );

    // Pairwise unrelated pHash256 distribution check (for MIH threshold d <= 40)
    let mut min_unrelated = u32::MAX;
    let mut sum_unrelated = 0u64;
    let mut pairs = 0u64;
    for i in 0..outputs.len() {
        for j in (i + 1)..outputs.len() {
            let d = hamming_distance(
                &outputs[i].1.entry.phash_watermarked,
                &outputs[j].1.entry.phash_watermarked,
            );
            min_unrelated = min_unrelated.min(d);
            sum_unrelated += d as u64;
            pairs += 1;
        }
    }
    println!(
        "Unrelated pHash256 Hamming: min={}, mean={:.1} (MIH threshold d=40)",
        min_unrelated,
        sum_unrelated as f64 / pairs as f64
    );
    assert!(min_unrelated > 40, "Unrelated pair fell within MIH threshold: {}", min_unrelated);

    // --- Sweep A: JPEG Compression Decay (Q = 100, 95, 90, 75, 50, 30, 20, 10) ---
    println!("\n=== Sweep A: JPEG Compression Decay ===");
    println!("Q   | L1 det | L1 unchanged_ch | L2 match | avg pHash d | avg L4 bits/256");
    for quality in [100u8, 95, 90, 75, 50, 30, 20, 10] {
        let mut l1_det = 0usize;
        let mut same_ch = 0usize;
        let mut l2_ok = 0usize;
        let mut sum_hd = 0u64;
        let mut sum_bits = 0.0f64;

        for (wm, out) in &outputs {
            let orig_ch = wm_detect::compute_coarse_hash(wm);
            let cmp = jpeg_round_trip(wm, quality);
            let ch = wm_detect::compute_coarse_hash(&cmp);
            if ch == orig_ch {
                same_ch += 1;
            }
            if verify_layer1(&cmp, &master_pub.0).detected {
                l1_det += 1;
            }
            sum_hd += hamming_distance(&out.entry.phash_watermarked, &compute_phash256(&cmp)) as u64;
            if verify_layer2(&cmp, None, &master_pub.0, &client, VerifyLayer2Options::default())
                .await
                .is_some()
            {
                l2_ok += 1;
            }
            sum_bits += avg_tile_bits(extract_watermark_authority(
                &cmp,
                &master_priv.0,
                &out.entry,
                EmbedOptions::default().delta_dct,
            ));
        }
        println!(
            "{:3} | {:2}/{:2}  | {:2}/{:2}           | {:2}/{:2}    | {:5.1}       | {:5.1}/256",
            quality,
            l1_det,
            num_scenes,
            same_ch,
            num_scenes,
            l2_ok,
            num_scenes,
            sum_hd as f64 / num_scenes as f64,
            sum_bits / num_scenes as f64
        );
        if quality >= 50 {
            assert_eq!(l2_ok, num_scenes, "Layer 2 failed under JPEG Q{}", quality);
            let min_l1 = if quality >= 75 {
                num_scenes.saturating_sub(1)
            } else {
                // Q50 across diverse scenes can occasionally sit just above p=1e-6.
                (num_scenes * 3) / 4
            };
            assert!(
                l1_det >= min_l1,
                "Layer 1 detection dropped too low under JPEG Q{}: {}/{}",
                quality,
                l1_det,
                num_scenes
            );
        }
    }

    // Use a 1024x1024 (4x4 = 16 tiles) image for spatial/geometric Sweeps B, C, D
    // so centered 10%/25%/50% crops still retain intact 256x256 tiles.
    let big_src = make_scene(0, 1024, 1024);
    let big_out =
        embed_and_sign(&big_src, &creds, &master_pub.0, false, EmbedOptions::default()).unwrap();
    submit_entry(&big_out.entry, &client).await.unwrap();
    let wm0 = &image::load_from_memory(&big_out.encoded_bytes).unwrap();
    let out0 = &big_out;

    // --- Sweep B: Crop & Translation ---
    println!("\n=== Sweep B: Crop & Translation (1024x1024, 16 tiles) ===");
    for frac in [0.10f64, 0.25, 0.50] {
        let keep_w = ((wm0.width() as f64 * (1.0 - frac)).round() as u32).max(256);
        let keep_h = ((wm0.height() as f64 * (1.0 - frac)).round() as u32).max(256);
        let ox = (wm0.width() - keep_w) / 2;
        let oy = (wm0.height() - keep_h) / 2;
        let cropped = wm0.crop_imm(ox, oy, keep_w, keep_h);
        let l1 = verify_layer1(&cropped, &master_pub.0);
        let l2 = verify_layer2(&cropped, None, &master_pub.0, &client, VerifyLayer2Options::default())
            .await
            .expect("Layer 2 failed on cropped image");
        println!(
            "Crop {:2.0}% ({}x{} at {},{}): L1={} (p={:.2e}) | L2={}",
            frac * 100.0,
            keep_w,
            keep_h,
            ox,
            oy,
            l1.detected,
            l1.p_value,
            l2.stage
        );
        assert_eq!(l2.stage, "stride-8px");
    }

    for shift in [1u32, 3, 7, 15] {
        let shifted = wm0.crop_imm(shift, shift, wm0.width() - shift, wm0.height() - shift);
        let l1 = verify_layer1(&shifted, &master_pub.0);
        let l2 = verify_layer2(&shifted, None, &master_pub.0, &client, VerifyLayer2Options::default())
            .await
            .expect("Layer 2 failed on shifted image");
        println!(
            "Shift {:2}px ({}x{}): L1={} (p={:.2e}) | L2={}",
            shift,
            shifted.width(),
            shifted.height(),
            l1.detected,
            l1.p_value,
            l2.stage
        );
        assert_eq!(l2.stage, "stride-8px");
    }

    // --- Sweep C: Rotation ---
    println!("\n=== Sweep C: Rotation (1024x1024) ===");
    for angle in [1.0f64, 3.0, 5.0, 90.0] {
        let rotated = rotate_image(wm0, angle);
        let l1 = verify_layer1(&rotated, &master_pub.0);
        let l2_default =
            verify_layer2(&rotated, None, &master_pub.0, &client, VerifyLayer2Options::default())
                .await;
        let l2_rot = verify_layer2(
            &rotated,
            None,
            &master_pub.0,
            &client,
            VerifyLayer2Options {
                enable_rotation: true,
            },
        )
        .await
        .expect("Layer 2 rotation fallback failed");
        println!(
            "Rotate {:4.1} deg: L1={} (p={:.2e}) | L2_default={} | L2_rot={}",
            angle,
            l1.detected,
            l1.p_value,
            l2_default.as_ref().map(|m| m.stage.as_str()).unwrap_or("none"),
            l2_rot.stage
        );
        assert!(l2_rot.stage.starts_with("rotation-fallback(") || l2_rot.stage == "stride-8px");
    }

    // --- Sweep D: Combined Attacks ---
    println!("\n=== Sweep D: Combined Attacks (1024x1024) ===");
    let q50_crop25 = jpeg_round_trip(wm0, 50).crop_imm(128, 128, 768, 768);
    let l1_d1 = verify_layer1(&q50_crop25, &master_pub.0);
    let l2_d1 = verify_layer2(&q50_crop25, None, &master_pub.0, &client, VerifyLayer2Options::default())
        .await
        .expect("Layer 2 failed on JPEG Q50 + 25% crop");
    let l4_d1 = avg_tile_bits(extract_watermark_authority(
        &q50_crop25,
        &master_priv.0,
        &out0.entry,
        EmbedOptions::default().delta_dct,
    ));
    println!(
        "Q50 + 25% crop: L1={} (p={:.2e}) | L2={} | L4={:.1}/256",
        l1_d1.detected, l1_d1.p_value, l2_d1.stage, l4_d1
    );

    let q20_crop50 = jpeg_round_trip(wm0, 20).crop_imm(256, 256, 512, 512);
    let l1_d2 = verify_layer1(&q20_crop50, &master_pub.0);
    let l2_d2 = verify_layer2(&q20_crop50, None, &master_pub.0, &client, VerifyLayer2Options::default())
        .await;
    let l4_d2 = avg_tile_bits(extract_watermark_authority(
        &q20_crop50,
        &master_priv.0,
        &out0.entry,
        EmbedOptions::default().delta_dct,
    ));
    println!(
        "Q20 + 50% crop: L1={} (p={:.2e}) | L2={} | L4={:.1}/256",
        l1_d2.detected,
        l1_d2.p_value,
        l2_d2.as_ref().map(|m| m.stage.as_str()).unwrap_or("none"),
        l4_d2
    );
}
