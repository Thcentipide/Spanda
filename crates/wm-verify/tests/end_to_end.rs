use image::{DynamicImage, Rgb, RgbImage};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use wm_detect::verify_layer1;
use wm_embed::{embed_and_sign, DeviceCredentials, EmbedOptions};
use wm_keys::{
    derive_device_key, derive_device_pub, generate_device_certificate, generate_master_keypair,
};
use wm_ledger::{merkle_verify, serve, submit_entry, LedgerClient, LedgerState};
use wm_verify::{
    extract_watermark_authority, extract_watermark_device, verify_layer2, VerifyLayer2Options,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn make_image(w: u32, h: u32, seed: u64) -> DynamicImage {
    // Asymmetric gradients + distinct geometric shapes + noise so tiles do not
    // collide under 90-degree rotation within MIH Hamming distance <= 40.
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

async fn start_server(k_master_pub: [u8; 32]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, LedgerState::new(k_master_pub)).await;
    });
    format!("http://{}", addr)
}

fn provision_creds(
    master_priv: &wm_keys::MasterPrivateKey,
    org: &str,
    device_id: &[u8],
) -> DeviceCredentials {
    let nonce = [55u8; 32];
    let dev_priv = derive_device_key(master_priv, device_id, &nonce);
    let dev_pub = derive_device_pub(&dev_priv);
    let cert = generate_device_certificate(
        master_priv,
        &dev_pub,
        org,
        device_id,
        now_ms() + 3_600_000,
        &nonce,
    );
    DeviceCredentials {
        device_secret: dev_priv.0,
        device_pub: dev_pub.0,
        authority_cert: cert,
    }
}

#[tokio::test]
async fn test_end_to_end_embed_ledger_verify_all_layers() {
    let (master_priv, master_pub) = generate_master_keypair();
    let creds = provision_creds(&master_priv, "Spanda E2E Labs", b"e2e-dev-01");
    let ledger_url = start_server(master_pub.0).await;
    let client = LedgerClient::new(&ledger_url);

    // 512x512 PNG happy path
    let img = make_image(512, 512, 3);
    let out = embed_and_sign(&img, &creds, &master_pub.0, false, EmbedOptions::default()).unwrap();
    assert!(out.psnr_rgb_db >= 40.0, "PSNR too low: {:.2} dB", out.psnr_rgb_db);

    let proof = submit_entry(&out.entry, &client).await.unwrap();
    assert!(merkle_verify(&proof));

    // Reload from exact encoded PNG bytes (with tEXt metadata)
    let loaded = image::load_from_memory(&out.encoded_bytes).unwrap();

    // Layer 1 public presence test
    let l1 = verify_layer1(&loaded, &master_pub.0);
    assert!(l1.detected, "Layer 1 failed: p={:.3e}", l1.p_value);

    // Layer 2 Stage 0 (metadata fast-path)
    let m0 = verify_layer2(
        &loaded,
        Some(&out.encoded_bytes),
        &master_pub.0,
        &client,
        VerifyLayer2Options::default(),
    )
    .await
    .expect("Stage 0 metadata fast-path failed");
    assert_eq!(m0.stage, "metadata-fast-path");
    assert_eq!(m0.entry.org_name, "Spanda E2E Labs");

    // Layer 2 Stage 1 (metadata stripped -> 8px stride search)
    let m1 = verify_layer2(
        &loaded,
        None,
        &master_pub.0,
        &client,
        VerifyLayer2Options::default(),
    )
    .await
    .expect("Stage 1 stride-8px search failed");
    assert_eq!(m1.stage, "stride-8px");
    assert_eq!(m1.entry.phash_original, out.entry.phash_original);

    // Cropped & translated by 16px (keeps tile (256, 256) at (240, 240)) -> Stage 1 must find it
    let cropped = loaded.crop_imm(16, 16, 496, 496);
    let m_crop = verify_layer2(
        &cropped,
        None,
        &master_pub.0,
        &client,
        VerifyLayer2Options::default(),
    )
    .await
    .expect("Stage 1 failed on cropped/translated image");
    assert_eq!(m_crop.stage, "stride-8px");

    // Rotated 90° clockwise -> Stage 2 rotation fallback finds it
    let rotated = loaded.rotate90();
    let m_rot = verify_layer2(
        &rotated,
        None,
        &master_pub.0,
        &client,
        VerifyLayer2Options {
            enable_rotation: true,
        },
    )
    .await
    .expect("Stage 2 rotation fallback failed on 90deg rotation");
    assert!(
        m_rot.stage.starts_with("rotation-fallback("),
        "Unexpected stage: {}",
        m_rot.stage
    );

    // Layer 3 device-key extraction using ledger's phash_original
    let l3 = extract_watermark_device(
        &loaded,
        &creds.device_secret,
        Some(m0.entry.phash_original),
        EmbedOptions::default().delta_dct,
    )
    .unwrap();
    assert_eq!(l3.tile_results.len(), 4);
    for t in &l3.tile_results {
        assert!(
            t.match_count >= 245,
            "Layer 3 tile {} matched only {}/256",
            t.tile_idx,
            t.match_count
        );
    }

    // Layer 4 authority extraction (re-derives device key from K_master_secret)
    let l4 = extract_watermark_authority(
        &loaded,
        &master_priv.0,
        &m0.entry,
        EmbedOptions::default().delta_dct,
    )
    .unwrap();
    assert_eq!(l4.tile_results, l3.tile_results);

    // JPEG end-to-end (COM metadata fast-path + Layer 1 survival)
    let jpg_out = embed_and_sign(&img, &creds, &master_pub.0, true, EmbedOptions::default()).unwrap();
    submit_entry(&jpg_out.entry, &client).await.unwrap();
    let jpg_loaded = image::load_from_memory(&jpg_out.encoded_bytes).unwrap();
    let jpg_l1 = verify_layer1(&jpg_loaded, &master_pub.0);
    assert!(jpg_l1.detected, "JPEG Layer 1 failed: p={:.3e}", jpg_l1.p_value);
    let jpg_l2 = verify_layer2(
        &jpg_loaded,
        Some(&jpg_out.encoded_bytes),
        &master_pub.0,
        &client,
        VerifyLayer2Options::default(),
    )
    .await
    .expect("JPEG Stage 0 COM metadata fast-path failed");
    assert_eq!(jpg_l2.stage, "metadata-fast-path");
}
