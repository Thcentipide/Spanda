use image::{DynamicImage, Rgb, RgbImage};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use wm_core::{
    chacha20_select_coefficients, compute_phash256, compute_spreading_seed,
    extract_grid_metadata_from_bytes, PHash256,
};
use wm_detect::verify_layer1;
use wm_embed::{embed_and_sign, DeviceCredentials, EmbedOptions};
use wm_keys::{
    derive_device_key, derive_device_pub, ed25519_sign, generate_device_certificate,
    generate_master_keypair, hmac_sha256, DevicePublicKey, MasterPrivateKey,
};
use wm_ledger::{
    merkle_verify, query_by_tile_hashes, serve, submit_entry, LedgerClient, LedgerEntry,
    LedgerError, LedgerState,
};
use wm_verify::{
    extract_watermark_authority, extract_watermark_device, verify_layer2, VerifyLayer2Options,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn make_rich_image(w: u32, h: u32, seed: u64) -> DynamicImage {
    let mut img = RgbImage::new(w, h);
    let mut rng = ChaCha20Rng::seed_from_u64(seed * 7919 + 42);
    let phase = seed as f64 * 0.91;
    for (x, y, px) in img.enumerate_pixels_mut() {
        let xf = x as f64 / w as f64;
        let yf = y as f64 / h as f64;
        let mut r = 75.0 + 120.0 * xf + 40.0 * (yf * 11.0 + phase).sin();
        let mut g = 185.0 - 95.0 * yf + 35.0 * (xf * 7.0 + yf * 3.0 + phase).cos();
        let mut b = 85.0 + 85.0 * (xf * yf * 20.0 + phase).sin() + 40.0 * (1.0 - xf);
        if xf > 0.12 && xf < 0.42 && yf > 0.08 && yf < 0.58 {
            r += 40.0;
            g -= 50.0;
        }
        if xf > 0.55 && xf < 0.90 && yf > 0.35 && yf < 0.82 {
            b += 65.0;
            g -= 30.0;
            r -= 35.0;
        }
        let dx = xf - 0.30;
        let dy = yf - 0.75;
        if dx * dx + dy * dy < 0.032 {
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

fn provision_device(
    master_priv: &MasterPrivateKey,
    org: &str,
    device_id: &[u8],
    nonce: [u8; 32],
    expiry_ms: u64,
) -> DeviceCredentials {
    let dev_priv = derive_device_key(master_priv, device_id, &nonce);
    let dev_pub = derive_device_pub(&dev_priv);
    let cert = generate_device_certificate(master_priv, &dev_pub, org, device_id, expiry_ms, &nonce);
    DeviceCredentials {
        device_secret: dev_priv.0,
        device_pub: dev_pub.0,
        authority_cert: cert,
    }
}

async fn start_ledger(k_master_pub: [u8; 32]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, LedgerState::new(k_master_pub)).await;
    });
    format!("http://{}", addr)
}

/// Strips PNG tEXt chunks (`b"tEXt"`) while preserving valid PNG framing and CRC-free image data.
fn strip_png_text_chunks(png_bytes: &[u8]) -> Vec<u8> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    assert!(png_bytes.starts_with(PNG_SIG), "Expected PNG bytes");
    let mut out = Vec::with_capacity(png_bytes.len());
    out.extend_from_slice(PNG_SIG);
    let mut pos = 8usize;
    while pos + 12 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[pos],
            png_bytes[pos + 1],
            png_bytes[pos + 2],
            png_bytes[pos + 3],
        ]) as usize;
        let chunk_type = &png_bytes[pos + 4..pos + 8];
        let chunk_end = pos + 12 + len;
        if chunk_end > png_bytes.len() {
            break;
        }
        if chunk_type != b"tEXt" {
            out.extend_from_slice(&png_bytes[pos..chunk_end]);
        }
        pos = chunk_end;
    }
    out
}

#[tokio::test]
async fn test_happy_path_1024x1024_all_layers() {
    let (master_priv, master_pub) = generate_master_keypair();
    let creds = provision_device(
        &master_priv,
        "Aluvex Integration Labs",
        b"int-dev-1024",
        [11u8; 32],
        now_ms() + 3_600_000,
    );
    let url = start_ledger(master_pub.0).await;
    let client = LedgerClient::new(&url);

    let img = make_rich_image(1024, 1024, 7);
    let out = embed_and_sign(&img, &creds, &master_pub.0, false, EmbedOptions::default()).unwrap();
    assert_eq!(out.entry.tiles_x, 4);
    assert_eq!(out.entry.tiles_y, 4);
    assert_eq!(out.entry.tile_phashes.len(), 16);
    assert!(
        out.psnr_rgb_db >= 40.0,
        "1024x1024 combined PSNR below 40 dB: {:.2}",
        out.psnr_rgb_db
    );

    let proof = submit_entry(&out.entry, &client).await.unwrap();
    assert!(merkle_verify(&proof));

    let loaded = image::load_from_memory(&out.encoded_bytes).unwrap();

    // Layer 1 public presence test
    let l1 = verify_layer1(&loaded, &master_pub.0);
    assert!(l1.detected, "Layer 1 failed on 1024x1024 image: p={:.3e}", l1.p_value);

    // Layer 2 Stage 0: metadata fast-path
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
    assert_eq!(m0.entry.org_name, "Aluvex Integration Labs");

    // Layer 2 Stage 1: metadata stripped -> 8px stride search
    let m1 = verify_layer2(
        &loaded,
        None,
        &master_pub.0,
        &client,
        VerifyLayer2Options::default(),
    )
    .await
    .expect("Stage 1 stride-8px fallback failed");
    assert_eq!(m1.stage, "stride-8px");
    assert_eq!(m1.entry.phash_original, out.entry.phash_original);

    // Layer 3: device-key extraction across all 16 tiles
    let l3 = extract_watermark_device(
        &loaded,
        &creds.device_secret,
        Some(m0.entry.phash_original),
        EmbedOptions::default().delta_dct,
    )
    .unwrap();
    assert_eq!(l3.tile_results.len(), 16);
    for t in &l3.tile_results {
        assert!(
            t.match_count >= 240,
            "Tile {} matched only {}/256 bits",
            t.tile_idx,
            t.match_count
        );
    }

    // Layer 4: authority extraction matches Layer 3 across all 16 tiles
    let l4 = extract_watermark_authority(
        &loaded,
        &master_priv.0,
        &m0.entry,
        EmbedOptions::default().delta_dct,
    )
    .unwrap();
    assert_eq!(l4.tile_results, l3.tile_results);
}

#[tokio::test]
async fn test_framing_attack_prevention() {
    let (master_priv, master_pub) = generate_master_keypair();
    let (rogue_priv, rogue_pub) = generate_master_keypair();
    let url = start_ledger(master_pub.0).await;
    let client = LedgerClient::new(&url);
    let ts = now_ms();

    let clean = make_rich_image(512, 512, 99);
    let clean_phash = compute_phash256(&clean);
    let tile_phash = compute_phash256(&clean.crop_imm(0, 0, 256, 256));

    // (a) Forged authority certificate signed by rogue key
    let rogue_cert = generate_device_certificate(
        &rogue_priv,
        &DevicePublicKey(rogue_pub.0),
        "Forged Org",
        b"rogue-dev",
        ts + 3_600_000,
        &[4u8; 32],
    );
    let mut forged = LedgerEntry {
        phash_original: clean_phash,
        phash_watermarked: clean_phash,
        tile_phashes: vec![tile_phash],
        tiles_x: 1,
        tiles_y: 1,
        original_width: 512,
        original_height: 512,
        timestamp_ms: ts,
        device_pub_key: rogue_pub.0,
        org_name: "Forged Org".to_string(),
        device_signature: [0u8; 64],
        authority_cert: rogue_cert,
    };
    forged.device_signature = ed25519_sign(&rogue_priv.0, &forged.to_signing_bytes());
    match submit_entry(&forged, &client).await {
        Err(LedgerError::Rejected { reason, .. }) => {
            assert_eq!(reason, "InvalidCertificateSignature");
        }
        other => panic!("Expected InvalidCertificateSignature, got {:?}", other),
    }

    // (b) Valid device certificate with tampered org_name inside certificate
    let valid_creds = provision_device(
        &master_priv,
        "Legit Org",
        b"legit-dev",
        [22u8; 32],
        ts + 3_600_000,
    );
    let mut tampered_cert = valid_creds.authority_cert.clone();
    tampered_cert.org_name = "Impersonated Org".to_string();
    let mut tampered_entry = forged.clone();
    tampered_entry.authority_cert = tampered_cert;
    tampered_entry.device_pub_key = valid_creds.device_pub;
    tampered_entry.org_name = "Impersonated Org".to_string();
    tampered_entry.device_signature =
        ed25519_sign(&valid_creds.device_secret, &tampered_entry.to_signing_bytes());
    match submit_entry(&tampered_entry, &client).await {
        Err(LedgerError::Rejected { reason, .. }) => {
            assert_eq!(reason, "InvalidCertificateSignature");
        }
        other => panic!("Expected InvalidCertificateSignature on tampered org, got {:?}", other),
    }

    // (c) Key mismatch between entry.device_pub_key and cert.device_pub
    let mut mismatch = tampered_entry.clone();
    mismatch.authority_cert = valid_creds.authority_cert.clone();
    mismatch.device_pub_key = rogue_pub.0;
    mismatch.device_signature = ed25519_sign(&rogue_priv.0, &mismatch.to_signing_bytes());
    match submit_entry(&mismatch, &client).await {
        Err(LedgerError::Rejected { reason, .. }) => {
            assert_eq!(reason, "DeviceKeyMismatch");
        }
        other => panic!("Expected DeviceKeyMismatch, got {:?}", other),
    }

    // (d) Valid cert + matching key + matching org_name, invalid device signature
    let mut bad_sig = mismatch.clone();
    bad_sig.device_pub_key = valid_creds.device_pub;
    bad_sig.org_name = valid_creds.authority_cert.org_name.clone();
    bad_sig.device_signature = [0x5Au8; 64];
    match submit_entry(&bad_sig, &client).await {
        Err(LedgerError::Rejected { reason, .. }) => {
            assert_eq!(reason, "InvalidDeviceSignature");
        }
        other => panic!("Expected InvalidDeviceSignature, got {:?}", other),
    }

    // (e) Valid cert + matching key + valid device signature, spoofed entry.org_name
    let mut spoof_org = mismatch.clone();
    spoof_org.device_pub_key = valid_creds.device_pub;
    spoof_org.org_name = "Impersonated Org".to_string();
    spoof_org.device_signature =
        ed25519_sign(&valid_creds.device_secret, &spoof_org.to_signing_bytes());
    match submit_entry(&spoof_org, &client).await {
        Err(LedgerError::Rejected { reason, .. }) => {
            assert_eq!(reason, "OrgNameMismatch");
        }
        other => panic!("Expected OrgNameMismatch, got {:?}", other),
    }

    // Clean image must remain absent from the ledger (CANNOT VERIFY)
    let hits = query_by_tile_hashes(&[tile_phash], &client, 5).await.unwrap();
    assert!(hits.is_empty(), "Framing attempt leaked into ledger");
    let l2 = verify_layer2(&clean, None, &master_pub.0, &client, VerifyLayer2Options::default()).await;
    assert!(l2.is_none());
}

#[tokio::test]
async fn test_certificate_expiry_rejection() {
    let (master_priv, master_pub) = generate_master_keypair();
    let url = start_ledger(master_pub.0).await;
    let client = LedgerClient::new(&url);
    let ts = now_ms();

    let expired_creds = provision_device(
        &master_priv,
        "Expired Org",
        b"expired-dev",
        [33u8; 32],
        ts.saturating_sub(60_000),
    );
    let ph = PHash256([0x44u8; 32]);
    let mut entry = LedgerEntry {
        phash_original: ph,
        phash_watermarked: ph,
        tile_phashes: vec![ph],
        tiles_x: 1,
        tiles_y: 1,
        original_width: 256,
        original_height: 256,
        timestamp_ms: ts,
        device_pub_key: expired_creds.device_pub,
        org_name: expired_creds.authority_cert.org_name.clone(),
        device_signature: [0u8; 64],
        authority_cert: expired_creds.authority_cert,
    };
    entry.device_signature = ed25519_sign(&expired_creds.device_secret, &entry.to_signing_bytes());

    match submit_entry(&entry, &client).await {
        Err(LedgerError::Rejected { reason, .. }) => assert_eq!(reason, "CertificateExpired"),
        other => panic!("Expected CertificateExpired, got {:?}", other),
    }
}

#[tokio::test]
async fn test_metadata_stripping_falls_back_to_stage1() {
    let (master_priv, master_pub) = generate_master_keypair();
    let creds = provision_device(
        &master_priv,
        "Metadata Test Org",
        b"meta-dev-01",
        [44u8; 32],
        now_ms() + 3_600_000,
    );
    let url = start_ledger(master_pub.0).await;
    let client = LedgerClient::new(&url);

    let img = make_rich_image(512, 512, 13);
    let out = embed_and_sign(&img, &creds, &master_pub.0, false, EmbedOptions::default()).unwrap();
    submit_entry(&out.entry, &client).await.unwrap();

    // Metadata is initially present
    assert!(extract_grid_metadata_from_bytes(&out.encoded_bytes).is_some());

    // Strip the PNG tEXt chunk cleanly
    let stripped_bytes = strip_png_text_chunks(&out.encoded_bytes);
    assert!(extract_grid_metadata_from_bytes(&stripped_bytes).is_none());

    let stripped_img = image::load_from_memory(&stripped_bytes).unwrap();
    let matched = verify_layer2(
        &stripped_img,
        Some(&stripped_bytes),
        &master_pub.0,
        &client,
        VerifyLayer2Options::default(),
    )
    .await
    .expect("Stage 1 failed after metadata stripping");
    assert_eq!(matched.stage, "stride-8px");
    assert_eq!(matched.entry.org_name, "Metadata Test Org");
}

#[test]
fn test_statistical_averaging_and_oracle_properties() {
    let img_a = make_rich_image(512, 512, 1);
    let img_b = make_rich_image(512, 512, 2);
    let ph_a = compute_phash256(&img_a);
    let ph_b = compute_phash256(&img_b);
    let dev_1 = [0x11u8; 32];
    let dev_2 = [0x22u8; 32];

    let seed_a1 = compute_spreading_seed(&dev_1, &ph_a);
    let seed_b1 = compute_spreading_seed(&dev_1, &ph_b);
    let seed_a2 = compute_spreading_seed(&dev_2, &ph_a);
    assert_ne!(seed_a1, seed_b1, "Same device must get unique seed per image");
    assert_ne!(seed_a1, seed_a2, "Different devices must get unique seed per image");

    // Across 256 payload bits in tile 0 (20 coeffs from 9,216 candidates each),
    // expected random overlap per bit is 20 * 20 / 9216 ≈ 0.043 coeffs (~11 total).
    let mut total_overlap_diff_img = 0usize;
    let mut total_overlap_diff_dev = 0usize;
    for bit_idx in 0u16..256 {
        let tag = [0u32.to_le_bytes().as_slice(), bit_idx.to_le_bytes().as_slice()].concat();
        let s_a1: HashSet<_> = chacha20_select_coefficients(&hmac_sha256(&seed_a1, &tag), 20, 5, 13)
            .into_iter()
            .collect();
        let s_b1: HashSet<_> = chacha20_select_coefficients(&hmac_sha256(&seed_b1, &tag), 20, 5, 13)
            .into_iter()
            .collect();
        let s_a2: HashSet<_> = chacha20_select_coefficients(&hmac_sha256(&seed_a2, &tag), 20, 5, 13)
            .into_iter()
            .collect();
        total_overlap_diff_img += s_a1.intersection(&s_b1).count();
        total_overlap_diff_dev += s_a1.intersection(&s_a2).count();
    }
    assert!(
        total_overlap_diff_img < 60,
        "Unexpected cross-image coeff overlap: {}/5120",
        total_overlap_diff_img
    );
    assert!(
        total_overlap_diff_dev < 60,
        "Unexpected cross-device coeff overlap: {}/5120",
        total_overlap_diff_dev
    );

    // Public Layer 1 oracle resistance: wrong master key must reject watermarked image.
    let (_k_priv, k_pub) = generate_master_keypair();
    let (_other_priv, other_pub) = generate_master_keypair();
    let (wm, _, _, _, _) = wm_embed::embed_watermark_pixels(&img_a, &k_pub.0, &dev_1, 16.0).unwrap();
    let wrong_res = verify_layer1(&wm, &other_pub.0);
    assert!(!wrong_res.detected, "Wrong key triggered public Layer 1 oracle: p={:.3e}", wrong_res.p_value);
}
