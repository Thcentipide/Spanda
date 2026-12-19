use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use wm_core::PHash256;
use wm_keys::{
    derive_device_key, derive_device_pub, ed25519_sign, generate_device_certificate,
    generate_master_keypair, DevicePublicKey,
};
use wm_ledger::{
    merkle_verify, query_by_tile_hashes, serve, submit_entry, LedgerClient, LedgerError,
    LedgerEntry, LedgerState,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn start_test_server(state: LedgerState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    format!("http://{}", addr)
}

#[tokio::test]
async fn test_ledger_server_submit_query_reject_and_persistence() {
    let (master_priv, master_pub) = generate_master_keypair();
    let data_file = std::env::temp_dir().join(format!("aluvex_ledger_test_{}.jsonl", now_ms()));
    let _ = std::fs::remove_file(&data_file);

    let state = LedgerState::with_persistence(master_pub.0, data_file.clone()).unwrap();
    let base_url = start_test_server(state).await;
    let client = LedgerClient::new(&base_url);

    let health = client.health().await.unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.entries, 0);

    let ts = now_ms();
    let device_id = b"server-test-device";
    let nonce = [21u8; 32];
    let dev_priv = derive_device_key(&master_priv, device_id, &nonce);
    let dev_pub = derive_device_pub(&dev_priv);
    let cert = generate_device_certificate(
        &master_priv,
        &dev_pub,
        "Aluvex Test Org",
        device_id,
        ts + 3_600_000,
        &nonce,
    );

    let mut tile_hash = [0xAAu8; 32];
    tile_hash[0] = 0x55;
    let mut entry = LedgerEntry {
        phash_original: PHash256([0x11u8; 32]),
        phash_watermarked: PHash256([0x22u8; 32]),
        tile_phashes: vec![PHash256(tile_hash)],
        tiles_x: 1,
        tiles_y: 1,
        original_width: 256,
        original_height: 256,
        timestamp_ms: ts,
        device_pub_key: dev_pub.0,
        org_name: cert.org_name.clone(),
        device_signature: [0u8; 64],
        authority_cert: cert.clone(),
    };
    entry.device_signature = ed25519_sign(&dev_priv.0, &entry.to_signing_bytes());

    // Valid submit succeeds and returns verifiable Merkle inclusion proof
    let proof = submit_entry(&entry, &client).await.unwrap();
    assert_eq!(proof.leaf_index, 0);
    assert!(merkle_verify(&proof));

    // Exact query and fuzzy query (within Hamming distance <= 40) match
    let mut fuzzy = tile_hash;
    fuzzy[1] ^= 0xFF; // 8 bit flips
    let hits = query_by_tile_hashes(&[PHash256(fuzzy)], &client, 5).await.unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0], entry);

    // Entry lookup by index returns entry + proof
    let fetched = client.get_entry(0).await.unwrap();
    assert_eq!(fetched.entry, entry);
    assert!(merkle_verify(&fetched.proof));

    // Forged certificate is rejected
    let (rogue_priv, rogue_pub) = generate_master_keypair();
    let rogue_cert = generate_device_certificate(
        &rogue_priv,
        &DevicePublicKey(rogue_pub.0),
        "Rogue",
        b"rogue",
        ts + 3_600_000,
        &[3u8; 32],
    );
    let mut forged = entry.clone();
    forged.authority_cert = rogue_cert;
    forged.device_pub_key = rogue_pub.0;
    forged.device_signature = ed25519_sign(&rogue_priv.0, &forged.to_signing_bytes());
    match submit_entry(&forged, &client).await {
        Err(LedgerError::Rejected { reason, .. }) => {
            assert_eq!(reason, "InvalidCertificateSignature");
        }
        other => panic!("Expected InvalidCertificateSignature, got {:?}", other),
    }

    // Expired certificate is rejected
    let exp_cert = generate_device_certificate(
        &master_priv,
        &dev_pub,
        "Aluvex Test Org",
        device_id,
        ts.saturating_sub(10_000),
        &nonce,
    );
    let mut expired = entry.clone();
    expired.authority_cert = exp_cert;
    expired.device_signature = ed25519_sign(&dev_priv.0, &expired.to_signing_bytes());
    match submit_entry(&expired, &client).await {
        Err(LedgerError::Rejected { reason, .. }) => assert_eq!(reason, "CertificateExpired"),
        other => panic!("Expected CertificateExpired, got {:?}", other),
    }

    // Reload from JSONL persistence into a fresh server instance
    let reloaded_state = LedgerState::with_persistence(master_pub.0, data_file.clone()).unwrap();
    let reloaded_url = start_test_server(reloaded_state).await;
    let reloaded_client = LedgerClient::new(&reloaded_url);
    let cp = reloaded_client.get_checkpoint().await.unwrap();
    assert_eq!(cp.entries, 1);
    let persisted_hits = query_by_tile_hashes(&[PHash256(tile_hash)], &reloaded_client, 1)
        .await
        .unwrap();
    assert_eq!(persisted_hits.len(), 1);
    assert_eq!(persisted_hits[0], entry);

    let _ = std::fs::remove_file(&data_file);
}
