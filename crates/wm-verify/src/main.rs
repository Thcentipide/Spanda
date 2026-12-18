use clap::Parser;
use std::path::{Path, PathBuf};
use wm_core::PHash256;
use wm_detect::verify_layer1;
use wm_ledger::{bytes_to_hex, hex_to_bytes, load_key32_from_file, LedgerClient};
use wm_verify::{
    extract_watermark_device, verify_layer2, VerifyLayer2Options, DEFAULT_MASTER_PUB,
};

#[derive(Parser, Debug)]
#[command(
    name = "wm-verify",
    about = "Verify Spanda watermarks (Layer 1 public detection, Layer 2 ledger auth, optional Layer 3 extraction)"
)]
struct Args {
    /// Path to suspect image
    #[arg(long)]
    input: PathBuf,

    /// Base URL of the ledger HTTP server (required unless --layer1-only is set)
    #[arg(long)]
    ledger_url: Option<String>,

    /// Optional path to override the compiled-in K_master_pub.const (32 raw bytes or hex)
    #[arg(long)]
    master_pub: Option<PathBuf>,

    /// Enable opt-in Stage 2 rotation fallback (16px stride × 24 angles)
    #[arg(long)]
    rotation: bool,

    /// Optional device key file (DeviceCredentials JSON or 32-byte raw/hex key) for Layer 3
    #[arg(long)]
    device_key: Option<PathBuf>,

    /// Optional hex-encoded phash_original override for Layer 3 when Layer 2 does not match
    #[arg(long)]
    original_phash: Option<String>,

    /// Per-tile DCT QIM step size for Layer 3 extraction
    #[arg(long, default_value_t = 16.0)]
    delta_dct: f64,

    /// Run offline Layer 1 presence detection only (skip ledger queries)
    #[arg(long)]
    layer1_only: bool,
}

fn load_device_secret(path: &Path) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if let Ok(text) = std::fs::read_to_string(path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(arr) = val.get("device_secret").and_then(|v| v.as_array()) {
                if arr.len() == 32 {
                    let mut out = [0u8; 32];
                    for (i, item) in arr.iter().enumerate() {
                        out[i] = item
                            .as_u64()
                            .ok_or("Invalid byte in device_secret")?
                            .try_into()?;
                    }
                    return Ok(out);
                }
            }
        }
    }
    Ok(load_key32_from_file(path)?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if !args.layer1_only && args.ledger_url.is_none() {
        return Err("--ledger-url is required unless --layer1-only is passed".into());
    }

    let k_master_pub = match &args.master_pub {
        Some(path) => load_key32_from_file(path)?,
        None => DEFAULT_MASTER_PUB,
    };

    let raw_bytes = std::fs::read(&args.input)?;
    let img = image::load_from_memory(&raw_bytes)?;

    // Layer 1: Public physical presence detection
    let layer1 = verify_layer1(&img, &k_master_pub);
    if layer1.detected {
        println!("Layer 1: DETECTED (p={:.2e})", layer1.p_value);
    } else {
        println!("Layer 1: NOT DETECTED (p={:.2e})", layer1.p_value);
    }

    // Layer 2: Ledger authentication
    let mut matched_phash_orig: Option<PHash256> = None;
    if !args.layer1_only {
        let client = LedgerClient::new(args.ledger_url.as_deref().unwrap());
        let layer2 = verify_layer2(
            &img,
            Some(&raw_bytes),
            &k_master_pub,
            &client,
            VerifyLayer2Options {
                enable_rotation: args.rotation,
            },
        )
        .await;

        match layer2 {
            Some(m) => {
                println!("Layer 2: AUTHENTICATED (via {})", m.stage);
                println!("  Organization: {}", m.entry.org_name);
                println!("  Timestamp:    {}", m.entry.timestamp_ms);
                println!(
                    "  Device Key:   {}",
                    bytes_to_hex(&m.entry.device_pub_key[..8])
                );
                println!(
                    "  Grid:         {}x{} ({} tiles)",
                    m.entry.tiles_x,
                    m.entry.tiles_y,
                    m.entry.tile_phashes.len()
                );
                matched_phash_orig = Some(m.entry.phash_original);
            }
            None => {
                println!("Layer 2: NO MATCH FOUND");
            }
        }
    }

    // Layer 3: Optional device-key extraction
    if let Some(key_path) = &args.device_key {
        let k_dev = load_device_secret(key_path)?;
        let phash_override = if let Some(hex_str) = &args.original_phash {
            let bytes = hex_to_bytes(hex_str)?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "--original-phash must decode to 32 bytes")?;
            Some(PHash256(arr))
        } else {
            matched_phash_orig
        };

        match extract_watermark_device(&img, &k_dev, phash_override, args.delta_dct) {
            Some(extraction) => {
                println!(
                    "Layer 3: Device Extraction Results (pHash={})",
                    bytes_to_hex(&extraction.phash_used.0[..8])
                );
                for result in &extraction.tile_results {
                    println!(
                        "  Tile {}: {}/256 bits match, confidence {:.1}%",
                        result.tile_idx,
                        result.match_count,
                        result.avg_confidence * 100.0
                    );
                }
            }
            None => println!("Layer 3: Image too small for tile extraction (< 256x256)"),
        }
    }

    Ok(())
}
