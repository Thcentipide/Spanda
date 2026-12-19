use clap::Parser;
use std::path::PathBuf;
use wm_embed::{
    embed_and_sign, DeviceCredentials, EmbedOptions, DEFAULT_DELTA_DCT, DEFAULT_MASTER_PUB,
};
use wm_ledger::{
    bytes_to_hex, hash_entry_cbor, load_key32_from_file, merkle_verify_entry, submit_entry,
    LedgerClient,
};

#[derive(Parser, Debug)]
#[command(
    name = "wm-embed",
    about = "Embed Aluvex watermarks into images and register provenance on the ledger"
)]
struct Args {
    /// Path to input image (PNG, JPEG, etc.; minimum 256x256)
    #[arg(long)]
    input: PathBuf,

    /// Path to output watermarked image (.png or .jpg/.jpeg)
    #[arg(long)]
    output: PathBuf,

    /// Path to provisioned device credentials JSON file (from wm-keygen)
    #[arg(long)]
    key: PathBuf,

    /// Base URL of the ledger HTTP server (required unless --skip-ledger is set)
    #[arg(long)]
    ledger_url: Option<String>,

    /// Optional path to override the compiled-in K_master_pub.const (32 raw bytes or hex)
    #[arg(long)]
    master_pub: Option<PathBuf>,

    /// Per-tile DCT QIM step size
    #[arg(long, default_value_t = DEFAULT_DELTA_DCT)]
    delta_dct: f64,

    /// JPEG output quality (1..=100, ignored for PNG)
    #[arg(long, default_value_t = 90)]
    jpeg_quality: u8,

    /// Embed watermark and metadata locally without submitting to a ledger server
    #[arg(long)]
    skip_ledger: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if !args.skip_ledger && args.ledger_url.is_none() {
        return Err("--ledger-url is required unless --skip-ledger is passed".into());
    }

    let k_master_pub = match &args.master_pub {
        Some(path) => load_key32_from_file(path)?,
        None => DEFAULT_MASTER_PUB,
    };

    let creds = DeviceCredentials::load_from_file(&args.key)?;
    let img = image::open(&args.input)?;

    let ext = args
        .output
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_jpeg = matches!(ext.as_str(), "jpg" | "jpeg");
    if !is_jpeg && ext != "png" {
        return Err("Output path must end with .png, .jpg, or .jpeg".into());
    }

    let out = embed_and_sign(
        &img,
        &creds,
        &k_master_pub,
        is_jpeg,
        EmbedOptions {
            delta_dct: args.delta_dct,
            jpeg_quality: args.jpeg_quality,
        },
    )?;

    if !args.skip_ledger {
        let ledger_url = args.ledger_url.as_deref().unwrap();
        let client = LedgerClient::new(ledger_url);
        let expected_leaf = hash_entry_cbor(&out.entry)?;
        let proof = submit_entry(&out.entry, &client).await?;
        if !merkle_verify_entry(&expected_leaf, &proof) {
            return Err("Ledger returned an invalid or mismatched Merkle inclusion proof".into());
        }
        let checkpoint = client.get_checkpoint().await?;
        let leaf_idx = proof.leaf_index as usize;
        if checkpoint.entries <= leaf_idx {
            return Err("Ledger checkpoint does not include the submitted leaf index".into());
        }
        if checkpoint.entries == leaf_idx + 1 {
            if checkpoint.root != bytes_to_hex(&proof.root) {
                return Err("Ledger checkpoint root does not match returned Merkle proof".into());
            }
        } else {
            let fetched = client.get_entry(proof.leaf_index).await?;
            if fetched.entry != out.entry
                || !merkle_verify_entry(&expected_leaf, &fetched.proof)
                || bytes_to_hex(&fetched.proof.root) != checkpoint.root
            {
                return Err("Ledger entry fetch failed checkpoint/entry binding verification".into());
            }
        }
        println!(
            "Ledger entry accepted: leaf_index={} root={}",
            proof.leaf_index,
            bytes_to_hex(&proof.root)
        );
    }

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&args.output, &out.encoded_bytes)?;

    println!("Watermarked image saved to {}", args.output.display());
    println!(
        "  Dimensions:        {}x{} ({}x{} tiles)",
        out.image.width(),
        out.image.height(),
        out.grid_metadata.tiles_x,
        out.grid_metadata.tiles_y
    );
    println!("  RGB PSNR:          {:.2} dB", out.psnr_rgb_db);
    println!(
        "  pHash original:    {}",
        bytes_to_hex(&out.entry.phash_original.0)
    );
    println!(
        "  pHash watermarked: {}",
        bytes_to_hex(&out.entry.phash_watermarked.0)
    );

    Ok(())
}
