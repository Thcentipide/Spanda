use clap::{Parser, Subcommand};
use rand::RngCore;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use wm_embed::DeviceCredentials;
use wm_keys::{
    derive_device_key, derive_device_pub, generate_device_certificate, generate_master_keypair,
    MasterPrivateKey,
};
use wm_ledger::{bytes_to_hex, load_key32_from_file};

#[derive(Parser, Debug)]
#[command(
    name = "wm-keygen",
    about = "Generate Aluvex master keypairs and provision device credentials"
)]
struct Args {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate a new Ed25519 master keypair (store private key offline / in HSM)
    InitMaster {
        /// Output path for K_master_secret (keep strictly confidential)
        #[arg(long)]
        priv_out: PathBuf,
        /// Output path for K_master_pub (baked into verifiers as K_master_pub.const)
        #[arg(long)]
        pub_out: PathBuf,
        /// Write hex-encoded strings instead of raw 32-byte binary files
        #[arg(long)]
        hex: bool,
    },
    /// Derive a device keypair and sign an AuthorityCertificate
    ProvisionDevice {
        /// Path to K_master_secret (32 raw bytes or 64-char hex)
        #[arg(long)]
        master_priv: PathBuf,
        /// Organization name recorded in the certificate
        #[arg(long)]
        org: String,
        /// Unique device identifier string
        #[arg(long)]
        device_id: String,
        /// Certificate lifetime in days from now (default: 365)
        #[arg(long, default_value_t = 365)]
        expiry_days: u64,
        /// Optional explicit expiry timestamp in milliseconds since Unix epoch
        #[arg(long)]
        expiry_ms: Option<u64>,
        /// Output path for provisioned DeviceCredentials JSON file
        #[arg(long)]
        out: PathBuf,
    },
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    match args.command {
        Commands::InitMaster {
            priv_out,
            pub_out,
            hex,
        } => {
            let (master_priv, master_pub) = generate_master_keypair();
            if hex {
                std::fs::write(&priv_out, bytes_to_hex(&master_priv.0))?;
                std::fs::write(&pub_out, bytes_to_hex(&master_pub.0))?;
            } else {
                std::fs::write(&priv_out, master_priv.0)?;
                std::fs::write(&pub_out, master_pub.0)?;
            }
            println!("Generated master keypair:");
            println!("  K_master_secret: {} (KEEP SECRET / OFFLINE)", priv_out.display());
            println!("  K_master_pub:    {}", pub_out.display());
            println!("  Public key hex:  {}", bytes_to_hex(&master_pub.0));
        }
        Commands::ProvisionDevice {
            master_priv,
            org,
            device_id,
            expiry_days,
            expiry_ms,
            out,
        } => {
            let master_secret = MasterPrivateKey(load_key32_from_file(&master_priv)?);
            let mut nonce = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut nonce);

            let device_priv = derive_device_key(&master_secret, device_id.as_bytes(), &nonce);
            let device_pub = derive_device_pub(&device_priv);
            let expiry = expiry_ms.unwrap_or_else(|| now_ms() + expiry_days * 86_400_000);
            let cert = generate_device_certificate(
                &master_secret,
                &device_pub,
                &org,
                device_id.as_bytes(),
                expiry,
                &nonce,
            );

            let creds = DeviceCredentials {
                device_secret: device_priv.0,
                device_pub: device_pub.0,
                authority_cert: cert,
            };
            creds.save_to_file(&out)?;
            println!("Provisioned device credentials -> {}", out.display());
            println!("  Organization: {}", org);
            println!("  Device ID:    {}", device_id);
            println!("  Device pub:   {}", bytes_to_hex(&device_pub.0));
            println!("  Expiry (ms):  {}", expiry);
        }
    }
    Ok(())
}
