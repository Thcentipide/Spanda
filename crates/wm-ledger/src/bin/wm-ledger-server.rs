use clap::Parser;
use std::path::PathBuf;
use tokio::net::TcpListener;
use wm_ledger::{load_key32_from_file, serve, LedgerState};

#[derive(Parser, Debug)]
#[command(
    name = "wm-ledger-server",
    about = "Local HTTP mock/transparency ledger server for Aluvex"
)]
struct Args {
    /// Socket address to listen on (e.g. 127.0.0.1:8080)
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: String,

    /// Path to K_master_pub (32 raw bytes or 64-character hex file)
    #[arg(long)]
    master_pub: PathBuf,

    /// Optional JSONL file path for persisting accepted ledger entries
    #[arg(long)]
    data_file: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let k_master_pub = load_key32_from_file(&args.master_pub)?;
    let state = match args.data_file {
        Some(path) => LedgerState::with_persistence(k_master_pub, path)?,
        None => LedgerState::new(k_master_pub),
    };

    let listener = TcpListener::bind(&args.bind).await?;
    println!("wm-ledger-server listening on http://{}", listener.local_addr()?);
    serve(listener, state).await?;
    Ok(())
}
