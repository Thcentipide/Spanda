use crate::entry::LedgerEntry;
use crate::merkle::MerkleInclusionProof;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wm_core::PHash256;

/// Errors returned by ledger serialization, HTTP client calls, or server rejections.
#[derive(Error, Debug)]
pub enum LedgerError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Ledger rejected entry ({reason}): {message}")]
    Rejected { reason: String, message: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Unexpected HTTP status {status}: {body}")]
    UnexpectedStatus { status: u16, body: String },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct QueryRequest {
    pub hashes: Vec<PHash256>,
    pub limit: usize,
    #[serde(default)]
    pub max_distance: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct QueryResponse {
    pub entries: Vec<LedgerEntry>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CheckpointResponse {
    pub entries: usize,
    pub root: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EntryWithProofResponse {
    pub entry: LedgerEntry,
    pub proof: MerkleInclusionProof,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HealthResponse {
    pub status: String,
    pub entries: usize,
    pub root: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RejectionBody {
    pub reason: String,
    pub message: String,
}

/// Async HTTP client for submitting watermark entries and querying an Aluvex ledger node.
#[derive(Debug, Clone)]
pub struct LedgerClient {
    base_url: String,
    http: reqwest::Client,
}

impl LedgerClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let trimmed = base_url.into().trim_end_matches('/').to_string();
        Self {
            base_url: trimmed,
            http: reqwest::Client::new(),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn health(&self) -> Result<HealthResponse, LedgerError> {
        let url = format!("{}/health", self.base_url);
        let resp = self.http.get(url).send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(LedgerError::UnexpectedStatus { status, body });
        }
        Ok(resp.json().await?)
    }

    pub async fn get_checkpoint(&self) -> Result<CheckpointResponse, LedgerError> {
        let url = format!("{}/checkpoint", self.base_url);
        let resp = self.http.get(url).send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(LedgerError::UnexpectedStatus { status, body });
        }
        Ok(resp.json().await?)
    }

    pub async fn get_entry(&self, index: u64) -> Result<EntryWithProofResponse, LedgerError> {
        let url = format!("{}/entries/{}", self.base_url, index);
        let resp = self.http.get(url).send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(LedgerError::UnexpectedStatus { status, body });
        }
        Ok(resp.json().await?)
    }

    pub async fn submit(&self, entry: &LedgerEntry) -> Result<MerkleInclusionProof, LedgerError> {
        let url = format!("{}/entries", self.base_url);
        let resp = self.http.post(url).json(entry).send().await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp.json().await?);
        }
        let body = resp.text().await.unwrap_or_default();
        if let Ok(rej) = serde_json::from_str::<RejectionBody>(&body) {
            return Err(LedgerError::Rejected {
                reason: rej.reason,
                message: rej.message,
            });
        }
        Err(LedgerError::UnexpectedStatus {
            status: status.as_u16(),
            body,
        })
    }

    pub async fn query_hashes(
        &self,
        query_hashes: &[PHash256],
        limit: usize,
        max_distance: Option<u32>,
    ) -> Result<Vec<LedgerEntry>, LedgerError> {
        let url = format!("{}/query", self.base_url);
        let req = QueryRequest {
            hashes: query_hashes.to_vec(),
            limit,
            max_distance,
        };
        let resp = self.http.post(url).json(&req).send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(LedgerError::UnexpectedStatus { status, body });
        }
        let parsed: QueryResponse = resp.json().await?;
        Ok(parsed.entries)
    }
}

/// Submits a signed `LedgerEntry` to the ledger node and returns its Merkle inclusion proof.
pub async fn submit_entry(
    entry: &LedgerEntry,
    client: &LedgerClient,
) -> Result<MerkleInclusionProof, LedgerError> {
    client.submit(entry).await
}

/// Queries the ledger for entries matching any of `query_hashes` within default Hamming distance.
pub async fn query_by_tile_hashes(
    query_hashes: &[PHash256],
    client: &LedgerClient,
    limit: usize,
) -> Result<Vec<LedgerEntry>, LedgerError> {
    client.query_hashes(query_hashes, limit, None).await
}
