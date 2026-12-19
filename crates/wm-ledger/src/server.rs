use crate::client::{
    CheckpointResponse, EntryWithProofResponse, HealthResponse, LedgerError, QueryRequest,
    QueryResponse, RejectionBody,
};
use crate::entry::{verify_entry_for_acceptance, LedgerEntry, LedgerRejection};
use crate::merkle::{merkle_append, MerkleTree};
use crate::mih::{MihIndex, DEFAULT_MAX_HAMMING_DISTANCE};
use crate::serialize::{bytes_to_hex, deserialize_entry_json, hash_entry_cbor, serialize_entry_json};
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Default)]
struct LedgerStore {
    entries: Vec<LedgerEntry>,
    merkle: MerkleTree,
    mih: MihIndex,
}

/// Shared state for the local/mock HTTP ledger server.
#[derive(Clone)]
pub struct LedgerState {
    k_master_pub: [u8; 32],
    store: Arc<RwLock<LedgerStore>>,
    persistence_path: Option<PathBuf>,
}

impl LedgerState {
    /// Creates an in-memory ledger state validating submissions against `k_master_pub`.
    pub fn new(k_master_pub: [u8; 32]) -> Self {
        Self {
            k_master_pub,
            store: Arc::new(RwLock::new(LedgerStore::default())),
            persistence_path: None,
        }
    }

    /// Creates a ledger state backed by a JSONL file (loading verified entries if it exists).
    pub fn with_persistence(k_master_pub: [u8; 32], path: PathBuf) -> Result<Self, LedgerError> {
        let mut store = LedgerStore::default();
        if path.exists() {
            let file = std::fs::File::open(&path)?;
            for (line_no, line) in BufReader::new(file).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry = deserialize_entry_json(&line).map_err(|e| {
                    LedgerError::Serialization(format!("Line {}: {}", line_no + 1, e))
                })?;
                let leaf_hash = hash_entry_cbor(&entry)?;
                let entry_id = store.entries.len();
                store.mih.insert_entry(entry_id, &entry);
                merkle_append(&mut store.merkle, leaf_hash);
                store.entries.push(entry);
            }
        }
        Ok(Self {
            k_master_pub,
            store: Arc::new(RwLock::new(store)),
            persistence_path: Some(path),
        })
    }
}

fn rejection_response(err: LedgerRejection) -> Response {
    let reason = match err {
        LedgerRejection::InvalidCertificateSignature => "InvalidCertificateSignature",
        LedgerRejection::CertificateExpired => "CertificateExpired",
        LedgerRejection::InvalidDeviceSignature => "InvalidDeviceSignature",
        LedgerRejection::DeviceKeyMismatch => "DeviceKeyMismatch",
        LedgerRejection::OrgNameMismatch => "OrgNameMismatch",
        LedgerRejection::InvalidTileGrid => "InvalidTileGrid",
    };
    (
        StatusCode::FORBIDDEN,
        Json(RejectionBody {
            reason: reason.to_string(),
            message: err.to_string(),
        }),
    )
        .into_response()
}

async fn handle_health(State(state): State<LedgerState>) -> Json<HealthResponse> {
    let store = state.store.read().await;
    Json(HealthResponse {
        status: "ok".to_string(),
        entries: store.entries.len(),
        root: bytes_to_hex(&store.merkle.root()),
    })
}

async fn handle_checkpoint(State(state): State<LedgerState>) -> Json<CheckpointResponse> {
    let store = state.store.read().await;
    Json(CheckpointResponse {
        entries: store.entries.len(),
        root: bytes_to_hex(&store.merkle.root()),
    })
}

async fn handle_submit_entry(
    State(state): State<LedgerState>,
    Json(entry): Json<LedgerEntry>,
) -> Response {
    let now_ms = now_unix_ms();
    if let Err(rej) = verify_entry_for_acceptance(&entry, &state.k_master_pub, now_ms) {
        return rejection_response(rej);
    }

    let leaf_hash = match hash_entry_cbor(&entry) {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(RejectionBody {
                    reason: "SerializationError".to_string(),
                    message: e.to_string(),
                }),
            )
                .into_response();
        }
    };

    let json_line = if state.persistence_path.is_some() {
        match serialize_entry_json(&entry) {
            Ok(s) => Some(s),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(RejectionBody {
                        reason: "SerializationError".to_string(),
                        message: e.to_string(),
                    }),
                )
                    .into_response();
            }
        }
    } else {
        None
    };

    let mut store = state.store.write().await;
    if let (Some(path), Some(line)) = (&state.persistence_path, json_line) {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        match OpenOptions::new().create(true).append(true).open(path) {
            Ok(mut f) => {
                if let Err(e) = writeln!(f, "{}", line) {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(RejectionBody {
                            reason: "PersistenceError".to_string(),
                            message: e.to_string(),
                        }),
                    )
                        .into_response();
                }
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(RejectionBody {
                        reason: "PersistenceError".to_string(),
                        message: e.to_string(),
                    }),
                )
                    .into_response();
            }
        }
    }

    let entry_id = store.entries.len();
    store.mih.insert_entry(entry_id, &entry);
    let proof = merkle_append(&mut store.merkle, leaf_hash);
    store.entries.push(entry);

    (StatusCode::CREATED, Json(proof)).into_response()
}

async fn handle_get_entry(
    State(state): State<LedgerState>,
    AxumPath(index): AxumPath<usize>,
) -> Response {
    let store = state.store.read().await;
    match (store.entries.get(index), store.merkle.proof(index)) {
        (Some(entry), Some(proof)) => (
            StatusCode::OK,
            Json(EntryWithProofResponse {
                entry: entry.clone(),
                proof,
            }),
        )
            .into_response(),
        _ => (
            StatusCode::NOT_FOUND,
            Json(RejectionBody {
                reason: "NotFound".to_string(),
                message: format!("Ledger entry {} not found", index),
            }),
        )
            .into_response(),
    }
}

async fn handle_query(
    State(state): State<LedgerState>,
    Json(req): Json<QueryRequest>,
) -> Json<QueryResponse> {
    let max_distance = req
        .max_distance
        .unwrap_or(DEFAULT_MAX_HAMMING_DISTANCE)
        .min(DEFAULT_MAX_HAMMING_DISTANCE);
    let limit = req.limit.max(1);

    let store = state.store.read().await;
    let mut best_by_entry: HashMap<usize, u32> = HashMap::new();
    for hash in &req.hashes {
        for (entry_id, dist) in store.mih.query_with_distances(hash, max_distance) {
            best_by_entry
                .entry(entry_id)
                .and_modify(|d| {
                    if dist < *d {
                        *d = dist;
                    }
                })
                .or_insert(dist);
        }
    }

    let mut ranked: Vec<(usize, u32)> = best_by_entry.into_iter().collect();
    ranked.sort_by_key(|&(entry_id, dist)| (dist, entry_id));
    ranked.truncate(limit);

    let entries = ranked
        .into_iter()
        .filter_map(|(id, _)| store.entries.get(id).cloned())
        .collect();

    Json(QueryResponse { entries })
}

/// Builds the Axum HTTP router for the Aluvex ledger server.
pub fn build_router(state: LedgerState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/checkpoint", get(handle_checkpoint))
        .route("/entries", post(handle_submit_entry))
        .route("/entries/{index}", get(handle_get_entry))
        .route("/query", post(handle_query))
        .with_state(state)
}

/// Serves the ledger HTTP API on an already-bound `TcpListener`.
pub async fn serve(listener: TcpListener, state: LedgerState) -> Result<(), std::io::Error> {
    axum::serve(listener, build_router(state)).await
}
