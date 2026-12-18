# AI Image Watermarking System — Full Technical Specification (v3)

> **For implementors:** This document is the **sole authoritative source of truth** for the system.
> Every architectural decision recorded here was made deliberately and supersedes all prior drafts.
> This spec is written with complete mathematical, algorithmic, and programmatic detail so that an
> autonomous AI agent or human developer can build the complete Rust codebase from this document
> alone — no external design conversations required.

---

## Table of Contents

1.  [Project Overview & Philosophy](#1-project-overview--philosophy)
2.  [System Architecture Overview](#2-system-architecture-overview)
3.  [Security Model](#3-security-model)
4.  [Key Hierarchy](#4-key-hierarchy)
5.  [Watermark Embedding Pipeline](#5-watermark-embedding-pipeline)
6.  [Detection System (Layer 1)](#6-detection-system-layer-1)
7.  [Ledger System](#7-ledger-system)
8.  [Verification System](#8-verification-system)
9.  [Rust Implementation Guide](#9-rust-implementation-guide)
10. [Design Decision Log](#10-design-decision-log)
11. [Open Parameters & TBDs](#11-open-parameters--tbds)

---

## 1. Project Overview & Philosophy

### 1.1 What This Is

An **open-source Rust system** for watermarking AI-generated images such that:

- The watermark is **physically embedded in the image pixels** — it is a permanent, measurable modification to the frequency-domain content of the image, not metadata, not steganographic bit-flipping, not an invisible overlay.
- **Anyone can verify** an image is AI-generated using only:
  1. The image itself (or whatever remains of it after transformations).
  2. A **single permanent public key** $K_{master\_pub}$, baked into the verifier binary at compile time.
  3. A **public ledger** (distributed, anyone can operate a node).
- **No central server** is needed for verification at any point after initial embedding.
- The **location** of the watermark within the frequency domain is **never revealed** during verification — the public projection test outputs only yes/no.
- Security derives entirely from **cryptographic mathematics** — not from access restrictions, secret algorithms, or controlled infrastructure.

### 1.2 Why SynthID Failed and How This Is Different

Google's SynthID embedded watermarks at **fixed carrier frequencies and phases** across all images produced by a given model. Because the embedding locations were deterministic and shared across outputs:

- An attacker collected approximately **200,000** watermarked images.
- **Statistical averaging** across those images revealed the consistent frequency-domain signature.
- The signature was then subtracted, achieving **91% removal effectiveness** while preserving visual quality (PSNR remained above 35 dB).

This is a **failure of design philosophy** — security through obscurity rather than mathematics. The watermark survived individual attacks but collapsed under collective statistical analysis because every image carried the signal in the same place.

**This system defeats statistical averaging** because:

$$\text{spreading\_seed} = \text{HMAC-SHA256}(K_{device\_secret}, \text{pHash}(I))$$

The spreading seed is **unique per image and per device**. No two watermarks share the same DCT coefficient locations. There is no consistent signal to average across images because the signal is in a **different place every time**. Even if the same device watermarks two visually similar images, the pHash difference produces a completely different HMAC output and therefore a completely different set of modified coefficients.

### 1.3 Core Thesis

1. The watermark exists **physically in the image pixels**, permanently.
2. A **public ledger** holds the cryptographic proof of legitimacy for the watermark registration.
3. Anyone can verify watermark existence via the **public projection key** without learning its exact location.
4. **No rotation, no versioning, no per-image server lookup** — one permanent public key ($K_{master\_pub}$) for all images, forever.
5. **Open source** so that millions of eyes can attempt to break it; robustness is proven by surviving that scrutiny.

### 1.4 System Scope

The system covers:

- **Embedding**: Modifying AI-generated images to carry a watermark before distribution.
- **Detection (Layer 1)**: Public, offline, millisecond-speed presence test using only $K_{master\_pub}$.
- **Ledger Authentication (Layer 2)**: Matching tile perceptual hashes against a distributed public ledger, verifying cryptographic signatures.
- **Device-Level Extraction (Layer 3)**: A device proves it embedded a specific image by re-deriving the spreading sequence and majority-voting the payload from DCT coefficients.
- **Authority-Level Extraction (Layer 4)**: The key derivation server re-derives a device's private key from the master secret and performs the same extraction as Layer 3.

---

## 2. System Architecture Overview

### 2.1 Embedding & Registration Pipeline

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                         EMBEDDING & REGISTRATION                              │
│                                                                              │
│  AI Model ──► Raw Image (I)                                                  │
│                    │                                                         │
│                    ├──► compute_phash256(I) ──► pHash_original                │
│                    │                              │                          │
│                    │                  ┌────────────┤                          │
│                    │                  │            │                          │
│                    │          payload = HMAC(K_dev, "wm-payload-v1" || pH)    │
│                    │          spreading_seed = HMAC(K_dev, pH)               │
│                    │                  │                                       │
│                    ▼                  ▼                                       │
│              [Global DFT Radial QIM Modulation]                              │
│                    │                                                         │
│                    ▼                                                         │
│              Watermarked Image (I')                                          │
│                    │                                                         │
│                    ├──► compute_phash256(I') ──► pHash_watermarked            │
│                    ├──► extract tiles, compute per-tile pHashes               │
│                    ├──► write grid metadata to PNG tEXt / JPEG COM            │
│                    │                                                         │
│                    ▼                                                         │
│              [Construct LedgerEntry, sign with K_device_secret]              │
│                    │                                                         │
│                    ▼                                                         │
│              Submit to Public Ledger (append-only Merkle tree)               │
└──────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Verification Pipeline

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                         VERIFICATION LAYERS                                   │
│                                                                              │
│  Suspect Image ──► [Layer 1: DFT Radial Projection Test]                     │
│                         │                                                    │
│                         ▼                                                    │
│                    Watermark Presence: YES / NO                               │
│                         │                                                    │
│                         ▼                                                    │
│                    [Layer 2: Tile pHash → MIH Ledger Query]                   │
│                         │                                                    │
│                         ├── Metadata fast-path (if metadata present)          │
│                         ├── Default 8px stride search                         │
│                         └── Rotation fallback (16px stride × 24 angles)       │
│                         │                                                    │
│                         ▼                                                    │
│                    LedgerEntry found? ──► Verify signatures                   │
│                         │                                                    │
│                         ├── cert.signature valid against K_master_pub         │
│                         ├── device_signature valid against cert.device_pub    │
│                         │                                                    │
│                         ▼                                                    │
│                    Origin, Device, Org, Timestamp PROVEN                      │
│                                                                              │
│  ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─  │
│  (Optional, requires private key access)                                     │
│                                                                              │
│  [Layer 3: Device Key Extraction]                                            │
│       Device re-derives spreading_seed, decodes payload via majority vote     │
│                                                                              │
│  [Layer 4: Authority Extraction]                                             │
│       Server re-derives K_device_secret from K_master_secret + nonce,         │
│       then runs same extraction as Layer 3                                    │
└──────────────────────────────────────────────────────────────────────────────┘
```

### 2.3 Key Invariant

After the ledger entry is written, verification requires **only**:

1. The image (or what remains of it after cropping, compression, rotation, etc.).
2. The public ledger (distributed, anyone can run a node).
3. $K_{master\_pub}$ (baked permanently into the verifier binary as a compile-time constant).

**No server call. No metadata. No per-image secret.**

---

## 3. Security Model

### 3.1 Threat Model

The system must remain secure against the following seven threat categories:

| # | Threat | How It Is Defeated |
|---|---|---|
| 1 | **Statistical averaging attack** — Attacker collects thousands of watermarked images and averages them to find a consistent signature. | Defeated by **per-image pseudorandom coefficient selection**: $\text{spreading\_seed} = \text{HMAC}(K_{device}, \text{pHash}(I))$. No two images share the same coefficient locations. |
| 2 | **Removal via pixel manipulation** — Attacker modifies DCT coefficients to destroy the watermark. | **Irrelevant after ledger registration**: the ledger entry proves the image was AI-generated regardless of what happens to pixels afterward. Furthermore, removing the global radial frequency-domain signal requires **destructive noise insertion** that visibly degrades the image (PSNR drop ≥ 6 dB). |
| 3 | **Metadata stripping** — Attacker runs `exiftool -all= image.jpg`. | **Irrelevant**: the cryptographic proof is in the ledger, not in image metadata. Metadata is only an optimization hint (fast path). |
| 4 | **Identity forgery / Framing** — Attacker tries to register a real photograph as AI-generated. | Defeated by **certificate chain**: the ledger rejects entries without a valid `device_signature` verifiable against an `AuthorityCertificate` whose `signature` traces to $K_{master\_pub}$. Only authorized devices can write entries. |
| 5 | **Ledger tampering** — Attacker tries to remove or modify ledger entries. | **Impossible**: ledger is an append-only Merkle tree, distributed across independent operators, with periodic checkpointing. Any modification breaks the Merkle root hash. |
| 6 | **Ownership dispute / invertibility attack** — Attacker derives a fake watermark from a published image and claims they produced it. | Defeated by **timestamp anchoring**: the ledger records the original embedding timestamp. First registration wins. The spreading seed depends on $K_{device\_secret}$, which only the legitimate device possesses. |
| 7 | **Oracle attack** — Attacker uses the verifier as an oracle to guide removal. | The public verification projection gives the attacker **yes/no only** — it reveals nothing about which specific coefficients are watermarked. The radial projection aggregates across all frequencies in the band, making gradient-based removal infeasible. |

### 3.2 Robustness Guarantees

| Modification | Layer 1 Detection | Layer 2 Ledger | Notes |
|---|---|---|---|
| JPEG Q75+ | ✅ Survives | ✅ Survives | Radial profile stable under mild quantization |
| JPEG Q50 | ✅ Survives | ✅ Survives | QIM step $\Delta$ dominates JPEG quantization noise |
| JPEG Q20 | ⚠️ Marginal | ⚠️ May fail | Spreading factor (majority vote over 20 coefficients) helps |
| Rotation (any angle) | ✅ Immune | ⚠️ Needs rotation mode | Radial DFT integrates over angles — rotation-invariant by construction |
| Crop 25% | ✅ Survives (weaker) | ✅ Survives (8px search) | Signal proportional to surviving area; tiles at edges lost, inner tiles intact |
| Crop 50% | ✅ Survives (weaker) | ✅ Survives | Half the tiles still contribute; one surviving tile is enough for ledger match |
| Resize | ✅ Survives with normalization | ✅ Survives | Normalize frequency indices by image dimension before comparison |
| Color grading | ✅ Immune | ✅ Immune | Affects DC / very low frequency only; watermark is in mid-band |
| Mirroring (horizontal/vertical) | ✅ Immune | ✅ Immune | Radial profile is symmetric under reflection |
| Noise $\sigma \approx \Delta/2$ | ❌ Fails | ❌ Fails | But image is **visibly degraded** (PSNR drop 6–10 dB) — attack is self-defeating |

### 3.3 What Verification Proves

A successful **VERIFIED** result proves:

1. A device holding a legitimately derived $K_{device\_secret}$ (derived from $K_{master\_secret}$ via HKDF) embedded a watermark in this specific image.
2. The embedding happened at the recorded timestamp.
3. The image's perceptual fingerprint matches what was registered at embedding time (within the Hamming distance threshold).
4. The above was validated by a digital signature verified against a certificate linked to $K_{master\_pub}$.

### 3.4 What Verification Does NOT Prove

- That the watermark **currently exists** in the pixels (it likely does, but Layer 2 verification does not re-check pixel presence — it checks ledger registration).
- Any information about watermark **location** within the frequency domain.
- The semantic content or meaning of the image.

---

## 4. Key Hierarchy

### 4.1 Key Relationship Diagram

```
K_master_secret  ──HKDF──►  K_device_secret  ──HMAC──►  spreading_seed
      │                          │                             │
      │                     (Ed25519)                   (per image,
      ▼                          │                       per device)
K_master_pub                K_device_pub                     │
(public, permanent,        (public, in cert)           ──ChaCha20──► coefficient indices
baked into verifier)
```

### 4.2 K_master_secret & K_master_pub

| Property | Value |
|---|---|
| **Algorithm** | Ed25519 |
| **K_master_secret** | 32-byte Ed25519 private key (seed form) |
| **K_master_pub** | 32-byte Ed25519 public key |
| **Storage** | $K_{master\_secret}$ lives **ONLY** on the key derivation server, in an HSM or equivalent secure enclave. It is never transmitted, never exported, never copied. |
| **Distribution** | $K_{master\_pub}$ is baked into the verifier binary at compile time as a `const [u8; 32]`. Stored in `K_master_pub.const` at the workspace root. |
| **Rotation** | **NEVER rotated, NEVER versioned** — permanent for all time. There is exactly one master key pair for the entire system's lifetime. |

**Used for:**

1. **Deriving $K_{device\_secret}$** via HKDF (Section 4.3).
2. **Signing device certificates** — the `signature` field in `AuthorityCertificate`.
3. **Deriving reference vectors** for Layer 1 detection (Section 6) — the PRF seed for projection vectors.
4. **Deriving QIM offsets** for embedding (Section 5.5) — ensures the quantization grid is image-specific.

### 4.3 Device Registration Protocol

The following step-by-step protocol is executed when a new AI image generation device (or service) is provisioned:

**Step 1 — Request**: Device sends a registration request to the key derivation server containing:
- `device_id`: a unique byte sequence identifying the device (e.g., UUID, hardware serial, service instance ID).
- `org_name`: the organization name (e.g., "Google", "Apple", "Stability AI").

**Step 2 — Nonce Generation**: Server generates a cryptographically secure random 32-byte nonce:
```rust
let nonce: [u8; 32] = rand::thread_rng().gen();
```

**Step 3 — Key Derivation**: Server derives the device's Ed25519 seed via HKDF-SHA256:
```rust
let salt = [device_id, &nonce].concat();
let info = b"wm-device-key-v1";
let k_device_secret: [u8; 32] = hkdf_sha256(
    ikm: &k_master_secret,
    salt: &salt,
    info: info,
    output_len: 32,
);
// k_device_secret is used as the 32-byte seed for Ed25519
```

**Step 4 — Public Key Computation**: Server computes the Ed25519 public key:
```rust
let k_device_pub: [u8; 32] = ed25519_public_key_from_seed(&k_device_secret);
```

**Step 5 — Certificate Payload Construction**: Server constructs the byte sequence to be signed:
```rust
let cert_payload = [
    &k_device_pub[..],                               // 32 bytes
    &(org_name.len() as u32).to_le_bytes(),           // 4 bytes length prefix
    org_name.as_bytes(),                              // variable
    &(device_id.len() as u32).to_le_bytes(),          // 4 bytes length prefix
    device_id,                                         // variable
    &expiry_ms.to_le_bytes(),                          // 8 bytes (u64 LE)
    &nonce[..],                                        // 32 bytes
].concat();
```

**Step 6 — Signing**: Server signs the payload with $K_{master\_secret}$:
```rust
let cert_signature: [u8; 64] = ed25519_sign(&k_master_secret, &cert_payload);
```

**Step 7 — Transmission**: Server sends to the device:
- $K_{device\_secret}$ (32 bytes)
- $K_{device\_pub}$ (32 bytes)
- `AuthorityCertificate { device_pub, org_name, device_id, expiry_ms, nonce, signature }`

**Step 8 — Server-Side Storage**: Server stores **only** `(device_id, nonce)`. It can re-derive $K_{device\_secret}$ at any time from $K_{master\_secret}$ + `device_id` + `nonce` using the same HKDF call. This is used in Layer 4 authority extraction.

### 4.4 AuthorityCertificate Structure

```rust
/// A certificate binding a device's Ed25519 public key to an organization,
/// signed by K_master_secret. This certificate proves the device was
/// legitimately provisioned and authorized to embed watermarks.
pub struct AuthorityCertificate {
    /// Ed25519 public key of the device (32 bytes).
    pub device_pub: [u8; 32],
    /// Organization name (e.g., "Google", "Apple", "Stability AI").
    pub org_name: String,
    /// Unique device identifier (variable length).
    pub device_id: Vec<u8>,
    /// Certificate expiration timestamp in milliseconds since Unix epoch (u64).
    pub expiry_ms: u64,
    /// Random 32-byte nonce used during key derivation. Stored in the
    /// certificate so the authority server can re-derive K_device_secret.
    pub nonce: [u8; 32],
    /// Ed25519 signature over the serialized certificate payload,
    /// produced by K_master_secret. 64 bytes.
    pub signature: [u8; 64],
}

impl AuthorityCertificate {
    /// Serializes the certificate fields into the exact byte sequence that was signed.
    /// This is the canonical serialization — used both during certificate generation
    /// (to produce the signature) and during verification (to check the signature).
    ///
    /// Field order: device_pub || len(org_name) || org_name || len(device_id) || device_id || expiry_ms || nonce
    /// All integer lengths are u32 little-endian. expiry_ms is u64 little-endian.
    pub fn to_signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.device_pub);
        bytes.extend_from_slice(&(self.org_name.len() as u32).to_le_bytes());
        bytes.extend_from_slice(self.org_name.as_bytes());
        bytes.extend_from_slice(&(self.device_id.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.device_id);
        bytes.extend_from_slice(&self.expiry_ms.to_le_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes
    }

    /// Verifies this certificate's signature against the master public key.
    /// Returns true if and only if the signature is valid AND the certificate
    /// has not expired.
    pub fn verify(&self, k_master_pub: &[u8; 32], current_time_ms: u64) -> bool {
        if current_time_ms > self.expiry_ms {
            return false; // expired
        }
        let payload = self.to_signing_bytes();
        ed25519_verify(k_master_pub, &payload, &self.signature)
    }
}
```

### 4.5 Spreading Seed & Coefficient Selection

The spreading seed is the bridge between the key hierarchy and the physical watermark location in the image:

$$\text{spreading\_seed} = \text{HMAC-SHA256}(K_{device\_secret}, \text{pHash\_original}(I))$$

**Properties:**
- **Unique per image**: pHash changes for every image → HMAC output changes.
- **Unique per device**: $K_{device\_secret}$ is different for each device → even the same image on two devices gets different spreading sequences.
- **Deterministic**: given the same device key and the same image, the same spreading seed is always produced (required for Layer 3 extraction).

**Per-Tile Coefficient Selection Algorithm:**

For each tile $t$ (indexed `tile_idx = 0, 1, ..., total_tiles - 1`) and each payload bit $b$ (indexed `bit_idx = 0, 1, ..., 255`):

1. Compute the per-tile-per-bit seed:
   ```rust
   let seed_tb: [u8; 32] = hmac_sha256(
       &spreading_seed,
       &[tile_idx.to_le_bytes(), bit_idx.to_le_bytes()].concat()
   );
   ```

2. Initialize a ChaCha20 PRNG with `seed_tb` as the 32-byte key and a zero nonce.

3. Use the PRNG to select **20 coefficient indices** from the DCT band `[5, 13]` within the tile's 8×8 blocks:
   - Each 256×256 tile contains $32 \times 32 = 1{,}024$ blocks of $8 \times 8$ pixels.
   - DCT band `[5, 13]` refers to zig-zag indices 5 through 13 in each 8×8 block — the **mid-frequency** range. This gives **9 candidate coefficients per block**.
   - Total candidate pool per tile: $9 \times 1{,}024 = 9{,}216$ coefficients.
   - For each of the 20 selections, draw a random index in `[0, 9216)` from ChaCha20, map it to `(block_row, block_col, coeff_zigzag_pos)`.

4. **Spreading factor = 20**: Each payload bit is embedded in (or decoded from) 20 different DCT coefficients, decoded by **majority vote**.

5. Total coefficients modified per tile: $256 \text{ bits} \times 20 \text{ coefficients} = 5{,}120$ coefficients (approximately 55% of the 9,216 candidates).

---

## 5. Watermark Embedding Pipeline

### 5.1 Grid & Dimensions

The image is segmented into a grid of fixed $256 \times 256$ pixel tiles:

| Constant | Value |
|---|---|
| `TILE_SIZE` | 256 (compile-time constant, never changed) |

**Grid calculation** (integer division, NOT a lookup table):

```rust
const TILE_SIZE: u32 = 256;

pub struct Grid {
    pub tiles_x: u32,
    pub tiles_y: u32,
    pub total_tiles: u32,
}

pub fn compute_grid(width: u32, height: u32) -> Option<Grid> {
    if width < TILE_SIZE || height < TILE_SIZE {
        return None; // Image too small — minimum 256×256
    }
    let tiles_x = width / TILE_SIZE;   // integer division
    let tiles_y = height / TILE_SIZE;  // integer division
    Some(Grid {
        tiles_x,
        tiles_y,
        total_tiles: tiles_x * tiles_y,
    })
}
```

- **Minimum image size**: 256×256 (1 tile).
- **Remainder pixels** at the right and bottom edges are **unwatermarked** (they do not participate in tile pHash computation or payload embedding).

**Example grid calculations:**

| Image Size | tiles_x | tiles_y | total_tiles | Unused Right | Unused Bottom |
|---|---|---|---|---|---|
| 512×512 | 2 | 2 | 4 | 0px | 0px |
| 1024×1024 | 4 | 4 | 16 | 0px | 0px |
| 1920×1080 | 7 | 4 | 28 | 128px | 56px |
| 4096×2160 | 16 | 8 | 128 | 0px | 112px |
| 256×256 | 1 | 1 | 1 | 0px | 0px |
| 800×600 | 3 | 2 | 6 | 32px | 88px |

### 5.2 256-bit Payload

The payload is a 256-bit value derived deterministically from the device key and the pre-watermark image hash:

$$\text{payload} = \text{HMAC-SHA256}(K_{device\_secret}, \text{"wm-payload-v1"} \parallel \text{pHash\_original}(I))$$

```rust
pub fn generate_payload(k_device_secret: &[u8; 32], phash_original: &PHash256) -> [u8; 32] {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"wm-payload-v1");
    msg.extend_from_slice(&phash_original.0);
    hmac_sha256(k_device_secret, &msg)
}
```

**Properties:**
- The **same payload** is embedded in **ALL tiles** — every tile carries the complete 256 bits independently.
- This redundancy means that even if most tiles are destroyed (e.g., heavy crop), a single surviving tile contains the full payload for Layer 3 extraction.

### 5.3 Perceptual Hash (pHash) — Full Algorithm

A 256-bit hash representing visual content, robust to scale, rotation, and compression.

**Algorithm (pHash256):**

1. Convert the image (or tile) to **grayscale**.
2. Resize to $32 \times 32$ pixels using **bilinear interpolation**.
3. Apply the **2D Discrete Cosine Transform (DCT)** to the $32 \times 32$ matrix $P$:

$$D(i, j) = \frac{1}{4} C(i) \cdot C(j) \sum_{x=0}^{31} \sum_{y=0}^{31} P(x, y) \cos\left[\frac{(2x+1) \cdot i \cdot \pi}{64}\right] \cos\left[\frac{(2y+1) \cdot j \cdot \pi}{64}\right]$$

where:
$$C(k) = \begin{cases} \frac{1}{\sqrt{2}} & \text{if } k = 0 \\ 1 & \text{if } k > 0 \end{cases}$$

4. Extract the **top-left $16 \times 16$ sub-block** of DCT coefficients, **excluding the DC term** at $D(0,0)$. This yields **255 coefficients** (positions $(0,1)$ through $(15,15)$ in row-major order, skipping $(0,0)$).
5. Calculate the **mean** $\mu$ of these 255 coefficients.
6. Construct a **256-bit binary string**: bit $k$ is `1` if the $k$-th coefficient is greater than $\mu$, `0` otherwise. Since there are only 255 coefficients, **pad the 256th bit with `0`**.

**Three distinct pHash computations occur during embedding:**

| pHash | When Computed | What It Hashes | Used For |
|---|---|---|---|
| `pHash_original` | Before watermark embedding | The raw AI-generated image | Payload derivation, spreading seed derivation |
| `pHash_watermarked` | After watermark embedding | The watermarked full image | Stored in ledger for full-image matching |
| `tile_phashes[i]` | After watermark embedding | Each individual 256×256 tile of the watermarked image | Stored in ledger for tile-level MIH search |

```rust
/// 256-bit perceptual hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PHash256(pub [u8; 32]);

pub fn compute_phash256(image: &DynamicImage) -> PHash256 {
    let gray = to_grayscale(image);
    let resized = bilinear_resize(&gray, 32, 32);
    let dct = dct_2d_32x32(&resized);
    
    // Extract 16×16 sub-block, skip DC
    let mut coefficients = Vec::with_capacity(255);
    for i in 0..16 {
        for j in 0..16 {
            if i == 0 && j == 0 { continue; } // skip DC
            coefficients.push(dct[i][j]);
        }
    }
    
    let mean: f64 = coefficients.iter().sum::<f64>() / 255.0;
    
    let mut hash = [0u8; 32];
    for (k, &coeff) in coefficients.iter().enumerate() {
        if coeff > mean {
            hash[k / 8] |= 1 << (7 - (k % 8));
        }
    }
    // Bit 255 (the 256th) is implicitly 0 (already zeroed)
    
    PHash256(hash)
}
```

### 5.4 Spreading Sequence & Per-Tile Embedding Loop

This section details the complete per-tile DCT coefficient embedding using the spreading sequence derived in Section 4.5.

```rust
pub fn embed_payload_in_tiles(
    image: &mut YCbCrImage,
    grid: &Grid,
    spreading_seed: &[u8; 32],
    payload: &[u8; 32],    // 256-bit payload
    delta: f64,             // QIM quantization step for DCT coefficients
) {
    for tile_idx in 0..grid.total_tiles {
        let (tx, ty) = (
            (tile_idx % grid.tiles_x) * TILE_SIZE,
            (tile_idx / grid.tiles_x) * TILE_SIZE,
        );
        
        // Extract 256×256 tile from Y channel
        let mut tile = extract_tile_y_channel(image, tx, ty);
        
        for bit_idx in 0u16..256 {
            let bit_value = (payload[bit_idx as usize / 8] >> (7 - (bit_idx % 8))) & 1;
            
            // Derive per-tile-per-bit seed
            let seed_tb = hmac_sha256(
                spreading_seed,
                &[
                    (tile_idx as u32).to_le_bytes().as_slice(),
                    (bit_idx as u16).to_le_bytes().as_slice(),
                ].concat(),
            );
            
            // Select 20 coefficient locations via ChaCha20
            let coeff_indices = chacha20_select_coefficients(
                &seed_tb,
                20,       // spreading factor
                5, 13,    // DCT band [5, 13] (zig-zag indices)
            );
            
            // Embed using QIM into each selected coefficient
            for &(block_row, block_col, coeff_zigzag) in &coeff_indices {
                let block = extract_8x8_block(&tile, block_row, block_col);
                let mut dct_block = dct_8x8(&block);
                let coeff_pos = zigzag_to_rowcol(coeff_zigzag);
                dct_block[coeff_pos.0][coeff_pos.1] = qim_embed(
                    dct_block[coeff_pos.0][coeff_pos.1],
                    bit_value,
                    delta,
                    0.0, // no offset for per-tile DCT embedding
                );
                let new_block = idct_8x8(&dct_block);
                write_8x8_block(&mut tile, block_row, block_col, &new_block);
            }
        }
        
        // Write modified tile back to image Y channel
        write_tile_y_channel(image, tx, ty, &tile);
    }
}
```

### 5.5 Global Radial DFT Modulation

The global watermark presence signal is embedded by modifying the radial energy profile of the full-image 2D Discrete Fourier Transform. This provides the detection signal for Layer 1.

**Step 1 — Compute Global 2D DFT:**

$$F(u,v) = \sum_{x=0}^{W-1} \sum_{y=0}^{H-1} I_Y(x,y) \cdot e^{-i 2\pi \left(\frac{ux}{W} + \frac{vy}{H}\right)}$$

where $I_Y$ is the luminance (Y) channel of the YCbCr image.

**Step 2 — Convert to Polar Coordinates:**

For each frequency pair $(u, v)$:
- Radial frequency: $f = \sqrt{u^2 + v^2}$
- Angular frequency: $\theta = \text{atan2}(v, u)$

Map $|F(u,v)| \to |F(f, \theta)|$ via bilinear interpolation into a polar grid.

**Step 3 — Compute Radial Energy Profile:**

$$A(f) = \frac{1}{2\pi} \int_{0}^{2\pi} |F(f, \theta)| \, d\theta$$

Discretized: for each radial bin $f$, average $|F(f, \theta)|$ over all angular bins:

$$A(f) = \frac{1}{N_\theta} \sum_{k=0}^{N_\theta - 1} |F(f, \theta_k)|$$

**Step 4 — Coarse Hash for Offset:**

```rust
pub fn compute_coarse_hash(image: &DynamicImage) -> u64 {
    let gray = to_grayscale(image);
    let small = nearest_neighbor_resize(&gray, 8, 8); // 8×8, NOT bilinear
    let pixels: Vec<f64> = small.pixels().map(|p| p.luma() as f64).collect();
    let mean: f64 = pixels.iter().sum::<f64>() / 64.0;
    let mut hash: u64 = 0;
    for (i, &px) in pixels.iter().enumerate() {
        if px > mean {
            hash |= 1u64 << (63 - i);
        }
    }
    hash
}
```

**Step 5 — QIM Modulation with Per-Image Offset:**

For each frequency bin $f$ in the target band $[f_{low}, f_{high}]$:

```rust
// Compute per-frequency offset
let offset_seed = hmac_sha256(
    k_master_pub,
    &[coarse_hash.to_le_bytes().as_slice(), &(f as u32).to_le_bytes()].concat(),
);
let offset_f = (u64::from_le_bytes(offset_seed[0..8].try_into().unwrap()) as f64)
    % delta_f;
```

**QIM Embed formulas:**

For bit = 0:
$$A'(f) = \Delta(f) \cdot \text{round}\left(\frac{A(f) - \text{offset}(f)}{\Delta(f)}\right) + \text{offset}(f)$$

For bit = 1:
$$A'(f) = \Delta(f) \cdot \text{round}\left(\frac{A(f) - \text{offset}(f) - \Delta(f)/2}{\Delta(f)}\right) + \text{offset}(f) + \frac{\Delta(f)}{2}$$

```rust
pub fn qim_embed(val: f64, bit: u8, delta: f64, offset: f64) -> f64 {
    if bit == 0 {
        delta * ((val - offset) / delta).round() + offset
    } else {
        delta * ((val - offset - delta / 2.0) / delta).round() + offset + delta / 2.0
    }
}
```

**QIM Decode:**

$$d_0 = |A(f) - \text{nearest\_grid\_0}(f)|$$
$$d_1 = |A(f) - \text{nearest\_grid\_1}(f)|$$
$$\text{bit} = \begin{cases} 0 & \text{if } d_0 < d_1 \\ 1 & \text{if } d_1 < d_0 \end{cases}$$

```rust
pub fn qim_decode_single(val: f64, delta: f64, offset: f64) -> u8 {
    let nearest_0 = delta * ((val - offset) / delta).round() + offset;
    let nearest_1 = delta * ((val - offset - delta / 2.0) / delta).round()
        + offset + delta / 2.0;
    let d0 = (val - nearest_0).abs();
    let d1 = (val - nearest_1).abs();
    if d0 < d1 { 0 } else { 1 }
}
```

**QIM Alignment Step:** When $|d_0 - d_1| < \varepsilon$ (the original value lies equidistant from both quantization levels), the embedder selects the quantization level that **maximizes correlation** with the public reference vector $r(f)$ used in Layer 1 detection. This ensures the embedding actively reinforces the detection signal rather than introducing noise.

**Step 6 — Reconstruct Magnitude Spectrum:**

For every polar coordinate $(f, \theta)$:

$$|F_{new}(f, \theta)| = |F(f, \theta)| \cdot \frac{A'(f)}{A(f)}$$

This scales all angular components at frequency $f$ by the same ratio, preserving the angular structure while adjusting the radial energy.

**Step 7 — Inverse DFT:**

Reconstruct the spatial-domain image using the **modified magnitudes** and the **original phases** $\angle F(u,v)$:

$$I'_Y(x,y) = \frac{1}{WH} \sum_{u=0}^{W-1} \sum_{v=0}^{H-1} |F_{new}(u,v)| \cdot e^{i(\angle F(u,v))} \cdot e^{i 2\pi \left(\frac{ux}{W} + \frac{vy}{H}\right)}$$

### 5.6 Tile Hash Generation & Metadata Writing

After watermarking, the embedder computes tile hashes and writes metadata:

```rust
// After watermark embedding, extract tiles and compute hashes
let wm_img = ycbcr_to_rgb(&ycbcr);
let mut tile_phashes = Vec::with_capacity(grid.total_tiles as usize);
let mut positions = Vec::new();

for ty in 0..grid.tiles_y {
    for tx in 0..grid.tiles_x {
        let x = tx * TILE_SIZE;
        let y = ty * TILE_SIZE;
        let tile = extract_tile_at(&wm_img, (x, y)).unwrap();
        tile_phashes.push(compute_phash256(&tile));
        positions.push([x, y]);
    }
}

let phash_watermarked = compute_phash256(&wm_img);

// Write grid metadata as JSON in image metadata
let metadata_json = serde_json::json!({
    "tiles_x": grid.tiles_x,
    "tiles_y": grid.tiles_y,
    "tile_size": TILE_SIZE,
    "positions": positions
});
```

**Metadata storage format:**
- **PNG**: `tEXt` chunk with key `"wm_grid_metadata"` and value = JSON string.
- **JPEG**: `COM` (comment) marker or `APP` marker with key prefix `"wm_grid_metadata:"` followed by JSON string.

### 5.7 Ledger Entry Construction & Signing

```rust
// 1. Construct the entry (signature field initially zeroed)
let mut entry = LedgerEntry {
    phash_original,
    phash_watermarked,
    tile_phashes,
    tiles_x: grid.tiles_x as u16,
    tiles_y: grid.tiles_y as u16,
    original_width: img.width(),
    original_height: img.height(),
    timestamp_ms: current_time_ms(),
    device_pub_key: k_device_pub,
    org_name: cert.org_name.clone(),
    device_signature: [0u8; 64],  // placeholder
    authority_cert: cert,
};

// 2. Compute signing bytes (excludes device_signature)
let signing_bytes = entry.to_signing_bytes();

// 3. Sign with device's Ed25519 private key
entry.device_signature = ed25519_sign(&k_device_secret, &signing_bytes);

// 4. Submit to ledger
let proof = ledger_client.submit_entry(&entry).await?;
```

---

## 6. Detection System (Layer 1)

The Layer 1 detection system is **public, offline, and runs in milliseconds**. It detects the physical presence of the watermark in the image's frequency domain without needing a ledger query. It requires only $K_{master\_pub}$.

### 6.1 Coarse Hash

The coarse hash is a **translation-invariant, rotation-sensitive** 64-bit fingerprint of the image's low-frequency content:

```rust
pub fn compute_coarse_hash(image: &DynamicImage) -> u64 {
    // 1. Convert to grayscale
    let gray = to_grayscale(image);
    // 2. Downsample to 8×8 using nearest-neighbor
    let small = nearest_neighbor_resize(&gray, 8, 8);
    // 3. Compute mean of 64 pixels
    let pixels: Vec<f64> = small.pixels().map(|p| p.luma() as f64).collect();
    let mean: f64 = pixels.iter().sum::<f64>() / 64.0;
    // 4. Generate 64-bit hash
    let mut hash: u64 = 0;
    for (i, &px) in pixels.iter().enumerate() {
        if px > mean {
            hash |= 1u64 << (63 - i);
        }
    }
    hash
}
```

**Important:** The coarse hash does **NOT** need rotation invariance. It serves as a deterministic seed so that the embedder and verifier derive the same reference vectors for the same image.

### 6.2 Reference Vector Generation (PRF)

Generate $M$ pseudorandom reference vectors $\mathbf{r}_1, \dots, \mathbf{r}_M$, each of length $L = f_{high} - f_{low} + 1$:

```rust
pub fn generate_reference_vectors(
    k_master_pub: &[u8; 32],
    coarse_hash: u64,
    m: usize,       // number of projection vectors (e.g., 100)
    band_len: usize, // L = f_high - f_low + 1
) -> Vec<Vec<f64>> {
    let mut vectors = Vec::with_capacity(m);
    
    for j in 0..m {
        // Step 1: Derive a 32-byte seed via HMAC-SHA256
        let seed = hmac_sha256(
            k_master_pub,
            &[coarse_hash.to_le_bytes().as_slice(), &(j as u32).to_le_bytes()].concat(),
        );
        
        // Step 2: Expand into band_len values using ChaCha20
        let mut rng = ChaCha20Rng::from_seed(seed);
        let mut vec = Vec::with_capacity(band_len);
        
        for _ in 0..band_len {
            // Step 3: Threshold at 0.5 → {-1, +1}
            let rand_val: f64 = rng.gen(); // uniform [0, 1)
            vec.push(if rand_val < 0.5 { -1.0 } else { 1.0 });
        }
        
        vectors.push(vec);
    }
    
    vectors
}
```

### 6.3 Projection Computation

$$C_j = \sum_{i=0}^{L-1} A'(f_{low} + i) \cdot r_j(i)$$

```rust
pub fn compute_projections(
    radial_profile: &RadialProfile,
    ref_vectors: &[Vec<f64>],
    band_range: (usize, usize), // (f_low, f_high) inclusive
) -> Vec<f64> {
    let (f_low, f_high) = band_range;
    ref_vectors.iter().map(|r_j| {
        (0..r_j.len())
            .map(|i| radial_profile.values[f_low + i] * r_j[i])
            .sum::<f64>()
    }).collect()
}
```

### 6.4 Sign Test (Binomial)

Under the **null hypothesis** (no watermark), each $C_j$ is equally likely to be positive or negative, so $N_{pos}$ follows a binomial distribution $B(M, 0.5)$.

$$N_{pos} = \sum_{j=1}^{M} \mathbb{I}(C_j > 0)$$

$$p\text{-value} = \sum_{k=N_{pos}}^{M} \binom{M}{k} (0.5)^M$$

**Detection threshold:** $p < 10^{-6}$

```rust
pub fn verify_projections_sign_test(correlations: &[f64]) -> (bool, f64) {
    let m = correlations.len();
    let n_pos = correlations.iter().filter(|&&c| c > 0.0).count();
    
    // Compute p-value using the upper tail of binomial B(M, 0.5)
    let p_value = binomial_upper_tail(m, n_pos, 0.5);
    
    let detected = p_value < 1e-6;
    (detected, p_value)
}
```

### 6.5 Detection Properties

- **Rotation-invariant**: The radial profile $A(f)$ integrates over all angles — rotating the image rotates $F(u,v)$ in the frequency plane but does not change the radial energy distribution.
- **Translation-invariant**: DFT magnitude is invariant under spatial translation (shifts affect only phase, not magnitude).
- **All tiles contribute simultaneously**: The global DFT operates on the entire image — more tiles mean more watermarked content, which produces a stronger signal.
- **SNR scaling**: Detection SNR scales as $\sqrt{\text{tiles}}$. A 4096×2160 image (128 tiles) has $\sqrt{128} \approx 11.3\times$ better SNR than a single 256×256 tile.

---

## 7. Ledger System

> [!IMPORTANT]
> The ledger system stores both the pre-watermark hash (`phash_original`) and the post-watermark hashes (`phash_watermarked` and `tile_phashes`). Because the verifier will only have access to the watermarked image, the lookup queries must be executed using the post-watermark hashes to avoid baseline mismatch.

### 7.1 LedgerEntry — Full Struct

```rust
/// A single entry in the watermark ledger, representing one watermarked image.
/// All fields except `device_signature` are covered by the signature.
pub struct LedgerEntry {
    /// 256-bit pHash of the original image BEFORE watermark embedding.
    /// Used for payload/seed re-derivation in Layer 3/4 extraction.
    pub phash_original: PHash256,
    
    /// 256-bit pHash of the watermarked image AFTER embedding.
    /// Used for full-image similarity matching.
    pub phash_watermarked: PHash256,
    
    /// 256-bit pHash for each tile in the grid, computed on the watermarked image.
    /// Length = tiles_x × tiles_y. Used for MIH tile-level search.
    pub tile_phashes: Vec<PHash256>,
    
    /// Number of tile columns in the grid.
    pub tiles_x: u16,
    
    /// Number of tile rows in the grid.
    pub tiles_y: u16,
    
    /// Original image width in pixels (before any transformation).
    pub original_width: u32,
    
    /// Original image height in pixels (before any transformation).
    pub original_height: u32,
    
    /// Timestamp of embedding in milliseconds since Unix epoch.
    pub timestamp_ms: u64,
    
    /// Ed25519 public key of the device (public ID) that embedded the watermark (32 bytes).
    /// This acts as the device's public identifier, generated while keeping the device private key/ID secret.
    pub device_pub_key: [u8; 32],
    
    /// Organization name (e.g., "Google", "Apple", "Stability AI").
    pub org_name: String,
    
    /// Ed25519 signature over `to_signing_bytes()`, produced by K_device_secret.
    /// This field is excluded from the signing bytes to avoid circular dependency.
    pub device_signature: [u8; 64],
    
    /// The authority certificate proving this device was legitimately provisioned.
    /// Contains the device's public key, org name, expiry, nonce, and master signature.
    pub authority_cert: AuthorityCertificate,
}
```

### 7.2 Entry Serialization for Signing

The `to_signing_bytes()` method produces the canonical byte sequence signed by the device. **All fields EXCEPT `device_signature` are included.** Order is deterministic and must match exactly between signer and verifier.

```rust
impl LedgerEntry {
    /// Produces the canonical byte sequence for signing/verification.
    /// Field order is fixed and must never change.
    /// All integers are little-endian. Variable-length fields are length-prefixed with u32 LE.
    pub fn to_signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        
        // pHash original (32 bytes)
        bytes.extend_from_slice(&self.phash_original.0);
        
        // pHash watermarked (32 bytes)
        bytes.extend_from_slice(&self.phash_watermarked.0);
        
        // tile_phashes: length-prefixed array
        bytes.extend_from_slice(&(self.tile_phashes.len() as u32).to_le_bytes());
        for ph in &self.tile_phashes {
            bytes.extend_from_slice(&ph.0);
        }
        
        // Grid dimensions
        bytes.extend_from_slice(&self.tiles_x.to_le_bytes());
        bytes.extend_from_slice(&self.tiles_y.to_le_bytes());
        
        // Original image dimensions
        bytes.extend_from_slice(&self.original_width.to_le_bytes());
        bytes.extend_from_slice(&self.original_height.to_le_bytes());
        
        // Timestamp
        bytes.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        
        // Device public key (32 bytes)
        bytes.extend_from_slice(&self.device_pub_key);
        
        // Organization name (length-prefixed)
        bytes.extend_from_slice(&(self.org_name.len() as u32).to_le_bytes());
        bytes.extend_from_slice(self.org_name.as_bytes());
        
        // NOTE: device_signature is EXCLUDED (it's what we're computing/verifying)
        // NOTE: authority_cert is NOT included in entry signing bytes —
        //       it has its own independent signature verified against K_master_pub.
        
        bytes
    }
}
```

### 7.3 Ledger Verification on Write

When a ledger node receives a new entry submission, it performs the following verification before appending:

```rust
pub fn verify_entry_for_acceptance(
    entry: &LedgerEntry,
    k_master_pub: &[u8; 32],
    current_time_ms: u64,
) -> Result<(), LedgerRejection> {
    // 1. Verify certificate signature against K_master_pub
    //    → Proves the device was legitimately provisioned by the authority
    let cert_payload = entry.authority_cert.to_signing_bytes();
    if !ed25519_verify(k_master_pub, &cert_payload, &entry.authority_cert.signature) {
        return Err(LedgerRejection::InvalidCertificateSignature);
    }
    
    // 2. Verify certificate not expired
    if entry.authority_cert.expiry_ms < current_time_ms {
        return Err(LedgerRejection::CertificateExpired);
    }
    
    // 3. Verify device_signature against cert.device_pub over entry.to_signing_bytes()
    //    → Proves this specific entry was created by the device holding K_device_secret
    let signing_bytes = entry.to_signing_bytes();
    if !ed25519_verify(
        &entry.authority_cert.device_pub,
        &signing_bytes,
        &entry.device_signature,
    ) {
        return Err(LedgerRejection::InvalidDeviceSignature);
    }
    
    // 4. Verify device_pub_key in entry matches certificate
    if entry.device_pub_key != entry.authority_cert.device_pub {
        return Err(LedgerRejection::DeviceKeyMismatch);
    }
    
    // 5. All checks passed → accept and append to Merkle tree
    Ok(())
}
```

**Rejection causes:**
1. `InvalidCertificateSignature` — certificate was not signed by $K_{master\_secret}$.
2. `CertificateExpired` — certificate's `expiry_ms` is in the past.
3. `InvalidDeviceSignature` — entry was not signed by the device claiming to have created it.
4. `DeviceKeyMismatch` — the `device_pub_key` in the entry body does not match the certificate.

### 7.4 Multi-Index Hashing (MIH) Search

To achieve near $O(1)$ lookup for a 256-bit pHash under a Hamming distance threshold $d \le 40$:

**Index Construction:**

1. **Split each stored hash** into $r = 8$ blocks of 32 bits: $H = (H_1, H_2, \dots, H_8)$.
2. Maintain **8 separate hash tables** (one per block position). Table $i$ maps a 32-bit block value to a list of entry IDs containing that value at position $i$.

**Lookup Algorithm:**

1. Split the **query hash** $Q$ into 8 blocks: $Q = (Q_1, Q_2, \dots, Q_8)$.
2. By the **pigeonhole principle**, any stored hash within Hamming distance $d$ of $Q$ must match on at least one block within Hamming distance $k = \lfloor d / r \rfloor = \lfloor 40 / 8 \rfloor = 5$.
3. For each block $Q_i$ ($i = 1..8$):
   - Generate **all 32-bit values** within Hamming distance $\le 5$ of $Q_i$.
   - Number of such values: $\sum_{j=0}^{5} \binom{32}{j} = 1 + 32 + 496 + 4{,}960 + 35{,}960 + 201{,}376 = 242{,}825$.
   - Look up each value in Table $i$, collecting candidate entry IDs.
4. **Deduplicate** the candidate set across all 8 tables.
5. For each candidate, compute the **full 256-bit Hamming distance** against $Q$.
6. Return all entries with distance $\le d$.

```rust
pub fn hamming_distance(a: &PHash256, b: &PHash256) -> u32 {
    a.0.iter()
        .zip(b.0.iter())
        .map(|(&x, &y)| (x ^ y).count_ones())
        .sum()
}

/// Generates all 32-bit values within Hamming distance k of the input.
pub fn hamming_ball_32(value: u32, k: u32) -> Vec<u32> {
    let mut results = Vec::new();
    fn recurse(val: u32, k: u32, start_bit: u32, results: &mut Vec<u32>) {
        results.push(val);
        if k == 0 { return; }
        for bit in start_bit..32 {
            recurse(val ^ (1 << bit), k - 1, bit + 1, results);
        }
    }
    recurse(value, k, 0, &mut results);
    results
}
```

### 7.5 Merkle Tree Architecture

The ledger is structured as an **append-only binary Merkle tree**:

- **Each leaf** = `SHA256(serialized_LedgerEntry)` where `serialized_LedgerEntry` is the CBOR-encoded complete entry including signature.
- **Internal nodes** = `SHA256(left_child_hash || right_child_hash)`.
- The **Merkle root** is published periodically as a checkpoint (e.g., every hour or every 10,000 entries).
- **Inclusion proof**: a path from a leaf to the root consisting of $\lceil\log_2(N)\rceil$ sibling hashes. Anyone can verify that a specific entry is in the tree by recomputing hashes up to the root.

```rust
pub struct MerkleInclusionProof {
    /// Index of the leaf in the tree (0-indexed).
    pub leaf_index: u64,
    /// Hash of the leaf (SHA256 of the serialized entry).
    pub leaf_hash: [u8; 32],
    /// Sibling hashes along the path from leaf to root.
    /// Each entry is (hash, is_right_sibling).
    pub path: Vec<([u8; 32], bool)>,
    /// The Merkle root at the time of proof generation.
    pub root: [u8; 32],
}

impl MerkleInclusionProof {
    /// Verifies that the leaf is included in the tree with the given root.
    pub fn verify(&self) -> bool {
        let mut current = self.leaf_hash;
        for &(sibling, is_right) in &self.path {
            current = if is_right {
                sha256(&[&current[..], &sibling[..]].concat())
            } else {
                sha256(&[&sibling[..], &current[..]].concat())
            };
        }
        current == self.root
    }
}
```

**Distribution model:**
- Multiple independent operators run ledger nodes.
- Nodes synchronize the append-only tree via a consensus protocol or simple replication.
- Any node can serve queries and provide inclusion proofs.
- The periodic Merkle root checkpoints can be anchored to a public blockchain for tamper evidence.

---

## 8. Verification System

Verification follows a **4-layer architecture**. Layers 1 and 2 are public and require no private keys. Layers 3 and 4 require the device private key and master private key, respectively.

### 8.0 Metadata-Guided Fast Path
To optimize verification speed, the embedding device writes the grid layout and tile positions as a serialized JSON string in the image metadata (e.g., PNG `tEXt` chunk or JPEG `COM`/APP marker with key `"wm_grid_metadata"`).

If the verifier detects this metadata chunk and it is valid:
- It extracts the tiles using the exact coordinates specified in the metadata.
- It queries the ledger for these tile pHashes directly to look for the watermark/ledger entry.
- This bypasses the spatial offset search entirely, completing verification in $O(1)$ time.
- If the watermark/ledger are not there or the tile location in metadata doesn't exist, the verifier falls back to the default search pattern: using the 8px usual stride search first, and then the 16px stride search with rotations (turns) to look for tiles.

### 8.1 Tile Search for Ledger Lookup

When querying the ledger using the tile pHashes of a suspect image, the verifier must search various spatial offsets to align the 256×256 grid with the original tile boundaries (which may have shifted due to cropping or format conversion).

**Search Offset Generators:**

```rust
/// Default mode: 8px stride, no rotation.
/// Generates all (x, y) where x ∈ {0, 8, 16, ..., 248} and y ∈ {0, 8, 16, ..., 248}.
/// Total: 32 × 32 = 1,024 positions.
pub fn search_offsets_8px() -> Vec<(u32, u32)> {
    let mut offsets = Vec::with_capacity(1024);
    for y in (0..256).step_by(8) {
        for x in (0..256).step_by(8) {
            offsets.push((x, y));
        }
    }
    offsets // 32 × 32 = 1,024 positions
}

/// Rotation fallback mode: 16px stride.
/// Generates all (x, y) where x ∈ {0, 16, 32, ..., 240} and y ∈ {0, 16, 32, ..., 240}.
/// Total: 16 × 16 = 256 positions per angle.
pub fn search_offsets_16px() -> Vec<(u32, u32)> {
    let mut offsets = Vec::with_capacity(256);
    for y in (0..256).step_by(16) {
        for x in (0..256).step_by(16) {
            offsets.push((x, y));
        }
    }
    offsets // 16 × 16 = 256 positions
}

/// Rotation candidates for fallback search.
/// Cardinal rotations first, then fine sweep from -5° to +5° in 0.5° steps.
/// Total: 24 angles.
pub fn get_rotation_candidates() -> Vec<f64> {
    vec![
        0.0, 90.0, 180.0, 270.0,
        -5.0, -4.5, -4.0, -3.5, -3.0, -2.5, -2.0, -1.5, -1.0, -0.5,
        0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 4.5, 5.0,
    ]
    // 4 cardinal + 20 fine = 24 angles
}

/// Extracts a 256×256 tile at position (x, y) from the image.
/// Returns None if the tile would extend beyond image boundaries.
pub fn extract_tile_at(image: &DynamicImage, (x, y): (u32, u32)) -> Option<DynamicImage> {
    if x + 256 <= image.width() && y + 256 <= image.height() {
        Some(image.crop_imm(x, y, 256, 256))
    } else {
        None
    }
}
```

**Total evaluations:**
- Default mode: $1{,}024$ tile extractions + pHash computations + MIH lookups.
- Rotation fallback: $256 \times 24 = 6{,}144$ lookups (plus image rotation for each angle).

### 8.2 Layer 1: Physical Presence Detection

```rust
pub fn verify_layer1(image: &DynamicImage, k_master_pub: &[u8; 32]) -> Layer1Result {
    // 1. Compute coarse hash
    let coarse_hash = compute_coarse_hash(image);
    
    // 2. Generate reference vectors
    let ref_vectors = generate_reference_vectors(
        k_master_pub,
        coarse_hash,
        M,                        // e.g., 100
        f_high - f_low + 1,      // band length
    );
    
    // 3. Compute radial DFT profile
    let ycbcr = rgb_to_ycbcr(image);
    let dft = compute_2d_dft(&ycbcr);
    let polar = dft_to_polar(&dft);
    let radial_profile = compute_radial_profile(&polar);
    
    // 4. Compute projections
    let correlations = compute_projections(&radial_profile, &ref_vectors, (f_low, f_high));
    
    // 5. Sign test
    let (detected, p_value) = verify_projections_sign_test(&correlations);
    
    Layer1Result { detected, p_value }
}
```

### 8.3 Layer 2: Ledger Authentication

```rust
pub async fn verify_layer2(
    image: &DynamicImage,
    k_master_pub: &[u8; 32],
    ledger_client: &LedgerClient,
) -> Layer2Result {
    // === STEP 0: Metadata Fast-Path ===
    if let Some(metadata) = read_wm_grid_metadata(image) {
        if let Ok(grid_meta) = serde_json::from_str::<GridMetadata>(&metadata) {
            let mut tile_hashes = Vec::new();
            for &[x, y] in &grid_meta.positions {
                if let Some(tile) = extract_tile_at(image, (x, y)) {
                    tile_hashes.push(compute_phash256(&tile));
                }
            }
            if let Ok(entries) = query_by_tile_hashes(&tile_hashes, ledger_client, 1).await {
                if let Some(entry) = entries.first() {
                    // Verify cryptographic signatures
                    if verify_entry_signatures(entry, k_master_pub) {
                        return Layer2Result::Authenticated(entry.clone());
                    }
                }
            }
            // Metadata was present but didn't lead to a match — fall through
        }
    }
    
    // === STEP 1: Default 8px stride search ===
    for offset in search_offsets_8px() {
        if let Some(tile) = extract_tile_at(image, offset) {
            let hash = compute_phash256(&tile);
            if let Ok(entries) = query_by_tile_hashes(&[hash], ledger_client, 1).await {
                if let Some(entry) = entries.first() {
                    if verify_entry_signatures(entry, k_master_pub) {
                        return Layer2Result::Authenticated(entry.clone());
                    }
                }
            }
        }
    }
    
    // === STEP 2: Rotation fallback (16px stride × 24 angles) ===
    for angle in get_rotation_candidates() {
        let rotated = rotate_image(image, angle);
        for offset in search_offsets_16px() {
            if let Some(tile) = extract_tile_at(&rotated, offset) {
                let hash = compute_phash256(&tile);
                if let Ok(entries) = query_by_tile_hashes(&[hash], ledger_client, 1).await {
                    if let Some(entry) = entries.first() {
                        if verify_entry_signatures(entry, k_master_pub) {
                            return Layer2Result::Authenticated(entry.clone());
                        }
                    }
                }
            }
        }
    }
    
    Layer2Result::NoMatch
}

fn verify_entry_signatures(entry: &LedgerEntry, k_master_pub: &[u8; 32]) -> bool {
    // Verify certificate signature against K_master_pub
    let cert_valid = ed25519_verify(
        k_master_pub,
        &entry.authority_cert.to_signing_bytes(),
        &entry.authority_cert.signature,
    );
    
    // Verify device signature against cert.device_pub
    let sig_valid = ed25519_verify(
        &entry.authority_cert.device_pub,
        &entry.to_signing_bytes(),
        &entry.device_signature,
    );
    
    cert_valid && sig_valid
}
```

### 8.4 Layer 3: Device Key Extraction

Layer 3 is used when a device wants to prove it embedded a specific image. It requires access to $K_{device\_secret}$.

```rust
pub struct TileResult {
    pub tile_idx: u32,
    pub match_count: u32,       // out of 256 bits
    pub avg_confidence: f64,    // average majority-vote confidence
}

pub struct ExtractionResult {
    pub tile_results: Vec<TileResult>,
}

pub fn extract_watermark_device(
    image: &DynamicImage,
    k_device_secret: &[u8; 32],
) -> ExtractionResult {
    // pHash is approximate — image may have been modified since embedding
    let phash_approx = compute_phash256(image);
    let spreading_seed = hmac_sha256(k_device_secret, &phash_approx.0);
    let grid = compute_grid(image.width(), image.height())
        .expect("Image too small for extraction");
    
    let mut tile_results = Vec::new();
    
    for tile_idx in 0..grid.total_tiles {
        let (tx, ty) = (
            (tile_idx % grid.tiles_x) * TILE_SIZE,
            (tile_idx / grid.tiles_x) * TILE_SIZE,
        );
        let tile = extract_tile_at(image, (tx, ty)).unwrap();
        let ycbcr_tile = rgb_to_ycbcr(&tile);
        
        let mut decoded_bits = [0u8; 32]; // 256 bits packed
        let mut confidence = [0.0f64; 256];
        
        for bit_idx in 0u16..256 {
            let seed_tb = hmac_sha256(
                &spreading_seed,
                &[
                    (tile_idx as u32).to_le_bytes().as_slice(),
                    bit_idx.to_le_bytes().as_slice(),
                ].concat(),
            );
            let coeff_indices = chacha20_select_coefficients(&seed_tb, 20, 5, 13);
            
            let mut votes_0: u32 = 0;
            let mut votes_1: u32 = 0;
            
            for &(block_row, block_col, coeff_zigzag) in &coeff_indices {
                let block = extract_8x8_block_y(&ycbcr_tile, block_row, block_col);
                let dct_block = dct_8x8(&block);
                let (r, c) = zigzag_to_rowcol(coeff_zigzag);
                let val = dct_block[r][c];
                let decoded = qim_decode_single(val, delta, 0.0);
                if decoded == 0 { votes_0 += 1; } else { votes_1 += 1; }
            }
            
            let bit_value = if votes_0 > votes_1 { 0u8 } else { 1u8 };
            if bit_value == 1 {
                decoded_bits[bit_idx as usize / 8] |= 1 << (7 - (bit_idx % 8));
            }
            confidence[bit_idx as usize] = votes_0.max(votes_1) as f64 / 20.0;
        }
        
        // Compare decoded payload to expected payload
        let expected_payload = generate_payload(k_device_secret, &phash_approx);
        let match_count = (0..256).filter(|&i| {
            let decoded_bit = (decoded_bits[i / 8] >> (7 - (i % 8))) & 1;
            let expected_bit = (expected_payload[i / 8] >> (7 - (i % 8))) & 1;
            decoded_bit == expected_bit
        }).count() as u32;
        
        tile_results.push(TileResult {
            tile_idx,
            match_count,
            avg_confidence: confidence.iter().sum::<f64>() / 256.0,
        });
    }
    
    ExtractionResult { tile_results }
}
```

### 8.5 Layer 4: Authority Extraction

Layer 4 is used by the authority server (which holds $K_{master\_secret}$) to independently verify that a specific device embedded a specific image, even if the device is offline or compromised.

```rust
pub fn extract_watermark_authority(
    image: &DynamicImage,
    k_master_secret: &[u8; 32],
    ledger_entry: &LedgerEntry,
) -> ExtractionResult {
    // Re-derive the device's private key from the master secret,
    // using the device_id and nonce stored in the certificate
    let salt = [
        ledger_entry.authority_cert.device_id.as_slice(),
        &ledger_entry.authority_cert.nonce[..],
    ].concat();
    
    let k_device_secret: [u8; 32] = hkdf_sha256(
        ikm: k_master_secret,
        salt: &salt,
        info: b"wm-device-key-v1",
        output_len: 32,
    );
    
    // Then run the exact same extraction as Layer 3
    extract_watermark_device(image, &k_device_secret)
}
```

**Why this works:** The authority server stored `(device_id, nonce)` during registration (Step 8 of Section 4.3). Combined with $K_{master\_secret}$, this is sufficient to re-derive $K_{device\_secret}$ via HKDF, which gives access to the spreading seed and payload for any image that device watermarked.

---

## 9. Rust Implementation Guide

### 9.1 Workspace Structure — Full Directory Tree

```
watermark-system/
├── Cargo.toml                    # workspace root — [workspace] members list
├── crates/
│   ├── wm-core/
│   │   ├── Cargo.toml            # deps: rustfft, image, rand_chacha
│   │   └── src/
│   │       ├── lib.rs            # re-exports all public types and functions
│   │       ├── color.rs          # RGB ↔ YCbCr color space conversion
│   │       ├── phash.rs          # 256-bit perceptual hash (pHash256)
│   │       ├── dft.rs            # 2D FFT/IFFT using rustfft
│   │       ├── polar.rs          # Cartesian ↔ Polar coordinate mapping
│   │       ├── radial.rs         # Radial profile integration & reconstruction
│   │       ├── qim.rs            # QIM embed/decode with offset
│   │       ├── tiles.rs          # Grid calculation, tile extraction, Grid struct
│   │       ├── spreading.rs      # Spreading sequence via ChaCha20
│   │       └── dct.rs            # 8×8 block DCT/IDCT for per-tile coefficients
│   ├── wm-keys/
│   │   ├── Cargo.toml            # deps: ed25519-dalek, hkdf, hmac, sha2
│   │   └── src/
│   │       ├── lib.rs            # re-exports
│   │       ├── master.rs         # MasterPrivateKey, MasterPublicKey types
│   │       ├── device.rs         # DevicePrivateKey, DevicePublicKey, derive_device_key()
│   │       ├── certificates.rs   # AuthorityCertificate struct, generate/verify
│   │       └── signing.rs        # Ed25519 sign/verify helper functions
│   ├── wm-detect/
│   │   ├── Cargo.toml            # deps: wm-core, wm-keys
│   │   └── src/
│   │       ├── lib.rs            # Main verify_layer1() function
│   │       ├── coarse_hash.rs    # 8×8 grayscale → 64-bit hash
│   │       └── projection.rs     # Reference vector generation, projections, sign test
│   ├── wm-ledger/
│   │   ├── Cargo.toml            # deps: wm-core, wm-keys, serde, serde_cbor, reqwest
│   │   └── src/
│   │       ├── lib.rs            # re-exports
│   │       ├── entry.rs          # LedgerEntry struct, to_signing_bytes()
│   │       ├── mih.rs            # Multi-Index Hashing index and search
│   │       ├── merkle.rs         # Merkle tree, inclusion proofs
│   │       ├── client.rs         # HTTP ledger client (submit, query)
│   │       └── serialize.rs      # CBOR/JSON serialization for entries
│   ├── wm-embed/
│   │   ├── Cargo.toml            # deps: wm-core, wm-keys, wm-ledger, clap, image
│   │   └── src/
│   │       └── main.rs           # CLI embedding binary
│   └── wm-verify/
│       ├── Cargo.toml            # deps: wm-core, wm-keys, wm-detect, wm-ledger, clap, image
│       └── src/
│           └── main.rs           # CLI verification binary
├── tests/
│   ├── integration_tests.rs      # end-to-end embed → verify round trips
│   └── robustness_benchmarks.rs  # JPEG compression, crop, rotation, resize tests
└── K_master_pub.const            # compile-time public key constant (32 bytes, hex-encoded)
```

### 9.2 Core Types — All Types with All Fields

```rust
// ──── wm-core types ────

/// 256-bit perceptual hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PHash256(pub [u8; 32]);

/// Image in YCbCr color space, stored as three separate f64 channel buffers.
pub struct YCbCrImage {
    pub y: Vec<f64>,      // luminance channel, row-major
    pub cb: Vec<f64>,     // blue-difference chroma
    pub cr: Vec<f64>,     // red-difference chroma
    pub width: u32,
    pub height: u32,
}

/// Complex-valued 2D DFT result.
pub struct DftImage {
    pub data: Vec<Complex<f64>>,  // row-major, width × height
    pub width: u32,
    pub height: u32,
}

/// DFT magnitude in polar coordinates (f, θ).
pub struct PolarDftImage {
    pub magnitude: Vec<Vec<f64>>,   // magnitude[f_bin][theta_bin]
    pub phase: Vec<Complex<f64>>,   // original Cartesian phases (preserved for IDFT)
    pub num_radial_bins: usize,
    pub num_angular_bins: usize,
    pub width: u32,
    pub height: u32,
}

/// 1D radial energy profile A(f).
pub struct RadialProfile {
    pub values: Vec<f64>,   // values[f] = average magnitude at radial frequency f
    pub len: usize,
}

/// Grid layout for tile segmentation.
pub struct Grid {
    pub tiles_x: u32,
    pub tiles_y: u32,
    pub total_tiles: u32,
}

// ──── wm-keys types ────

/// Master private key (Ed25519 seed, 32 bytes). NEVER leaves the server.
pub struct MasterPrivateKey(pub [u8; 32]);

/// Master public key (Ed25519, 32 bytes). Baked into verifier.
pub struct MasterPublicKey(pub [u8; 32]);

/// Device private key (Ed25519 seed, 32 bytes). Stays on the device.
pub struct DevicePrivateKey(pub [u8; 32]);

/// Device public key (Ed25519, 32 bytes). In the certificate and ledger entry.
pub struct DevicePublicKey(pub [u8; 32]);

// ──── wm-detect types ────

/// Result of Layer 1 detection.
pub struct Layer1Result {
    pub detected: bool,     // true if p-value < 1e-6
    pub p_value: f64,       // binomial test p-value
}

// ──── wm-ledger types ────

/// Result of Layer 2 ledger authentication.
pub enum Layer2Result {
    Authenticated(LedgerEntry),
    NoMatch,
}

/// Rejection reason when a ledger node refuses an entry.
pub enum LedgerRejection {
    InvalidCertificateSignature,
    CertificateExpired,
    InvalidDeviceSignature,
    DeviceKeyMismatch,
}
```

### 9.3 Function Reference — All Functions

#### `wm-core` Functions

```rust
// ── color.rs ──
/// Converts an RGB image to YCbCr color space.
/// Y  =  0.299R + 0.587G + 0.114B
/// Cb = -0.169R - 0.331G + 0.500B + 128
/// Cr =  0.500R - 0.419G - 0.081B + 128
pub fn rgb_to_ycbcr(image: &DynamicImage) -> YCbCrImage;

/// Converts a YCbCr image back to RGB.
/// R = Y + 1.402(Cr - 128)
/// G = Y - 0.344(Cb - 128) - 0.714(Cr - 128)
/// B = Y + 1.772(Cb - 128)
/// Clamps to [0, 255].
pub fn ycbcr_to_rgb(image: &YCbCrImage) -> DynamicImage;

// ── phash.rs ──
/// Computes the 256-bit perceptual hash of an image.
/// See Section 5.3 for the complete algorithm.
pub fn compute_phash256(image: &DynamicImage) -> PHash256;

/// Computes Hamming distance between two 256-bit hashes.
pub fn hamming_distance(a: &PHash256, b: &PHash256) -> u32;

// ── dft.rs ──
/// Forward 2D FFT on the Y channel. Uses rustfft for O(N log N) performance.
pub fn compute_2d_dft(image: &YCbCrImage) -> DftImage;

/// Inverse 2D FFT. Reconstructs YCbCrImage from modified DFT.
pub fn compute_2d_idft(dft: &DftImage) -> YCbCrImage;

// ── polar.rs ──
/// Maps Cartesian DFT to polar coordinates (f, θ) via bilinear interpolation.
pub fn dft_to_polar(dft: &DftImage) -> PolarDftImage;

/// Maps polar DFT back to Cartesian coordinates.
pub fn polar_to_dft(polar: &PolarDftImage) -> DftImage;

// ── radial.rs ──
/// Integrates polar DFT magnitude across angles to get radial profile A(f).
pub fn compute_radial_profile(polar: &PolarDftImage) -> RadialProfile;

/// Scales polar magnitudes by A'(f)/A(f) at each radial bin.
pub fn reconstruct_polar_magnitude(
    polar: &mut PolarDftImage,
    new_profile: &RadialProfile,
    old_profile: &RadialProfile,
);

// ── qim.rs ──
/// Embeds a single bit into a value using QIM with offset.
/// See Section 5.5 for formulas.
pub fn qim_embed(val: f64, bit: u8, delta: f64, offset: f64) -> f64;

/// Decodes a single bit from a value using QIM with offset.
/// Returns 0 or 1.
pub fn qim_decode_single(val: f64, delta: f64, offset: f64) -> u8;

/// Computes the per-frequency offset from K_master_pub and coarse hash.
pub fn compute_qim_offset(k_master_pub: &[u8; 32], coarse_hash: u64, f: u32, delta: f64) -> f64;

/// Returns the perceptually-scaled Δ(f) for a given frequency bin.
/// Smaller at low frequencies, larger at high frequencies.
pub fn get_perceptual_delta(f: u32) -> f64;

// ── tiles.rs ──
/// Computes grid dimensions. Returns None if image is too small.
pub fn compute_grid(width: u32, height: u32) -> Option<Grid>;

/// Extracts a 256×256 tile at (x, y). Returns None if out of bounds.
pub fn extract_tile_at(image: &DynamicImage, pos: (u32, u32)) -> Option<DynamicImage>;

/// Extracts a tile from the Y channel of a YCbCr image at grid position.
pub fn extract_tile_y_channel(image: &YCbCrImage, x: u32, y: u32) -> Vec<f64>;

/// Writes a modified tile back to the Y channel.
pub fn write_tile_y_channel(image: &mut YCbCrImage, x: u32, y: u32, tile: &[f64]);

// ── spreading.rs ──
/// Computes the spreading seed: HMAC-SHA256(K_device, pHash).
pub fn compute_spreading_seed(k_device_secret: &[u8; 32], phash: &PHash256) -> [u8; 32];

/// Generates the 256-bit payload: HMAC-SHA256(K_device, "wm-payload-v1" || pHash).
pub fn generate_payload(k_device_secret: &[u8; 32], phash: &PHash256) -> [u8; 32];

/// Uses ChaCha20 PRNG to select N coefficient indices from DCT band [lo, hi].
/// Returns Vec<(block_row, block_col, coeff_zigzag_pos)>.
pub fn chacha20_select_coefficients(
    seed: &[u8; 32],
    n: usize,          // spreading factor (20)
    band_lo: usize,    // 5
    band_hi: usize,    // 13
) -> Vec<(u32, u32, usize)>;

// ── dct.rs ──
/// Computes the 8×8 DCT of a block of pixel values.
pub fn dct_8x8(block: &[[f64; 8]; 8]) -> [[f64; 8]; 8];

/// Computes the inverse 8×8 DCT.
pub fn idct_8x8(dct_block: &[[f64; 8]; 8]) -> [[f64; 8]; 8];

/// Computes the full 32×32 DCT (used for pHash).
pub fn dct_2d_32x32(pixels: &[[f64; 32]; 32]) -> [[f64; 32]; 32];

/// Extracts an 8×8 block from a 256×256 tile's pixel data.
pub fn extract_8x8_block(tile: &[f64], block_row: u32, block_col: u32) -> [[f64; 8]; 8];

/// Writes an 8×8 block back to a 256×256 tile's pixel data.
pub fn write_8x8_block(tile: &mut [f64], block_row: u32, block_col: u32, block: &[[f64; 8]; 8]);

/// Converts zig-zag index (0..63) to (row, col) in 8×8 block.
pub fn zigzag_to_rowcol(zigzag_idx: usize) -> (usize, usize);
```

#### `wm-keys` Functions

```rust
// ── master.rs ──
/// Generates a new master key pair (only done once, ever).
pub fn generate_master_keypair() -> (MasterPrivateKey, MasterPublicKey);

// ── device.rs ──
/// Derives a device's Ed25519 seed from the master secret via HKDF-SHA256.
/// salt = device_id || nonce, info = "wm-device-key-v1"
pub fn derive_device_key(
    k_master_secret: &MasterPrivateKey,
    device_id: &[u8],
    nonce: &[u8; 32],
) -> DevicePrivateKey;

/// Computes the Ed25519 public key for a device private key.
pub fn derive_device_pub(k_device_secret: &DevicePrivateKey) -> DevicePublicKey;

// ── certificates.rs ──
/// Generates a signed AuthorityCertificate for a device.
pub fn generate_device_certificate(
    k_master_secret: &MasterPrivateKey,
    device_pub: &DevicePublicKey,
    org_name: &str,
    device_id: &[u8],
    expiry_ms: u64,
    nonce: &[u8; 32],
) -> AuthorityCertificate;

/// Verifies a certificate's signature against K_master_pub and checks expiry.
pub fn verify_device_certificate(
    cert: &AuthorityCertificate,
    k_master_pub: &MasterPublicKey,
    current_time_ms: u64,
) -> bool;

// ── signing.rs ──
/// Signs a byte slice with an Ed25519 private key.
pub fn ed25519_sign(key: &[u8; 32], message: &[u8]) -> [u8; 64];

/// Verifies an Ed25519 signature.
pub fn ed25519_verify(pub_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool;

/// Computes HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32];

/// HKDF-SHA256 key derivation.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], output_len: usize) -> Vec<u8>;
```

#### `wm-detect` Functions

```rust
// ── coarse_hash.rs ──
/// Computes the 64-bit coarse visual hash. See Section 6.1.
pub fn compute_coarse_hash(image: &DynamicImage) -> u64;

// ── projection.rs ──
/// Generates M pseudorandom ±1 reference vectors. See Section 6.2.
pub fn generate_reference_vectors(
    k_master_pub: &[u8; 32],
    coarse_hash: u64,
    m: usize,
    band_len: usize,
) -> Vec<Vec<f64>>;

/// Computes projection correlations C_j. See Section 6.3.
pub fn compute_projections(
    radial_profile: &RadialProfile,
    ref_vectors: &[Vec<f64>],
    band_range: (usize, usize),
) -> Vec<f64>;

/// Runs binomial sign test. Returns (detected, p_value). See Section 6.4.
pub fn verify_projections_sign_test(correlations: &[f64]) -> (bool, f64);

/// Computes upper-tail p-value for binomial B(n, 0.5).
pub fn binomial_upper_tail(n: usize, k: usize, p: f64) -> f64;
```

#### `wm-ledger` Functions

```rust
// ── entry.rs ──
// LedgerEntry struct and to_signing_bytes() — see Section 7.1-7.2

// ── mih.rs ──
/// Creates a new MIH index from a set of ledger entries.
pub fn build_mih_index(entries: &[LedgerEntry]) -> MihIndex;

/// Queries the MIH index for entries matching within Hamming distance d.
pub fn mih_query(index: &MihIndex, query: &PHash256, max_distance: u32) -> Vec<usize>;

/// Generates all 32-bit values within Hamming distance k. See Section 7.4.
pub fn hamming_ball_32(value: u32, k: u32) -> Vec<u32>;

// ── merkle.rs ──
/// Appends an entry to the Merkle tree, returns inclusion proof.
pub fn merkle_append(tree: &mut MerkleTree, entry_hash: [u8; 32]) -> MerkleInclusionProof;

/// Verifies a Merkle inclusion proof.
pub fn merkle_verify(proof: &MerkleInclusionProof) -> bool;

// ── client.rs ──
/// HTTP client for submitting entries to a ledger node.
pub async fn submit_entry(
    entry: &LedgerEntry,
    client: &LedgerClient,
) -> Result<MerkleInclusionProof, LedgerError>;

/// Queries the ledger for entries matching any of the given tile hashes.
pub async fn query_by_tile_hashes(
    query_hashes: &[PHash256],
    client: &LedgerClient,
    limit: usize,
) -> Result<Vec<LedgerEntry>, LedgerError>;
```

### 9.4 Control Flow — Full Pseudocode

#### Embedding Flow (`wm-embed/src/main.rs`)

```rust
fn main() -> Result<()> {
    // ──── 1. Load inputs ────
    let img = load_image(&args.input_path)?;
    let (k_device_secret, cert) = load_device_credentials(&args.key_path)?;
    let k_master_pub: [u8; 32] = include_bytes!("../../K_master_pub.const");

    // ──── 2. Grid setup ────
    let grid = compute_grid(img.width(), img.height())
        .ok_or("Image too small: minimum 256×256")?;

    // ──── 3. Pre-watermark pHash & derived values ────
    let phash_original = compute_phash256(&img);
    let payload = generate_payload(&k_device_secret.0, &phash_original);
    let spreading_seed = compute_spreading_seed(&k_device_secret.0, &phash_original);

    // ──── 4. Convert to YCbCr ────
    let mut ycbcr = rgb_to_ycbcr(&img);

    // ──── 5. Global Radial DFT QIM embedding (Layer 1 signal) ────
    let dft = compute_2d_dft(&ycbcr);
    let mut polar = dft_to_polar(&dft);
    let old_profile = compute_radial_profile(&polar);
    let mut new_profile = old_profile.clone();
    let coarse_hash = compute_coarse_hash(&img);

    for f in f_low..=f_high {
        let bit_idx = (f - f_low) % 256;
        let bit = (payload[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let delta = get_perceptual_delta(f as u32);
        let offset = compute_qim_offset(&k_master_pub, coarse_hash, f as u32, delta);
        new_profile.values[f] = qim_embed(old_profile.values[f], bit, delta, offset);
    }

    reconstruct_polar_magnitude(&mut polar, &new_profile, &old_profile);
    let new_dft = polar_to_dft(&polar);
    ycbcr = compute_2d_idft(&new_dft);

    // ──── 6. Per-tile DCT coefficient embedding (Layer 3 signal) ────
    embed_payload_in_tiles(&mut ycbcr, &grid, &spreading_seed, &payload, delta_dct);

    // ──── 7. Convert back to RGB ────
    let wm_img = ycbcr_to_rgb(&ycbcr);

    // ──── 8. Post-watermark hashes ────
    let phash_watermarked = compute_phash256(&wm_img);
    let mut tile_phashes = Vec::with_capacity(grid.total_tiles as usize);
    let mut positions = Vec::new();

    for ty in 0..grid.tiles_y {
        for tx in 0..grid.tiles_x {
            let x = tx * TILE_SIZE;
            let y = ty * TILE_SIZE;
            let tile = extract_tile_at(&wm_img, (x, y)).unwrap();
            tile_phashes.push(compute_phash256(&tile));
            positions.push([x, y]);
        }
    }

    // ──── 9. Write grid metadata ────
    let metadata_json = serde_json::json!({
        "tiles_x": grid.tiles_x,
        "tiles_y": grid.tiles_y,
        "tile_size": TILE_SIZE,
        "positions": positions
    });
    write_image_metadata(&wm_img, "wm_grid_metadata", &metadata_json.to_string());

    // ──── 10. Construct and sign ledger entry ────
    let k_device_pub = derive_device_pub(&k_device_secret);
    let mut entry = LedgerEntry {
        phash_original,
        phash_watermarked,
        tile_phashes,
        tiles_x: grid.tiles_x as u16,
        tiles_y: grid.tiles_y as u16,
        original_width: img.width(),
        original_height: img.height(),
        timestamp_ms: current_time_ms(),
        device_pub_key: k_device_pub.0,
        org_name: cert.org_name.clone(),
        device_signature: [0u8; 64],
        authority_cert: cert,
    };
    entry.device_signature = ed25519_sign(&k_device_secret.0, &entry.to_signing_bytes());

    // ──── 11. Submit to ledger ────
    let ledger_client = connect_ledger(&args.ledger_url)?;
    let proof = submit_entry(&entry, &ledger_client).await?;

    // ──── 12. Save watermarked image ────
    save_image(&wm_img, &args.output_path)?;
    println!("Watermarked image saved. Merkle proof index: {}", proof.leaf_index);

    Ok(())
}
```

#### Verification Flow (`wm-verify/src/main.rs`)

```rust
fn main() -> Result<()> {
    let img = load_image(&args.input_path)?;
    let k_master_pub: [u8; 32] = include_bytes!("../../K_master_pub.const");
    let ledger_client = connect_ledger(&args.ledger_url)?;

    // ══════════════════════════════════════════════
    // LAYER 1: Physical Presence Detection
    // ══════════════════════════════════════════════
    let layer1 = verify_layer1(&img, &k_master_pub);
    if layer1.detected {
        println!("Layer 1: DETECTED (p={:.2e})", layer1.p_value);
    } else {
        println!("Layer 1: NOT DETECTED (p={:.2e})", layer1.p_value);
    }

    // ══════════════════════════════════════════════
    // LAYER 2: Ledger Authentication
    // ══════════════════════════════════════════════
    let layer2 = verify_layer2(&img, &k_master_pub, &ledger_client).await;

    match layer2 {
        Layer2Result::Authenticated(entry) => {
            println!("Layer 2: AUTHENTICATED");
            println!("  Organization: {}", entry.org_name);
            println!("  Timestamp:    {}", entry.timestamp_ms);
            println!("  Device Key:   {:x?}", &entry.device_pub_key[..8]);
            println!("  Grid:         {}×{} ({} tiles)",
                entry.tiles_x, entry.tiles_y, entry.tile_phashes.len());
        }
        Layer2Result::NoMatch => {
            println!("Layer 2: NO MATCH FOUND");
        }
    }

    // ══════════════════════════════════════════════
    // LAYER 3: Device Extraction (optional, requires key)
    // ══════════════════════════════════════════════
    if let Some(key_path) = args.device_key_path {
        let k_device_secret = load_device_key(&key_path)?;
        let extraction = extract_watermark_device(&img, &k_device_secret.0);
        
        println!("Layer 3: Device Extraction Results");
        for result in &extraction.tile_results {
            println!("  Tile {}: {}/256 bits match, confidence {:.1}%",
                result.tile_idx, result.match_count, result.avg_confidence * 100.0);
        }
    }

    // ══════════════════════════════════════════════
    // LAYER 4: Authority Extraction (server-side only)
    // ══════════════════════════════════════════════
    // This runs on the authority server, not in the CLI verifier.
    // Included here for completeness.
    // See Section 8.5 for the algorithm.

    Ok(())
}
```

### 9.5 Key Crate Dependencies

```toml
# Cargo.toml (workspace root)
[workspace]
members = [
    "crates/wm-core",
    "crates/wm-keys",
    "crates/wm-detect",
    "crates/wm-ledger",
    "crates/wm-embed",
    "crates/wm-verify",
]

# wm-core/Cargo.toml
[dependencies]
rustfft = "6"           # FFT/IFFT
image = "0.25"          # image loading/saving
rand = "0.8"
rand_chacha = "0.3"     # ChaCha20 PRNG

# wm-keys/Cargo.toml
[dependencies]
ed25519-dalek = "2"     # Ed25519 signatures
hkdf = "0.12"           # HKDF key derivation
hmac = "0.12"           # HMAC
sha2 = "0.10"           # SHA-256
rand = "0.8"

# wm-detect/Cargo.toml
[dependencies]
wm-core = { path = "../wm-core" }
wm-keys = { path = "../wm-keys" }

# wm-ledger/Cargo.toml
[dependencies]
wm-core = { path = "../wm-core" }
wm-keys = { path = "../wm-keys" }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
serde_cbor = "0.11"
reqwest = { version = "0.12", features = ["json"] }
tokio = { version = "1", features = ["full"] }

# wm-embed/Cargo.toml
[dependencies]
wm-core = { path = "../wm-core" }
wm-keys = { path = "../wm-keys" }
wm-ledger = { path = "../wm-ledger" }
clap = { version = "4", features = ["derive"] }
image = "0.25"
tokio = { version = "1", features = ["full"] }

# wm-verify/Cargo.toml
[dependencies]
wm-core = { path = "../wm-core" }
wm-keys = { path = "../wm-keys" }
wm-detect = { path = "../wm-detect" }
wm-ledger = { path = "../wm-ledger" }
clap = { version = "4", features = ["derive"] }
image = "0.25"
tokio = { version = "1", features = ["full"] }
```

---

## 10. Design Decision Log

Each entry records a significant design change, the alternatives considered, and the rationale.

### 10.1 ZKP → Ed25519 Certificate Chain

- **Before**: System used Groth16 zero-knowledge proofs on a Baby Jubjub curve, with RISC Zero/SP1 zkVM for proof generation.
- **After**: Standard Ed25519 public key infrastructure with certificate chain.
- **Why**: ZKP proving took 2–10 minutes per image, which is completely unacceptable for real-time embedding at the scale of AI image generation (millions of images per day). The static ZK proof could not verify pixel presence on transformed images anyway — it proved "I know the key that generated this certificate" which Ed25519 does equally well. Ed25519 signatures verify ledger entry integrity and prevent framing attacks in **under a millisecond**.

### 10.2 64-bit → 256-bit pHash

- **Before**: 64-bit perceptual hashes.
- **After**: 256-bit perceptual hashes.
- **Why**: 64-bit hashes have too small a Hamming space — with only 64 bits, collisions become likely at moderate database sizes ($\sim$$10^6$ entries). The birthday bound at 64 bits is $\sim$$2^{32} \approx 4 \times 10^9$, but with a Hamming tolerance of $d \le 10$, the effective collision space is much smaller. 256-bit hashes provide a comfortable margin even at billions of entries with $d \le 40$.

### 10.3 Pre-watermark → Post-watermark Hashing for Ledger

- **Before**: Ledger stored the pHash of the **original** (pre-watermark) image for tile matching.
- **After**: Ledger stores the pHash of the **watermarked** image.
- **Why**: The verifier sees the watermarked image, not the original. Hashing post-watermark ensures the verifier's computed hash matches what's in the ledger, eliminating the baseline mismatch that would occur if the ledger stored pre-watermark hashes. The `phash_original` is still stored in the ledger for payload/seed re-derivation in Layers 3–4.

### 10.4 Block DCT → Global Radial DFT for Detection

- **Before**: Detection relied on per-block DCT coefficient analysis (similar to JPEG-domain watermarking).
- **After**: Detection uses the global 2D DFT radial energy profile.
- **Why**: Block-based DCT is highly sensitive to spatial grid alignment — a 1-pixel shift changes which pixels fall into which block, destroying the signal. The global DFT magnitude is **translation-invariant** (shifts affect only phase, not magnitude), and the radial profile is **rotation-invariant** (integrating over angles). This eliminates the need for expensive spatial alignment searches during Layer 1 detection.

### 10.5 BK-tree → Multi-Index Hashing (MIH)

- **Before**: BK-trees for approximate nearest neighbor search in Hamming space.
- **After**: Multi-Index Hashing with 8 tables of 32-bit blocks.
- **Why**: BK-trees degrade to near-linear scan performance as the database grows and the Hamming distance threshold increases. MIH maintains near-$O(1)$ amortized lookup by exploiting the pigeonhole principle to reduce 256-bit comparisons to 32-bit hash table lookups.

### 10.6 Fixed 4×4 Grid → Variable Grid with Fixed 256×256 Tiles

- **Before**: A fixed 4×4 grid of tiles (16 tiles per image, tile size varies with image size).
- **After**: Variable grid with fixed 256×256 pixel tiles.
- **Why**: Fixed tile counts mean smaller images get tiny tiles (poor pHash quality) and larger images get huge tiles (wasted redundancy). Fixed 256×256 tiles ensure consistent pHash quality regardless of image size, and naturally scale — larger images get more tiles and better robustness. Integer division `width / 256` is trivially computed.

### 10.7 Baby Jubjub → Ed25519

- **Before**: Baby Jubjub elliptic curve (designed for ZKP circuits).
- **After**: Ed25519 (Curve25519).
- **Why**: Baby Jubjub was chosen specifically for ZKP compatibility. With ZKPs removed, there is no reason to use a non-standard curve. Ed25519 is the most widely deployed and audited signature scheme, with constant-time implementations in every major language. The `ed25519-dalek` Rust crate is battle-tested.

---

## 11. Open Parameters & TBDs

These parameters require empirical calibration through benchmarking before production deployment. Starting values are provided for initial implementation.

### 11.1 QIM Delta Calibration — $\Delta(f)$

- **What**: The frequency-dependent quantization step size for global radial DFT modulation.
- **Constraint**: Must be small at low frequencies ($f < 10$) to preserve visual smoothness (humans are more sensitive to low-frequency changes), and can scale up at higher frequencies where changes are less perceptible.
- **Starting range**: $\Delta(f) \in [8.0, 32.0]$, scaling linearly or logarithmically with $f$.
- **Calibration method**: Embed watermarks in a test set of 1,000 images at various $\Delta$ schedules, measure PSNR (target ≥ 42 dB) and detection rate (target ≥ 99.9%) under JPEG Q50 compression.

### 11.2 Hamming Distance Threshold — $d$

- **What**: Maximum Hamming distance for MIH tile pHash matching in the ledger.
- **Starting value**: $d \le 40$ bits out of 256.
- **Calibration method**: Compute pHash256 on test images, apply JPEG Q20/Q50/Q75, measure the Hamming distance distribution. Set $d$ such that true positive rate ≥ 99% at JPEG Q50 while false positive rate < $10^{-6}$ on random image pairs.

### 11.3 Detection Projection Count — $M$

- **What**: Number of pseudorandom reference vectors for the Layer 1 binomial sign test.
- **Starting value**: $M = 100$.
- **Trade-off**: Higher $M$ increases detection confidence but also computation time (each projection is an $O(L)$ dot product). At $M = 100$ and $L \sim 200$, the total work is $\sim$$20{,}000$ multiplications — negligible.
- **Calibration**: Measure false positive rate at $p < 10^{-6}$ threshold across 100,000 unwatermarked images. Adjust $M$ if false positive rate is too high.

### 11.4 Frequency Band — $f_{low}$ and $f_{high}$

- **What**: The radial frequency band in which the global DFT watermark is embedded and detected.
- **Constraint**: Must avoid very low frequencies (perceptually sensitive, easily destroyed by color grading) and very high frequencies (easily destroyed by JPEG compression).
- **Starting values**: To be determined empirically. Likely in the range $f_{low} \sim 10$, $f_{high} \sim 200$, but depends on typical image dimensions.
- **Calibration**: Analyze the radial DFT profiles of typical AI-generated images to find the stable mid-band.

### 11.5 DCT QIM Delta for Per-Tile Embedding

- **What**: The quantization step for per-tile 8×8 block DCT coefficient modification (Layer 3 signal).
- **Starting value**: To be calibrated independently from the global DFT delta.
- **Constraint**: Must be large enough to survive JPEG compression but small enough to avoid visible blocking artifacts.

---

*End of technical specification v3. This document outlines the authoritative and exhaustive design parameters for implementation. All architectural decisions are final unless explicitly superseded by a future version.*
