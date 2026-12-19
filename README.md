# Aluvex — AI Image Watermarking System

An open-source Rust system for embedding cryptographically verifiable watermarks into AI-generated images. The watermark is a permanent, measurable modification to the frequency-domain content of the image — not metadata, not steganographic bit-flipping, not an invisible overlay.

Verification requires only the image itself, a single permanent public key ($K_{master\_pub}$), and access to a distributed public ledger. No central server is contacted at any point during verification.

---

## Table of Contents

- [Why This Exists](#why-this-exists)
- [How It Differs from SynthID](#how-it-differs-from-synthid)
- [Architecture](#architecture)
  - [Key Hierarchy](#key-hierarchy)
  - [Embedding Pipeline](#embedding-pipeline)
  - [Verification Pipeline](#verification-pipeline)
- [Watermark Embedding](#watermark-embedding)
  - [Global Radial DFT Modulation (Layer 1 Signal)](#global-radial-dft-modulation-layer-1-signal)
  - [Per-Tile DCT Coefficient Embedding (Layer 3 Signal)](#per-tile-dct-coefficient-embedding-layer-3-signal)
  - [Perceptual Hashing (pHash256)](#perceptual-hashing-phash256)
- [Detection and Verification](#detection-and-verification)
  - [Layer 1: Physical Presence Detection](#layer-1-physical-presence-detection)
  - [Layer 2: Ledger Authentication](#layer-2-ledger-authentication)
  - [Layer 3: Device Key Extraction](#layer-3-device-key-extraction)
  - [Layer 4: Authority Extraction](#layer-4-authority-extraction)
- [Ledger System](#ledger-system)
  - [Entry Structure](#entry-structure)
  - [Multi-Index Hashing (MIH)](#multi-index-hashing-mih)
  - [Merkle Tree](#merkle-tree)
- [Security Model](#security-model)
- [Robustness](#robustness)
- [Implementation Status & Roadmap](#implementation-status--roadmap)
  - [Current Progress](#current-progress)
  - [What Is Remaining](#what-is-remaining)
  - [Open Calibration & Spec Alignment Items](#open-calibration--spec-alignment-items)
- [Crate Structure](#crate-structure)
- [Build and Run](#build-and-run)
- [Full Specification](#full-specification)
- [License](#license)

---

## Why This Exists

Current AI watermarking systems rely on security through obscurity — fixed carrier frequencies, shared embedding patterns, and closed-source detection. These collapse under statistical analysis. An attacker who collects enough watermarked images can average out the consistent signal and subtract it.

This system treats the problem differently. Security derives from cryptographic mathematics, not access restrictions. The watermark location is unique per image and per device, derived via HMAC from a secret device key and the image's own perceptual hash. There is no consistent signal across images to average.

The system is open source by design. Robustness is proven by surviving public scrutiny, not by hiding the algorithm.

---

## How It Differs from SynthID

Google's SynthID embedded watermarks at fixed carrier frequencies and phases shared across all images from a given model. An attacker collected approximately 200,000 watermarked images, averaged the frequency-domain signatures, and subtracted the result — achieving 91% removal effectiveness while maintaining PSNR above 35 dB.

This system defeats statistical averaging because:

$$\text{spreading\_seed} = \text{HMAC-SHA256}(K_{device\_secret},\ \text{pHash}(I))$$

The spreading seed is unique per image and per device. No two watermarks share the same DCT coefficient locations. Even if the same device watermarks two visually similar images, the pHash difference produces a completely different HMAC output and therefore a completely different set of modified coefficients.

---

## Architecture

### Key Hierarchy

```
K_master_secret  ──HKDF──>  K_device_secret  ──HMAC──>  spreading_seed
      |                          |                             |
      |                     (Ed25519)                   (per image,
      v                          |                       per device)
K_master_pub                K_device_pub                     |
(permanent,                (in certificate)           ──ChaCha20──> coefficient indices
 baked into verifier)
```

- **K_master_secret / K_master_pub**: A single Ed25519 keypair for the entire system's lifetime. The private key lives exclusively on the key derivation server (HSM or equivalent). The public key is baked into every verifier binary at compile time. Never rotated, never versioned.
- **K_device_secret / K_device_pub**: Per-device Ed25519 keypairs derived from the master secret via HKDF-SHA256. In the current `wm-keys` implementation, derivation uses `salt = nonce` and `info = "aluvex-device-key-v1" || device_id` (an earlier spec draft used `salt = device_id || nonce` and `info = "wm-device-key-v1"`). The device receives its secret key and a certificate signed by the master key during provisioning.
- **AuthorityCertificate**: Binds a device's public key to an organization name (e.g. "Google", "Apple", "Stability AI"), signed by `K_master_secret`. Contains `device_pub`, `org_name`, `device_id`, `expiry_ms`, `nonce`, and the master signature. Verified against `K_master_pub` by any ledger node or verifier.

> [!IMPORTANT]
> **Key Governance & Operational Security:**
> The `K_master_secret` is the ultimate secret in the system. Its use for re-deriving device keys and performing Layer 4 authority extraction is restricted to **extremely unusual, final cases** (such as official court orders, subpoenas, or critical legal requests). Under all normal operations, verification is conducted purely offline using the public key and transparency ledger without involving any master keys.

### Embedding Pipeline

```
AI Model --> Raw Image (I)
                |
                +--> compute_phash256(I) --> pHash_original
                |                              |
                |                  +-----------+
                |                  |           |
                |          payload = HMAC(K_dev, "wm-payload-v1" || pH)
                |          spreading_seed = HMAC(K_dev, pH)
                |                  |
                v                  v
          [Global DFT Radial QIM Modulation]
                |
                v
          [Per-Tile DCT Coefficient Embedding]
                |
                v
          Watermarked Image (I')
                |
                +--> compute_phash256(I') --> pHash_watermarked
                +--> extract tiles, compute per-tile pHashes
                +--> write grid metadata to PNG tEXt / JPEG COM
                |
                v
          [Construct LedgerEntry, sign with K_device_secret]
                |
                v
          Submit to Public Ledger (append-only Merkle tree)
```

### Verification Pipeline

Verification follows a 4-layer architecture. Layers 1 and 2 are public and require no private keys. Layers 3 and 4 require the device private key and master private key respectively.

```
Suspect Image --> [Layer 1: DFT Radial Projection Test]
                       |
                       v
                  Watermark Presence: YES / NO
                       |
                       v
                  [Layer 2: Tile pHash -> Ledger Query]
                       |
                       +-- Metadata fast-path (if metadata present)
                       +-- Default 8px stride search (fallback)
                       +-- Rotation mode: 16px stride x 24 angles (opt-in)
                       |
                       v
                  LedgerEntry found? --> Verify signatures
                       |
                       +-- cert.signature valid against K_master_pub
                       +-- device_signature valid against cert.device_pub
                       |
                       v
                  Origin, Device, Org, Timestamp PROVEN
```

---

## Watermark Embedding

### Global Radial DFT Modulation (Layer 1 Signal)

The global detection signal is embedded by modifying the radial energy profile of the image's 2D Discrete Fourier Transform. This provides a detection signal that is **rotation-invariant** (radial integration over angles cancels rotation) and **translation-invariant** (DFT magnitude is unaffected by spatial shifts).

1. Convert the image to YCbCr. Extract the Y (luminance) channel.
2. Compute the full-image 2D DFT:
$$F(u,v) = \sum_{x=0}^{W-1} \sum_{y=0}^{H-1} I_Y(x,y) \cdot e^{-i 2\pi \left(\frac{ux}{W} + \frac{vy}{H}\right)}$$
3. Map $|F(u,v)|$ to polar coordinates $(f, \theta)$ via bilinear interpolation.
4. Integrate over all angles to get the 1D radial energy profile:
$$A(f) = \frac{1}{N_\theta} \sum_{k=0}^{N_\theta - 1} |F(f, \theta_k)|$$
5. Compute a coarse 64-bit visual hash of the image (8x8 grayscale, nearest-neighbor resize, threshold against mean). This hash is deterministic and survives most modifications.
6. For each frequency bin $f$ in the target mid-frequency band $[f_{low}, f_{high}]$, compute a per-frequency QIM offset derived from `K_master_pub` and the coarse hash, then apply QIM embedding:
   - Bit 0: $A'(f) = \Delta \cdot \text{round}\left(\frac{A(f) - \text{offset}(f)}{\Delta}\right) + \text{offset}(f)$
   - Bit 1: $A'(f) = \Delta \cdot \text{round}\left(\frac{A(f) - \text{offset}(f) - \Delta/2}{\Delta}\right) + \text{offset}(f) + \frac{\Delta}{2}$
7. Scale the 2D polar magnitudes by $A'(f)/A(f)$ at each radial bin. Phases are preserved.
8. Inverse DFT to reconstruct the spatial-domain image.

When a QIM embedding has two equidistant valid quantization levels for a coefficient, the embedder picks the level that maximizes correlation with the public reference vectors used in Layer 1 detection. This reinforces the detection signal at zero additional distortion cost.

### Per-Tile DCT Coefficient Embedding (Layer 3 Signal)

The image is segmented into a grid of fixed 256x256 pixel tiles:

```
tiles_x = width / 256    (integer division)
tiles_y = height / 256
total_tiles = tiles_x * tiles_y
```

Minimum image size is 256x256 (1 tile). Remainder pixels at the right and bottom edges are unwatermarked.

The same 256-bit payload is embedded independently into every tile. The payload is derived deterministically:

$$\text{payload} = \text{HMAC-SHA256}(K_{device\_secret},\ \text{"wm-payload-v1"} \| \text{pHash\_original}(I))$$

For each tile and each of the 256 payload bits, a per-tile-per-bit seed is derived via HMAC from the spreading seed, and a ChaCha20 PRNG seeded with that value selects 20 coefficient indices from the DCT band [5, 13] (zig-zag indices) across the tile's 1,024 8x8 blocks. Each selected coefficient is QIM-embedded with the payload bit. Decoding uses majority vote across the 20 coefficients.

This gives every tile an independent, complete copy of the full payload. Even if most tiles are destroyed by cropping, a single surviving tile contains the full 256 bits.

### Perceptual Hashing (pHash256)

A 256-bit perceptual hash robust to scale, rotation, and compression:

1. Convert to grayscale. Resize to 32x32 using bilinear interpolation.
2. Apply the 2D DCT to the 32x32 matrix.
3. Extract the top-left 16x16 sub-block, excluding the DC term at (0,0) — yielding 255 coefficients.
4. Compute the mean of these 255 values.
5. Each coefficient above the mean contributes a `1` bit; below contributes `0`. The 256th bit is padded with `0`.

Three distinct pHash computations occur during embedding: `pHash_original` (pre-watermark, used for payload and seed derivation), `pHash_watermarked` (post-watermark full image, stored in ledger), and per-tile pHashes (post-watermark, stored in ledger for MIH search).

---

## Detection and Verification

### Layer 1: Physical Presence Detection

Public, offline, runs in milliseconds. Detects the physical presence of the watermark in the image's frequency domain using only `K_master_pub`. Does not require ledger access.

1. Compute the coarse 64-bit visual hash of the suspect image.
2. Derive $M$ pseudorandom $\pm 1$ reference vectors from `K_master_pub` + coarse hash using HMAC-SHA256 seeds expanded via ChaCha20.
3. Compute the radial DFT profile of the suspect image.
4. For each reference vector $\mathbf{r}_j$, compute the projection correlation:
$$C_j = \sum_{i=0}^{L-1} A'(f_{low} + i) \cdot r_j(i)$$
5. Count positive correlations $N_{pos}$. Under the null hypothesis (no watermark), $N_{pos} \sim B(M, 0.5)$.
6. Compute the upper-tail p-value. Detection threshold: $p < 10^{-6}$.

**Properties**: Rotation-invariant (radial profile integrates over all angles). Translation-invariant (DFT magnitude is unaffected by spatial shifts). Detection SNR scales as $\sqrt{\text{tiles}}$ — a 4K image with 128 tiles has ~11x better SNR than a single tile.

### Layer 2: Ledger Authentication

Matches tile pHashes against the distributed public ledger. Verifies cryptographic signatures to prove who watermarked the image and when.

**The search proceeds in three stages, with early exit on match:**

**Stage 0 — Metadata fast-path.** The verifier checks for a `wm_grid_metadata` chunk in the image metadata (PNG `tEXt` or JPEG `COM`/`APP` marker). If present and valid, it contains the exact grid layout and tile coordinates as JSON. The verifier extracts tiles at those coordinates, computes their pHashes, and queries the ledger directly. If a matching entry is found and its signatures verify, verification is complete — the spatial search is skipped entirely. If the metadata is missing, corrupted, or does not produce a ledger match, the verifier falls through to Stage 1.

**Stage 1 — Default 8px stride search.** The verifier slides a 256x256 extraction window across the image at 8-pixel intervals in both axes, producing 1,024 candidate tile positions. At each position, it computes the tile pHash and queries the ledger via MIH. On first match with valid signatures, verification returns.

**Stage 2 — Rotation fallback (opt-in).** If Stage 1 finds nothing and the caller has opted into rotation mode, the verifier rotates the image at 24 candidate angles (4 cardinal + 20 fine-grained from -5 to +5 degrees in 0.5-degree steps). For each angle, it runs the same search at 16-pixel stride intervals (256 positions per angle), totaling 6,144 lookups.

Once a ledger entry is found, the verifier checks:
1. The certificate signature against `K_master_pub` — proving the device was legitimately provisioned.
2. The entry signature against the certificate's `device_pub` — proving the entry was created by that device.

A successful result proves the image was watermarked by a specific device belonging to a specific organization at a recorded timestamp.

### Layer 3: Device Key Extraction

Requires `K_device_secret`. The device re-derives the spreading seed and payload from the image's pHash, then for each tile, decodes all 256 payload bits via majority vote across the 20 selected DCT coefficients per bit. Reports per-tile match count and confidence.

Used when a device wants to prove it embedded a specific image.

### Layer 4: Authority Extraction

Requires `K_master_secret`. The authority server re-derives the device's private key from the master secret using the `device_id` and `nonce` stored in the certificate, then runs the same extraction as Layer 3 using `phash_original` stored in the ledger (or searched across its internal database of embeddings).

Used as the last resort for heavily modified images where ledger lookup fails. The authority server can search its internal database of all embeddings to find the correct original pHash.

> [!CAUTION]
> Because Layer 4 extraction requires access to the `K_master_secret`, it is subject to strict operational and legal controls. It is only initiated under **extremely exceptional circumstances**—such as formal court orders or specialized legal requests.

---

## Ledger System

### Entry Structure

Each ledger entry contains:

| Field | Size | Description |
|---|---|---|
| `phash_original` | 32 bytes | pHash of the original image before watermarking |
| `phash_watermarked` | 32 bytes | pHash of the watermarked image |
| `tile_phashes` | 32 bytes x N | Per-tile pHashes (variable count, depends on image size) |
| `tiles_x`, `tiles_y` | 2 bytes each | Grid dimensions |
| `original_width`, `original_height` | 4 bytes each | Original image dimensions in pixels |
| `timestamp_ms` | 8 bytes | Embedding timestamp (ms since Unix epoch) |
| `device_pub_key` | 32 bytes | Ed25519 public key of the embedding device |
| `org_name` | variable | Organization name |
| `device_signature` | 64 bytes | Ed25519 signature over `to_signing_bytes()` |
| `authority_cert` | ~160+ bytes | Full AuthorityCertificate (device_pub, org_name, device_id, expiry_ms, nonce, master signature) |

The `to_signing_bytes()` method produces a deterministic byte sequence covering all fields except `device_signature` (to avoid circular dependency) and `authority_cert` (which has its own independent signature). All integers are little-endian. Variable-length fields are u32 length-prefixed.

### Multi-Index Hashing (MIH)

Near-$O(1)$ lookup for 256-bit pHashes under Hamming distance threshold $d \le 40$:

1. Split each stored 256-bit hash into 8 blocks of 32 bits.
2. Maintain 8 separate hash tables, one per block position.
3. For a query hash $Q$, split it into 8 blocks. By the pigeonhole principle, any stored hash within Hamming distance $d$ must match on at least one block within Hamming distance $\lfloor 40/8 \rfloor = 5$.
4. For each block, generate all 32-bit values within Hamming distance 5 ($\sum_{j=0}^{5} \binom{32}{j} = 242{,}825$ values per block), look up each in the corresponding table, collect candidate entry IDs.
5. Deduplicate candidates across all 8 tables.
6. For each candidate, compute the full 256-bit Hamming distance. Return entries with distance $\le d$.

### Merkle Tree

The ledger is an append-only binary Merkle tree. Each leaf is `SHA256(CBOR-encoded LedgerEntry)`. Internal nodes are `SHA256(left || right)`. The Merkle root is published periodically as a checkpoint. Inclusion proofs consist of $\lceil\log_2(N)\rceil$ sibling hashes from leaf to root.

---

## Security Model

| Threat | Defense |
|---|---|
| **Statistical averaging** — collect many watermarked images, average to find the signal | Per-image pseudorandom coefficient selection via `HMAC(K_device, pHash(I))`. No consistent signal across images. |
| **Pixel manipulation** — modify DCT coefficients to destroy the watermark | Irrelevant after ledger registration. Removing the global radial signal requires destructive noise (PSNR drop 6+ dB). |
| **Metadata stripping** | Proof is in the ledger, not metadata. Metadata is only a fast-path optimization. |
| **Framing** — register a real photograph as AI-generated | Certificate chain: ledger rejects entries without a valid device signature traceable to `K_master_pub`. |
| **Ledger tampering** | Append-only Merkle tree, distributed across independent operators. Modification breaks the root hash. |
| **Ownership dispute / invertibility** | Timestamp anchoring. First registration wins. Spreading seed requires `K_device_secret`. |
| **Oracle attack** — use the verifier to guide removal | Public projection gives yes/no only. Reveals nothing about which coefficients are watermarked. Radial projection aggregates across all frequencies, making gradient-based removal infeasible. |

---

## Robustness

| Modification | Layer 1 Detection | Layer 2 Ledger | Notes |
|---|---|---|---|
| JPEG Q75+ | Survives | Survives | Radial profile stable under mild quantization |
| JPEG Q50 | Survives | Survives | QIM step dominates JPEG quantization noise |
| JPEG Q20 | Marginal | May fail | Spreading factor (majority vote over 20 coefficients) helps |
| Rotation (any angle) | Immune | Needs rotation mode | Radial DFT is rotation-invariant by construction |
| Crop 25% | Survives (weaker) | Survives (8px search) | Signal proportional to surviving area |
| Crop 50% | Survives (weaker) | Survives | One surviving tile is enough for ledger match |
| Resize | Survives with normalization | Survives | Normalize frequency indices by image dimension |
| Color grading | Immune | Immune | Affects DC / very low frequency only |
| Mirroring | Immune | Immune | Radial profile is symmetric under reflection |
| Noise ~ delta/2 | Fails | Fails | But image is visibly degraded (PSNR drop 6-10 dB) |

---

## Implementation Status & Roadmap

Aluvex is being built bottom-up in 6 phases as a 6-crate Cargo workspace (`wm-core`, `wm-keys`, `wm-detect`, `wm-ledger`, `wm-embed`, `wm-verify`). Below is the current state against the active [GitHub repository](https://github.com/Thcentipide/Spanda) (previously named `Spanda` / `Setu`) and construction plan.

### Current Progress

- **Project Setup & Licensing (Phase 0 — Complete)**
  - Project renamed to `Aluvex` (previously `Setu` → `Spanda`) and migrated from the early single-crate prototype (`watermark_system`) to the 6-crate Cargo workspace.
  - Licensed under **GNU AGPL v3** (`LICENSE`).
  - Added key governance and legal/court-order operational constraints for `K_master_secret` and Layer 4 extraction.
- **Phase 1: Core Image Processing (`wm-core`) — Complete**
  - Implemented `color.rs` (BT.601 RGB ↔ YCbCr), `dft.rs` (2D FFT/IFFT via `rustfft`), `polar.rs` (bilinear Cartesian ↔ Polar DFT mapping with lossless Cartesian spectrum/phase preservation), `radial.rs` (radial profile integration & scaling), `dct.rs` (`dct_8x8`, `idct_8x8`, `dct_2d_32x32`, block helpers, zig-zag table), `phash.rs` (`PHash256` with 32×32 bilinear DCT, MSB-first packing, `hamming_distance`), `qim.rs` (`qim_embed`, `qim_embed_aligned`, `qim_decode_single`, `compute_qim_offset`, `get_perceptual_delta`), `spreading.rs` (HMAC-SHA256 seed/payload + ChaCha20 selection of 20 coefficients across zig-zag band `[5, 13]`), and `tiles.rs` (`TILE_SIZE = 256`, `Grid`, `GridMetadata`, tile Y-channel helpers, PNG `tEXt` chunk and JPEG `COM` marker metadata read/write).
  - Updated `crates/wm-core/src/bin/test_image.rs` to accept optional `[input_path] [output_path]` CLI arguments (falling back to a generated `512×512` synthetic test image and `std::env::temp_dir()`) and verified all 28 `wm-core` unit tests plus 100.00% unattacked Layer 3 bit recovery (`0/1024` bit errors).
- **Phase 2: Cryptographic Key Management (`wm-keys`) — Complete**
  - Implemented `master.rs` (`MasterPrivateKey`, `MasterPublicKey`, `generate_master_keypair`), `device.rs` (`DevicePrivateKey`, `DevicePublicKey`, `derive_device_key`, `derive_device_pub`), `signing.rs` (Ed25519 sign/verify, HMAC-SHA256, HKDF-SHA256), and `certificates.rs` (`AuthorityCertificate`, canonical `to_signing_bytes()`, `generate_device_certificate`, `verify_device_certificate`).
  - Added unit tests in every module (5 passing) plus `crates/wm-keys/tests/integration_test.rs` validating key provisioning, certificate issuance, pHash signing, decentralized verification, and expiry/tamper rejection.
- **Phase 3: Layer 1 Radial DFT Statistical Detection (`wm-detect`) — Complete**
  - Implemented `coarse_hash.rs` (`compute_coarse_hash` using 8×8 grayscale area/cell averaging for deterministic JPEG stability), `projection.rs` (`default_frequency_band`, `generate_reference_vectors`, locally detrended `compute_projections`, overflow-safe log-space `binomial_upper_tail`, and `verify_projections_sign_test` at $p < 10^{-6}$), and `lib.rs` (`Layer1Result`, `verify_layer1`, `verify_layer1_with_config`).
  - Verified with 8 unit tests and `crates/wm-detect/tests/layer1_detection.rs` (2 integration tests passing across `256×256`, `512×512`, wrong-key rejection, combined Layer 1 + Layer 3 embedding at `44.36 dB` PSNR, and JPEG Q75/Q50 survival).

- **Phase 4: Ledger Server, Client, MIH & Merkle Tree (`wm-ledger`) — Complete**
  - Implemented `entry.rs` (`LedgerEntry`, canonical `to_signing_bytes()`, `verify_entry_for_acceptance()`, `verify_entry_signatures()`, `LedgerRejection`, `Layer2Result`), `serialize.rs` (CBOR via `ciborium` + JSON + SHA-256 entry hashing + hex/key-file helpers), `merkle.rs` (`MerkleTree`, `MerkleInclusionProof`, `merkle_append`, `merkle_verify`), `mih.rs` (`MihIndex`, `build_mih_index`, `mih_query`, `hamming_ball_32` across 8×32-bit tables at $d \le 40$), `client.rs` (`LedgerClient`, `submit_entry`, `query_by_tile_hashes`), `server.rs` (Axum 0.8 HTTP server with in-memory or JSONL-persisted storage: `GET /health`, `GET /checkpoint`, `POST /entries`, `GET /entries/{index}`, `POST /query`), and the standalone `wm-ledger-server` binary (`--bind`, `--master-pub`, optional `--data-file`).
  - Verified with 7 unit tests (including `test_mih_10k_recall_38_flips` and Merkle inclusion/tamper checks) and `crates/wm-ledger/tests/server_round_trip.rs` (HTTP submit/query/fuzzy match/entry fetch, forged & expired cert rejection, JSONL reload).
- **Phase 5: Provisioning & CLI Binaries (`wm-embed` & `wm-verify`) — Complete**
  - Generated a valid 32-byte development Ed25519 public key at `K_master_pub.const` (its temporary private key was immediately deleted and never committed; replace with an HSM-backed key before production). Both `wm-embed` and `wm-verify` compile it in as `DEFAULT_MASTER_PUB` and allow runtime override via `--master-pub`.
  - Implemented `wm-keygen` (`init-master`, `provision-device`), `wm-embed` (validation $\ge 256 \times 256$, `pHash_original`, consensus-aligned Layer 1 radial DFT QIM, Layer 3 per-tile DCT QIM, JPEG re-decode before hashing, PNG `tEXt` / JPEG `COM` metadata embedding, `LedgerEntry` signing, HTTP submission + returned `MerkleInclusionProof` verification), and `wm-verify` (Layer 1 `verify_layer1`, Layer 2 Stage 0 metadata fast-path → Stage 1 8px stride 1,024-offset search → Stage 2 opt-in 16px stride × 24-angle rotation fallback, Layer 3 device extraction using `phash_original`, and Layer 4 `extract_watermark_authority` helper matching `wm-keys/src/device.rs`).
  - Verified with `wm-verify` unit tests, `crates/wm-verify/tests/end_to_end.rs` (PNG Stage 0, Stage 1 stripped, Stage 1 16px crop/translation, Stage 2 90° rotation fallback, Layer 3, Layer 4, and JPEG `COM` end-to-end), and a live CLI smoke test across `wm-keygen`, `wm-ledger-server`, `wm-embed`, and `wm-verify` (`43.08 dB` PSNR, Layer 1 `p=6.55e-12`, Layer 2 `metadata-fast-path`, Layer 3 `256/256` on all 4 tiles).

- **Phase 6: Integration Testing, Robustness Benchmarks & Layer 1 Calibration — Complete**
  - Upgraded Layer 1 to `DEFAULT_NUM_PROJECTIONS = 200` with matched-filter consensus power allocation (`shift = A(f) * (0.50 * |consensus| / sqrt(M)).min(0.75)`), lifting JPEG Q50 survival across 32 diverse synthetic scenes from `13/16` (`81%`) to `31/32` (`96.9%`, with the sole miss at `p = 2.49e-5`), `30/32` on Q75 (`100%` of unchanged coarse hashes — both misses were 1-bit `coarse_hash` flips), `0/32` false positives on clean & wrong-key images, and `41.83 dB` mean RGB PSNR.
  - Added root `aluvex-tests` package config in `Cargo.toml` with `tests/integration_tests.rs` (5 tests: `1024×1024` 16-tile happy path across all 4 layers, framing/tamper/mismatch/org-spoof/bad-sig rejection, certificate expiry rejection, PNG `tEXt` metadata stripping fallback, statistical averaging & public oracle checks) and `tests/robustness_benchmarks.rs` (Sweeps A–D across JPEG Q100→Q10, crop/translation, rotation, and combined attacks).
  - All **60 workspace tests** pass in `--release` (`28` `wm-core`, `6` `wm-keys`, `10` `wm-detect`, `8` `wm-ledger`, `2` `wm-verify`, `5` `integration_tests`, `1` `robustness_benchmarks`).

### Measured Phase 6 Robustness Results (`--release`)

Baseline across 8 diverse `512×512` synthetic scenes (`delta_dct = 16.0`): **41.72 dB** mean RGB PSNR, **31.9 ms** avg Layer 1, **5.9 ms** avg Layer 2 Stage 0, unrelated `pHash256` Hamming distance **min 101 / mean 123.6** (vs MIH threshold `d = 40`).

| JPEG Q | Layer 1 Detected | Unchanged `coarse_hash` | Layer 2 Match | Avg `pHash256` Dist | Avg Layer 4 Bits/256 |
|---|---|---|---|---|---|
| 100 | 8/8 | 8/8 | 8/8 | 2.9 | 255.9/256 |
| 95 | 8/8 | 8/8 | 8/8 | 2.2 | 255.9/256 |
| 90 | 8/8 | 8/8 | 8/8 | 1.6 | 255.9/256 |
| 75 | 8/8 | 8/8 | 8/8 | 2.2 | 256.0/256 |
| 50 | 8/8 | 8/8 | 8/8 | 2.4 | 129.2/256 |
| 30 | 6/8 | 7/8 | 8/8 | 4.8 | 129.2/256 |
| 20 | 6/8 | 7/8 | 7/8 | 4.9 | 129.2/256 |
| 10 | 0/8 | 6/8 | 7/8 | 9.8 | 129.2/256 |

- **Crop & Translation (`1024×1024`, 16 tiles)**: Layer 2 `stride-8px` authenticated **100%** of centered crops (`10%`, `25%`, `50%`) and translations (`1`, `3`, `7`, `15 px`). Layer 1 returned `false` as expected because `verify_layer1` derives its reference vectors from `coarse_hash(image)` and resizes radial bins.
- **Rotation (`1024×1024`)**: Layer 2 authenticated `1°`, `3°`, `5°`, and `90°` via `stride-8px` (and `crates/wm-verify/tests/end_to_end.rs` verifies Stage 2 `rotation-fallback` triggers on `512×512` `90°` rotation when Stage 1 misses).
- **Combined Attacks (`1024×1024`)**: Both `JPEG Q50 + 25% crop` and `JPEG Q20 + 50% crop` passed Layer 2 `stride-8px` authentication (`L4 = 134.0/256`).

### What Is Remaining (Post-Phase 6 Production Hardening)

- **Large-scale real-photo corpus calibration**: Validate on 1,000+ real natural and AI-generated photographs (beyond synthetic scenes), calibrate `delta_dct` for Layer 3/4 survival under JPEG Q50 (`delta_dct = 16.0` collapses bit-1 `±8` onto JPEG Q50's `14–26` quantization grid, dropping Layer 4 from `256/256` at Q75 to `~129/256` at Q50), and address rare 1-bit `coarse_hash` boundary flips on Layer 1.
- **Production deployment hardening**: Replace the dev `K_master_pub.const` with an HSM-backed keypair, enable `reqwest`'s `rustls-tls` feature for HTTPS ledger traffic, and evaluate distributed/replicated ledger deployment.

### Open Calibration & Spec Alignment Items

- **Layer 3/4 `phash_original` lookup**: `WATERMARK SPEC.md` §8.4 pseudocode re-derives `spreading_seed` from `phash_approx`, which fails via HMAC avalanche if even 1 bit changes post-watermark. `wm-verify::extract_watermark_device` accepts `phash_original: Option<PHash256>` (and the `wm-verify` CLI passes `entry.phash_original` from Layer 2 or `--original-phash`).
- **HKDF parameter alignment**: `wm-keys/src/device.rs` uses `salt = nonce` and `info = "aluvex-device-key-v1" || device_id`, whereas older spec sections write `salt = device_id || nonce` and `info = "wm-device-key-v1"`. Both `wm-keygen` and `wm-verify::extract_watermark_authority` match `wm-keys/src/device.rs`.
- **Transport TLS (`reqwest`)**: The workspace root configures `reqwest` with `default-features = false, features = ["json"]` for portable plain-HTTP local/dev builds without OpenSSL dependencies. Enable `rustls-tls` (or `native-tls`) for HTTPS production ledger deployments.
- **Dev master public key (`K_master_pub.const`)**: `K_master_pub.const` holds a valid 32-byte Ed25519 public key (`c95ca146d0abe8db7dd28c8823603c70318d21022f8bf6347354711932f73b0a`) generated solely so `wm-embed` and `wm-verify` build out of the box; its private key was immediately discarded. Replace it with your production HSM-backed master public key before real deployments.
- **Empirical open parameters & JPEG Q50 calibration**: Phase 6 upgraded Layer 1 from `M = 100` (`base = 0.24`, `slope = 0.025`, `cap = 0.55`) to `M = 200` with matched-filter consensus allocation (`shift = A(f) * (0.50 * |consensus| / sqrt(M)).min(0.75)`), achieving `8/8` (`100%`) at Q50 in the benchmark suite and `31/32` (`96.9%`) across 32 diverse scenes at `41.83 dB` avg PSNR. Remaining tuning targets for real-photo corpora: raising `delta_dct` (currently `16.0` in `wm-embed` vs `24.0` in `test_image.rs`) or adding per-band DCT scaling so Layer 3/4 survive JPEG Q50+, handling rare 1-bit `coarse_hash` flips in Layer 1, and tuning MIH threshold `d <= 40` at scale.
- **CBOR vs JSON signature encoding**: `AuthorityCertificate` and `LedgerEntry` serialize 64-byte Ed25519 signatures cleanly across both `ciborium` (CBOR bytes) and `serde_json` (byte arrays) via custom `deserialize_any` visitors.

---

## Crate Structure

```
aluvex/
├── Cargo.toml                     # workspace root
├── Cargo.lock
├── LICENSE                        # GNU AGPL v3.0
├── crates/
│   ├── wm-core/                   # [Implemented] Image processing & Layer 3 DSP primitives
│   │   └── src/
│   │       ├── lib.rs             # Re-exports
│   │       ├── color.rs           # RGB <-> YCbCr conversion
│   │       ├── phash.rs           # 256-bit perceptual hash + hamming_distance
│   │       ├── dft.rs             # 2D FFT/IFFT (rustfft)
│   │       ├── polar.rs           # Bilinear Cartesian <-> Polar mapping + phase preservation
│   │       ├── radial.rs          # Radial profile integration & reconstruction
│   │       ├── qim.rs             # QIM embed/decode, aligned embed, offset, perceptual delta
│   │       ├── tiles.rs           # Grid calculation, tile extraction, PNG tEXt & JPEG COM metadata
│   │       ├── spreading.rs       # Spreading seed/payload + ChaCha20 selection
│   │       ├── dct.rs             # 8x8 & 32x32 block DCT/IDCT, zig-zag table
│   │       └── bin/
│   │           └── test_image.rs  # Prototype Layer 1 + Layer 3 DSP test runner
│   ├── wm-keys/                   # [Implemented] Cryptographic key management
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── master.rs          # MasterPrivateKey, MasterPublicKey
│   │   │   ├── device.rs          # HKDF device key derivation
│   │   │   ├── certificates.rs    # AuthorityCertificate generation & verification
│   │   │   └── signing.rs         # Ed25519 sign/verify, HMAC-SHA256, HKDF
│   │   └── tests/
│   │       └── integration_test.rs # Provisioning, signing & tamper tests
│   ├── wm-detect/                 # [Implemented] Layer 1 detection
│   │   ├── src/
│   │   │   ├── lib.rs             # verify_layer1(), Layer1Result
│   │   │   ├── coarse_hash.rs     # 8x8 grayscale cell-averaged -> 64-bit hash
│   │   │   └── projection.rs      # Reference vectors, detrended projections, sign test
│   │   └── tests/
│   │       └── layer1_detection.rs # End-to-end L1 + L3 + JPEG survival tests
│   ├── wm-ledger/                 # [Implemented — Phase 4] Ledger server, client, MIH & Merkle tree
│   │   ├── src/
│   │   │   ├── lib.rs             # Re-exports
│   │   │   ├── entry.rs           # LedgerEntry, canonical signing bytes, acceptance/signature checks
│   │   │   ├── serialize.rs       # CBOR (ciborium), JSON, SHA-256 hash, hex/key loaders
│   │   │   ├── merkle.rs          # Append-only binary Merkle tree & inclusion proofs
│   │   │   ├── mih.rs             # 8×32-bit Multi-Index Hashing index (d <= 40)
│   │   │   ├── client.rs          # HTTP LedgerClient (submit_entry, query_by_tile_hashes)
│   │   │   ├── server.rs          # Axum 0.8 HTTP ledger server (in-memory or JSONL)
│   │   │   └── bin/
│   │   │       └── wm-ledger-server.rs # Local/standalone ledger HTTP server binary
│   │   └── tests/
│   │       └── server_round_trip.rs # HTTP round-trip, fuzzy query, reject & persistence tests
│   ├── wm-embed/                  # [Implemented — Phase 5] Provisioning & CLI embedding
│   │   └── src/
│   │       ├── lib.rs             # embed_watermark_pixels, embed_and_sign, DeviceCredentials
│   │       ├── main.rs            # wm-embed CLI binary
│   │       └── bin/
│   │           └── wm-keygen.rs   # init-master & provision-device key utility
│   └── wm-verify/                 # [Implemented — Phase 5] CLI verification & Layers 1–4
│       ├── src/
│       │   ├── lib.rs             # Stage 0/1/2 verify_layer2, Layer 3 & Layer 4 helpers
│       │   └── main.rs            # wm-verify CLI binary
│       └── tests/
│           └── end_to_end.rs      # Full 6-crate PNG + JPEG + crop + rotate90 + L3/L4 test
├── tests/                         # [Implemented — Phase 6] Workspace integration & benchmarks
│   ├── integration_tests.rs       # End-to-end 1024×1024, framing, expiry, strip, averaging/oracle
│   └── robustness_benchmarks.rs   # JPEG Q100→Q10, crop/shift, rotation & combined attack sweeps
└── K_master_pub.const             # [Dev key — Phase 5] Compile-time Ed25519 public key (32 bytes)
```

### Key Dependencies

| Crate | Current `Cargo.toml` Dependencies | Planned Additional Dependencies |
|---|---|---|
| `wm-core` | `image`, `rustfft`, `num-complex`, `serde`, `serde_json`, `rand`, `rand_chacha`, `hmac`, `sha2` | — |
| `wm-keys` | `ed25519-dalek`, `hkdf`, `hmac`, `sha2`, `rand`, `serde`, `serde_json` | — |
| `wm-detect` | `wm-core`, `wm-keys`, `image`, `rand`, `rand_chacha` | — |
| `wm-ledger` | `wm-core`, `wm-keys`, `serde`, `serde_json`, `ciborium`, `sha2`, `reqwest` (plain HTTP; enable `rustls-tls` for HTTPS), `axum`, `clap`, `tokio`, `thiserror` | — |
| `wm-embed` | `wm-core`, `wm-keys`, `wm-detect`, `wm-ledger`, `image`, `clap`, `tokio`, `serde`, `serde_json`, `rand`, `thiserror` | — |
| `wm-verify` | `wm-core`, `wm-keys`, `wm-detect`, `wm-ledger`, `image`, `clap`, `tokio`, `serde_json` | — |

---

## Build and Run

### Run Tests (Phases 1–6)

```bash
# Run all 60 unit, integration, and benchmark tests across the workspace
cargo test --release --workspace

# Run Phase 6 workspace integration & security tests
cargo test --release --test integration_tests

# Run Phase 6 robustness benchmark sweeps with quantitative tables
cargo test --release --test robustness_benchmarks -- --nocapture

# Run Layer 1 presence detection & JPEG survival integration tests
cargo test -p wm-detect

# Run ledger HTTP server round-trip & MIH/Merkle tests
cargo test -p wm-ledger

# Run full 6-crate end-to-end verification (PNG, crop, rotate90, Layer 3/4, JPEG)
cargo test --release -p wm-verify --test end_to_end

# Run the prototype DSP pipeline test binary (optional: [input_path] [output_path])
cargo run --release -p wm-core --bin test_image
```

### CLI Workflow (Local Dev Ledger + Provisioning + Embed + Verify)

```bash
cargo build --release --bins

# 1. Generate a master keypair (keep master.key offline / never commit it)
cargo run --release -p wm-embed --bin wm-keygen -- init-master \
  --priv-out /path/to/master.key \
  --pub-out /path/to/master.pub

# 2. Provision a device credentials JSON file
cargo run --release -p wm-embed --bin wm-keygen -- provision-device \
  --master-priv /path/to/master.key \
  --org "Example Org" \
  --device-id "dev-01" \
  --out /path/to/device.json

# 3. Start the local HTTP ledger server (optional: --data-file ledger.jsonl for persistence)
cargo run --release -p wm-ledger --bin wm-ledger-server -- \
  --bind 127.0.0.1:8080 \
  --master-pub /path/to/master.pub \
  --data-file ledger.jsonl

# 4. Embed a watermark and register it with the ledger
cargo run --release -p wm-embed --bin wm-embed -- \
  --input image.png \
  --output watermarked.png \
  --key /path/to/device.json \
  --ledger-url http://127.0.0.1:8080 \
  --master-pub /path/to/master.pub

# 5. Verify an image (add --rotation for Stage 2, --device-key for Layer 3)
cargo run --release -p wm-verify --bin wm-verify -- \
  --input watermarked.png \
  --ledger-url http://127.0.0.1:8080 \
  --master-pub /path/to/master.pub \
  --device-key /path/to/device.json
```

---

## Full Specification

The complete technical specification with mathematical formulas, data structures, function signatures, and algorithmic pseudocode is in [WATERMARK SPEC.md](WATERMARK%20SPEC.md), alongside the phased construction guide in [blueprint.md](blueprint.md) and checklist in [task.md](task.md).

---

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).
