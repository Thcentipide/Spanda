# Implementation Blueprint

This document is the construction plan for the AI Image Watermarking System. It specifies the exact build order, data flows, algorithms, constraints, and test criteria for every module. Where the task.md it replaces was vague or wrong, this document corrects against the authoritative spec ([WATERMARK SPEC.md](WATERMARK%20SPEC.md)).

---

## Build Order and Dependency Graph

The system is built bottom-up. No crate is started until every crate it depends on compiles and passes unit tests.

```
Phase 1: wm-core        (zero external crate dependencies beyond rustfft/image/rand)
Phase 2: wm-keys         (depends on nothing in this workspace)
Phase 3: wm-detect       (depends on wm-core, wm-keys)
Phase 4: wm-ledger       (depends on wm-core, wm-keys)
Phase 5: wm-embed        (depends on wm-core, wm-keys, wm-ledger)
         wm-verify       (depends on wm-core, wm-keys, wm-detect, wm-ledger)
Phase 6: Integration tests, robustness benchmarks
```

Phases 1 and 2 have no interdependency and can be built in parallel. Phases 3 and 4 can also be built in parallel once 1 and 2 are complete.

---

## Phase 0: Workspace Setup

Before writing any module code, the Cargo workspace and crate directories must be created. This is a prerequisite for all subsequent phases.

### Directory Structure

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

### Root `Cargo.toml`

```toml
[workspace]
members = [
    "crates/wm-core",
    "crates/wm-keys",
    "crates/wm-detect",
    "crates/wm-ledger",
    "crates/wm-embed",
    "crates/wm-verify",
]
```

### Per-Crate Dependencies

```toml
# crates/wm-core/Cargo.toml
[dependencies]
rustfft = "6"           # FFT/IFFT
image = "0.25"          # image loading/saving
rand = "0.8"
rand_chacha = "0.3"     # ChaCha20 PRNG
hmac = "0.12"           # needed for spreading seed & QIM offset
sha2 = "0.10"           # needed for HMAC-SHA256

# crates/wm-keys/Cargo.toml
[dependencies]
ed25519-dalek = "2"     # Ed25519 signatures
hkdf = "0.12"           # HKDF key derivation
hmac = "0.12"           # HMAC
sha2 = "0.10"           # SHA-256
rand = "0.8"

# crates/wm-detect/Cargo.toml
[dependencies]
wm-core = { path = "../wm-core" }
wm-keys = { path = "../wm-keys" }
rand_chacha = "0.3"     # for reference vector generation

# crates/wm-ledger/Cargo.toml
[dependencies]
wm-core = { path = "../wm-core" }
wm-keys = { path = "../wm-keys" }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
serde_cbor = "0.11"
reqwest = { version = "0.12", features = ["json"] }
tokio = { version = "1", features = ["full"] }

# crates/wm-embed/Cargo.toml
[dependencies]
wm-core = { path = "../wm-core" }
wm-keys = { path = "../wm-keys" }
wm-ledger = { path = "../wm-ledger" }
clap = { version = "4", features = ["derive"] }
image = "0.25"
tokio = { version = "1", features = ["full"] }

# crates/wm-verify/Cargo.toml
[dependencies]
wm-core = { path = "../wm-core" }
wm-keys = { path = "../wm-keys" }
wm-detect = { path = "../wm-detect" }
wm-ledger = { path = "../wm-ledger" }
clap = { version = "4", features = ["derive"] }
image = "0.25"
tokio = { version = "1", features = ["full"] }
```

### Setup Steps

1. Delete or restructure the current flat `Cargo.toml` + `src/` layout.
2. Create the root workspace `Cargo.toml` with `[workspace]` members.
3. Create each `crates/<name>/` directory with its own `Cargo.toml` and `src/` directory.
4. Each crate's `src/lib.rs` starts as an empty module with `pub mod` declarations for each source file.
5. Binary crates (`wm-embed`, `wm-verify`) have `src/main.rs` instead of `src/lib.rs`.
6. Run `cargo check` on the workspace to verify the skeleton compiles.

---

## Phase 1: Core Image Processing (`wm-core`)

This crate contains every mathematical primitive the system uses. No cryptography lives here — only signal processing, hashing, and spatial operations. Every function in this crate is pure: same inputs produce same outputs, no side effects.

### 1.1 Color Space Conversion (`color.rs`)

**Purpose**: Convert between RGB pixel data (what image files store) and YCbCr (what the watermark operates on). The watermark is embedded exclusively in the Y (luminance) channel. Cb and Cr are preserved unchanged and recombined at the end.

**Functions to implement**:

`rgb_to_ycbcr(image: &DynamicImage) -> YCbCrImage`

For each pixel $(R, G, B)$ in $[0, 255]$:

$$Y  =  0.299R + 0.587G + 0.114B$$
$$Cb = -0.169R - 0.331G + 0.500B + 128$$
$$Cr =  0.500R - 0.419G - 0.081B + 128$$

Store channels as `Vec<f64>` in row-major order. The struct:

```rust
pub struct YCbCrImage {
    pub y:  Vec<f64>,   // luminance, row-major, length = width * height
    pub cb: Vec<f64>,   // blue-difference chroma
    pub cr: Vec<f64>,   // red-difference chroma
    pub width: u32,
    pub height: u32,
}
```

`ycbcr_to_rgb(image: &YCbCrImage) -> DynamicImage`

Inverse conversion. Clamp output to $[0, 255]$:

$$R = Y + 1.402(Cr - 128)$$
$$G = Y - 0.344(Cb - 128) - 0.714(Cr - 128)$$
$$B = Y + 1.772(Cb - 128)$$

**Unit tests**:
- Round-trip: `rgb_to_ycbcr(ycbcr_to_rgb(img))` must reproduce the original to within $\pm 1$ per channel (clamping error).
- Known-value test: pure red $(255, 0, 0)$ must yield $Y \approx 76.245$, $Cb \approx 84.972$, $Cr \approx 255.5$.

---

### 1.2 Perceptual Hashing (`phash.rs`)

**Purpose**: Produce a 256-bit fingerprint of an image (or a 256x256 tile) that is robust to mild compression, scaling, and color grading. Two visually similar images should produce hashes with low Hamming distance.

**Data type**:

```rust
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PHash256(pub [u8; 32]);
```

**Algorithm** (`compute_phash256`):

1. Convert input to grayscale.
2. Resize to exactly $32 \times 32$ using **bilinear interpolation** (not nearest-neighbor — that is only for the coarse hash).
3. Compute the 2D DCT of the $32 \times 32$ matrix (use the `dct_2d_32x32` function from `dct.rs`).
4. Extract the top-left $16 \times 16$ sub-block of DCT coefficients. **Skip the DC term at $(0,0)$**. This yields exactly 255 coefficients, read in row-major order: $(0,1), (0,2), \ldots, (0,15), (1,0), (1,1), \ldots, (15,15)$.
5. Compute the arithmetic mean $\mu$ of these 255 values.
6. For each coefficient $k$ ($k = 0 \ldots 254$): bit $k$ is `1` if $\text{coeff}_k > \mu$, else `0`.
7. The 256th bit (bit index 255) is always `0` (padding).
8. Pack into 32 bytes, MSB-first within each byte: bit $k$ maps to byte $\lfloor k/8 \rfloor$, position $7 - (k \bmod 8)$.

**Three distinct pHash computations occur during embedding**:

| Hash | When | Input | Purpose |
|---|---|---|---|
| `pHash_original` | Before embedding | Raw AI-generated image | Derives payload and spreading seed |
| `pHash_watermarked` | After embedding | Full watermarked image | Stored in ledger for full-image matching |
| `tile_phashes[i]` | After embedding | Each 256x256 tile of watermarked image | Stored in ledger for MIH tile search |

This distinction is critical. The payload and spreading seed depend on `pHash_original` (the image before any watermark modification). The hashes stored in the ledger are computed on the watermarked output, because the verifier only ever sees the watermarked image.

**Also implement**: `hamming_distance(a: &PHash256, b: &PHash256) -> u32` — XOR corresponding bytes, sum popcount.

**Unit tests**:
- Identity: `compute_phash256(img)` called twice on the same image must return identical hashes.
- JPEG stability: hash an image, JPEG compress at Q75, hash again. Hamming distance must be $< 20$.
- Different images: two unrelated images must have Hamming distance $> 80$.

---

### 1.3 2D DFT (`dft.rs`)

**Purpose**: Compute the forward and inverse 2D Discrete Fourier Transform of the Y channel. This is the foundation of the global radial DFT watermark (Layer 1 signal).

Use `rustfft` for $O(N \log N)$ performance. Do NOT implement a naive DFT.

**Data type**:

```rust
pub struct DftImage {
    pub data: Vec<Complex<f64>>,  // row-major, width * height
    pub width: u32,
    pub height: u32,
}
```

**Functions**:

`compute_2d_dft(image: &YCbCrImage) -> DftImage`

Standard 2D FFT: apply 1D FFT to each row, then 1D FFT to each column of the result. Input is the Y channel only. Output is complex-valued.

`compute_2d_idft(dft: &DftImage) -> YCbCrImage`

Inverse: 1D IFFT on each column, then 1D IFFT on each row. Normalize by $1/(W \times H)$. The output Y channel values should be real (imaginary parts are floating-point noise near zero — discard them). Cb and Cr channels are not present in the DFT; they must be carried separately and recombined later.

**Unit tests**:
- Round-trip: DFT followed by IDFT on a random $128 \times 128$ matrix must reproduce the input to within $10^{-9}$ per element.
- Parseval's theorem: the sum of squared magnitudes in the frequency domain must equal the sum of squared pixel values in the spatial domain (within floating-point tolerance).

---

### 1.4 Polar Coordinate Mapping (`polar.rs`)

**Purpose**: Convert the Cartesian DFT output $F(u,v)$ to a polar representation $F(f, \theta)$ where $f = \sqrt{u^2 + v^2}$ is radial frequency and $\theta = \text{atan2}(v, u)$ is angular frequency. This is necessary because the radial profile $A(f)$ (which carries the Layer 1 signal) is computed by integrating over $\theta$.

**Data type**:

```rust
pub struct PolarDftImage {
    pub magnitude: Vec<Vec<f64>>,     // magnitude[f_bin][theta_bin]
    pub phase: Vec<Complex<f64>>,     // original Cartesian phases (preserved for IDFT)
    pub num_radial_bins: usize,
    pub num_angular_bins: usize,
    pub width: u32,
    pub height: u32,
}
```

**Functions**:

`dft_to_polar(dft: &DftImage) -> PolarDftImage`

For each Cartesian frequency $(u, v)$, compute $f$ and $\theta$. Map the magnitude $|F(u,v)|$ into the polar grid using bilinear interpolation. Preserve the original complex values (including phase) in the `phase` field — they are needed later for the inverse DFT.

`polar_to_dft(polar: &PolarDftImage) -> DftImage`

Inverse mapping: for each Cartesian $(u,v)$, look up the polar magnitude at the corresponding $(f, \theta)$ via bilinear interpolation, combine with the original phase from `polar.phase`, and reconstruct the complex value. The phase is never modified — only the magnitude changes during watermark embedding.

**Unit tests**:
- Round-trip: `polar_to_dft(dft_to_polar(dft))` must reproduce the original DFT magnitudes to within $10^{-6}$.

---

### 1.5 Radial Profile (`radial.rs`)

**Purpose**: Compute the 1D radial energy profile $A(f)$ by averaging the polar magnitude over all angles at each radial frequency. This profile is what gets QIM-modulated to embed the Layer 1 signal.

**Data type**:

```rust
pub struct RadialProfile {
    pub values: Vec<f64>,   // values[f] = average magnitude at radial frequency f
    pub len: usize,
}
```

**Functions**:

`compute_radial_profile(polar: &PolarDftImage) -> RadialProfile`

$$A(f) = \frac{1}{N_\theta} \sum_{k=0}^{N_\theta - 1} |F(f, \theta_k)|$$

`reconstruct_polar_magnitude(polar: &mut PolarDftImage, new_profile: &RadialProfile, old_profile: &RadialProfile)`

For every polar coordinate $(f, \theta)$:

$$|F_{\text{new}}(f, \theta)| = |F(f, \theta)| \cdot \frac{A'(f)}{A(f)}$$

This scales all angular components at frequency $f$ by the same ratio. The angular structure (texture directionality) is preserved. Only the aggregate radial energy changes. This is why the watermark is spread across the entire image and cannot be removed without damaging all directional content at the modulated frequencies.

**Unit tests**:
- After reconstruction with $A'(f) = A(f)$ (identity), polar magnitudes must be unchanged.

---

### 1.6 QIM Embed/Decode (`qim.rs`)

**Purpose**: Quantization Index Modulation — the core embedding primitive. Forces a coefficient value onto one of two interleaved quantization grids depending on the bit being embedded.

**Functions**:

`qim_embed(val: f64, bit: u8, delta: f64, offset: f64) -> f64`

For bit 0:
$$Q_0 = \Delta \cdot \text{round}\left(\frac{v - \text{offset}}{\Delta}\right) + \text{offset}$$

For bit 1:
$$Q_1 = \Delta \cdot \text{round}\left(\frac{v - \text{offset} - \Delta/2}{\Delta}\right) + \text{offset} + \frac{\Delta}{2}$$

`qim_decode_single(val: f64, delta: f64, offset: f64) -> u8`

Compute distance to nearest grid-0 point and nearest grid-1 point. Return 0 if grid-0 is closer, 1 if grid-1 is closer.

`compute_qim_offset(k_master_pub: &[u8; 32], coarse_hash: u64, f: u32, delta: f64) -> f64`

Per-frequency offset derived from public key and coarse hash. This shifts the QIM grid by a pseudorandom amount unique to each image, preventing JPEG's own quantization grid (always at offset 0) from producing false positives.

```rust
let seed = hmac_sha256(k_master_pub, &[coarse_hash.to_le_bytes(), (f as u32).to_le_bytes()].concat());
let offset = (u64::from_le_bytes(seed[0..8]) as f64) % delta;
```

`get_perceptual_delta(f: u32) -> f64`

Returns the frequency-dependent QIM step $\Delta(f)$. Smaller at low frequencies (humans are more sensitive), larger at high frequencies. Starting range: $\Delta(f) \in [8.0, 32.0]$, tuned empirically.

**QIM Alignment Step**: When a coefficient is equidistant from both grids ($|d_0 - d_1| < \varepsilon$), choose the grid point that maximizes correlation with the public reference vector $r(f)$ used in Layer 1 detection. This costs nothing in visual quality (both options produce the same distortion) but reinforces the detection signal.

**Unit tests**:
- Recovery: `qim_decode_single(qim_embed(x, bit, delta, offset), delta, offset) == bit` for random $x \in [-1000, 1000]$, random offsets, both bit values.
- Noise tolerance: decoded bit must be unchanged when noise $n \in (-\Delta/4, \Delta/4)$ is added.
- Boundary: at noise $n = \pm\Delta/4$ (decision boundary), the bit should still be correct.

---

### 1.7 Tile Grid (`tiles.rs`)

**Purpose**: Compute the grid of fixed 256x256 tiles that covers an image. Tiles are the unit of redundancy — each tile independently carries the complete 256-bit payload.

**Constant**: `TILE_SIZE: u32 = 256` — compile-time, never changed.

**Data type**:

```rust
pub struct Grid {
    pub tiles_x: u32,
    pub tiles_y: u32,
    pub total_tiles: u32,
}
```

**Functions**:

`compute_grid(width: u32, height: u32) -> Option<Grid>`

```rust
let tiles_x = width / TILE_SIZE;    // integer division
let tiles_y = height / TILE_SIZE;   // integer division
if tiles_x < 1 || tiles_y < 1 { return None; }  // minimum 256x256
```

Remainder pixels at the right and bottom edges are unwatermarked. For example, a 1920x1080 image has a 7x4 grid (28 tiles) with 128px unused on the right and 56px unused on the bottom.

`extract_tile_at(image: &DynamicImage, (x, y): (u32, u32)) -> Option<DynamicImage>`

Returns a 256x256 crop at pixel position $(x, y)$, or `None` if the tile would extend beyond image boundaries.

`extract_tile_y_channel(image: &YCbCrImage, x: u32, y: u32) -> Vec<f64>`

Extracts a 256x256 block from the Y channel buffer. Length of output: $256 \times 256 = 65{,}536$.

`write_tile_y_channel(image: &mut YCbCrImage, x: u32, y: u32, tile: &[f64])`

Writes a modified 256x256 tile back into the Y channel buffer at the given position.

**Unit tests**:
- Grid math: 1024x1024 -> 4x4 = 16 tiles. 1920x1080 -> 7x4 = 28 tiles. 256x256 -> 1x1 = 1 tile. 200x200 -> None.
- Tile extraction round-trip: extract a tile, write it back, verify the image is unchanged.

---

### 1.8 Spreading Sequence (`spreading.rs`)

**Purpose**: Derive the per-image, per-device spreading seed and the per-tile coefficient selection used in per-tile DCT embedding (Layer 3 signal).

**Functions**:

`compute_spreading_seed(k_device_secret: &[u8; 32], phash: &PHash256) -> [u8; 32]`

$$\text{spreading\_seed} = \text{HMAC-SHA256}(K_{device\_secret},\ \text{pHash\_original})$$

This is the bridge between the key hierarchy and the physical watermark location. It is unique per image (pHash changes) and unique per device ($K_{device\_secret}$ differs). It is deterministic — same key + same image always produces the same seed.

`generate_payload(k_device_secret: &[u8; 32], phash: &PHash256) -> [u8; 32]`

$$\text{payload} = \text{HMAC-SHA256}(K_{device\_secret},\ \text{"wm-payload-v1"} \| \text{pHash\_original})$$

The same 256-bit payload is embedded in every tile. This means a single surviving tile (after cropping) carries the complete payload.

`chacha20_select_coefficients(seed: &[u8; 32], n: usize, band_lo: usize, band_hi: usize) -> Vec<(u32, u32, usize)>`

For a given per-tile-per-bit seed:
1. Initialize ChaCha20 PRNG with the seed as key and a zero nonce.
2. The candidate pool is all coefficients at zig-zag indices $[5, 13]$ across all $32 \times 32 = 1{,}024$ blocks in the tile. That is $9 \times 1{,}024 = 9{,}216$ candidates.
3. Draw $n = 20$ random indices from $[0, 9216)$. Map each to `(block_row, block_col, coeff_zigzag_pos)`.

The per-tile-per-bit seed is computed as:

```rust
let seed_tb = hmac_sha256(
    &spreading_seed,
    &[tile_idx.to_le_bytes(), bit_idx.to_le_bytes()].concat()
);
```

Total coefficients modified per tile: $256 \text{ bits} \times 20 = 5{,}120$ (approximately 55% of the 9,216 candidates).

**Unit tests**:
- Determinism: same seed must produce same coefficient indices.
- Distribution: coefficient indices must span many different blocks (not cluster in a few).
- No duplicates within a single bit's 20 selections.

---

### 1.9 Block DCT (`dct.rs`)

**Purpose**: 8x8 and 32x32 DCT/IDCT operations. The 8x8 DCT is used for per-tile coefficient embedding. The 32x32 DCT is used for pHash computation.

**Functions**:

`dct_8x8(block: &[[f64; 8]; 8]) -> [[f64; 8]; 8]`
`idct_8x8(dct_block: &[[f64; 8]; 8]) -> [[f64; 8]; 8]`
`dct_2d_32x32(pixels: &[[f64; 32]; 32]) -> [[f64; 32]; 32]`
`extract_8x8_block(tile: &[f64], block_row: u32, block_col: u32) -> [[f64; 8]; 8]`
`write_8x8_block(tile: &mut [f64], block_row: u32, block_col: u32, block: &[[f64; 8]; 8])`
`zigzag_to_rowcol(zigzag_idx: usize) -> (usize, usize)`

The zig-zag mapping converts a 1D index (0..63) to a 2D position in the 8x8 block. Band [5, 13] corresponds to the mid-frequency range — below this is too perceptually sensitive, above it is too easily destroyed by compression.

**Unit tests**:
- Round-trip: `idct_8x8(dct_8x8(block))` must reproduce the input to within $10^{-9}$.
- Known value: DCT of a constant 8x8 block should have all energy in the DC coefficient.
- Zig-zag: indices 0 -> (0,0), 1 -> (0,1), 2 -> (1,0), etc.

---

## Phase 2: Cryptographic Key Management (`wm-keys`)

This crate handles the entire key hierarchy. It has no dependency on `wm-core`. The key hierarchy is:

```
K_master_secret  ──HKDF──>  K_device_secret  ──HMAC──>  spreading_seed (per image)
      |                          |
 (Ed25519)                  (Ed25519)
      |                          |
K_master_pub                K_device_pub
```

$K_{master\_secret}$ lives exclusively on the key derivation server. $K_{master\_pub}$ is baked into every verifier binary as a compile-time constant. They are a single Ed25519 keypair that is never rotated, never versioned — permanent for all time.

### 2.1 Master Key Pair (`master.rs`)

**Types**:

```rust
pub struct MasterPrivateKey(pub [u8; 32]);   // Ed25519 seed
pub struct MasterPublicKey(pub [u8; 32]);    // Ed25519 public key
```

`generate_master_keypair() -> (MasterPrivateKey, MasterPublicKey)`

Generate a single keypair. This function is called exactly once in the system's entire lifetime. The private key goes into an HSM. The public key is written to `K_master_pub.const` at the workspace root and included in the verifier binary via `include_bytes!`.

### 2.2 Device Key Derivation (`device.rs`)

**Types**:

```rust
pub struct DevicePrivateKey(pub [u8; 32]);   // Ed25519 seed
pub struct DevicePublicKey(pub [u8; 32]);
```

**Device Registration Protocol** (executed on the key derivation server when a new device is provisioned):

1. Device sends `device_id` (unique byte sequence, e.g. UUID) and `org_name` (e.g. "Google").
2. Server generates a cryptographically random 32-byte `nonce`.
3. Server derives the device's Ed25519 seed:
   ```
   salt = device_id || nonce
   info = b"wm-device-key-v1"
   K_device_secret = HKDF-SHA256(ikm: K_master_secret, salt: salt, info: info, output_len: 32)
   ```
4. Server computes `K_device_pub = ed25519_public_key_from_seed(K_device_secret)`.
5. Server constructs and signs a certificate (see 2.3).
6. Server sends to device: `K_device_secret`, `K_device_pub`, and the `AuthorityCertificate`.
7. Server stores only `(device_id, nonce)` — it can re-derive `K_device_secret` at any time from $K_{master\_secret}$ + these two values. This is what enables Layer 4 authority extraction.

**Functions**:

`derive_device_key(k_master: &MasterPrivateKey, device_id: &[u8], nonce: &[u8; 32]) -> DevicePrivateKey`
`derive_device_pub(k_device: &DevicePrivateKey) -> DevicePublicKey`

### 2.3 Certificates (`certificates.rs`)

**The `AuthorityCertificate` struct** binds a device's public key to an organization, signed by the master key. It is the anti-framing mechanism — the ledger rejects any entry not accompanied by a valid certificate.

```rust
pub struct AuthorityCertificate {
    pub device_pub: [u8; 32],       // device's Ed25519 public key
    pub org_name: String,           // "Google", "Apple", "Stability AI", etc.
    pub device_id: Vec<u8>,         // unique device identifier
    pub expiry_ms: u64,             // expiration timestamp (ms since Unix epoch)
    pub nonce: [u8; 32],            // random nonce from registration
    pub signature: [u8; 64],        // Ed25519 signature by K_master_secret
}
```

**Canonical signing bytes** (field order is fixed and must never change):

```
device_pub (32 bytes)
|| len(org_name) as u32 LE (4 bytes) || org_name (variable)
|| len(device_id) as u32 LE (4 bytes) || device_id (variable)
|| expiry_ms as u64 LE (8 bytes)
|| nonce (32 bytes)
```

`generate_device_certificate(k_master: &MasterPrivateKey, device_pub: &DevicePublicKey, org_name: &str, device_id: &[u8], expiry_ms: u64, nonce: &[u8; 32]) -> AuthorityCertificate`

Constructs the signing bytes, signs with `K_master_secret`, returns the certificate.

`verify_device_certificate(cert: &AuthorityCertificate, k_master_pub: &MasterPublicKey, current_time_ms: u64) -> bool`

Returns true only if the signature is valid against `K_master_pub` AND `current_time_ms <= expiry_ms`.

### 2.4 Signing Helpers (`signing.rs`)

`ed25519_sign(key: &[u8; 32], message: &[u8]) -> [u8; 64]`
`ed25519_verify(pub_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool`
`hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32]`
`hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], output_len: usize) -> Vec<u8>`

Use `ed25519-dalek` for Ed25519, `hmac` + `sha2` for HMAC, `hkdf` for HKDF.

**Unit tests**:
- Certificate: generate, verify -> true. Modify any byte of the payload -> verify returns false. Change the public key -> returns false. Set expiry in the past -> returns false.
- HKDF determinism: same inputs must produce same output.
- Ed25519 round-trip: sign a message, verify with correct key -> true, verify with wrong key -> false.
- Key derivation chain: derive device key, derive its public key, generate certificate, verify certificate. This exercises the full chain.

---

## Phase 3: Layer 1 Detection (`wm-detect`)

This crate implements the public, offline, millisecond-speed watermark presence test. It requires only `K_master_pub` and the suspect image. No ledger access, no private keys.

The detection is rotation-invariant (radial profile integrates over all angles) and translation-invariant (DFT magnitude is unaffected by spatial shifts).

### 3.1 Coarse Visual Hash (`coarse_hash.rs`)

`compute_coarse_hash(image: &DynamicImage) -> u64`

1. Convert to grayscale.
2. Resize to $8 \times 8$ using **nearest-neighbor** (not bilinear — this is intentionally different from pHash).
3. Compute mean of 64 pixels.
4. Each pixel above the mean is a `1` bit, below is `0`. Pack into a `u64`, MSB-first.

This hash is used to derive the per-image QIM offset (during embedding) and the reference vectors (during detection). It does NOT need rotation invariance — it is a deterministic seed so that embedder and verifier derive the same values for the same image. If the image is rotated, the coarse hash changes and the reference vectors will not match, but that is acceptable: Layer 1 is a quick screen, not the authoritative layer. Layer 2 with rotation mode handles rotated images.

### 3.2 Reference Vectors and Projection (`projection.rs`)

`generate_reference_vectors(k_master_pub: &[u8; 32], coarse_hash: u64, m: usize, band_len: usize) -> Vec<Vec<f64>>`

For each vector $j = 0 \ldots M-1$:
1. Compute seed: `hmac_sha256(k_master_pub, &[coarse_hash.to_le_bytes(), (j as u32).to_le_bytes()].concat())`
2. Initialize ChaCha20 PRNG with this seed.
3. For each of `band_len` entries, draw a random float in $[0, 1)$. If $< 0.5$, the entry is $-1.0$; otherwise $+1.0$.

`compute_projections(radial_profile: &RadialProfile, ref_vectors: &[Vec<f64>], band_range: (usize, usize)) -> Vec<f64>`

$$C_j = \sum_{i=0}^{L-1} A'(f_{low} + i) \cdot r_j(i)$$

`verify_projections_sign_test(correlations: &[f64]) -> (bool, f64)`

Count $N_{pos}$ = number of positive correlations. Under null hypothesis (no watermark), $N_{pos} \sim B(M, 0.5)$. Compute upper-tail p-value:

$$p = \sum_{k=N_{pos}}^{M} \binom{M}{k} (0.5)^M$$

Detection threshold: $p < 10^{-6}$.

`binomial_upper_tail(n: usize, k: usize, p: f64) -> f64`

**The full Layer 1 verification flow**:

```
verify_layer1(image, k_master_pub):
    1. coarse_hash = compute_coarse_hash(image)
    2. ref_vectors = generate_reference_vectors(k_master_pub, coarse_hash, M=100, band_len)
    3. ycbcr = rgb_to_ycbcr(image)
    4. dft = compute_2d_dft(ycbcr)
    5. polar = dft_to_polar(dft)
    6. radial_profile = compute_radial_profile(polar)
    7. correlations = compute_projections(radial_profile, ref_vectors, (f_low, f_high))
    8. (detected, p_value) = verify_projections_sign_test(correlations)
    9. return Layer1Result { detected, p_value }
```

**Unit tests**:
- Feed 80% positive correlations -> sign test must detect (p << $10^{-6}$).
- Feed 50% positive correlations -> sign test must not detect.
- Reference vectors must be deterministic: same key + same coarse hash -> same vectors.

---

## Phase 4: Ledger System (`wm-ledger`)

### 4.1 Ledger Entry (`entry.rs`)

```rust
pub struct LedgerEntry {
    pub phash_original: PHash256,        // pre-watermark
    pub phash_watermarked: PHash256,     // post-watermark
    pub tile_phashes: Vec<PHash256>,     // per-tile, post-watermark
    pub tiles_x: u16,
    pub tiles_y: u16,
    pub original_width: u32,
    pub original_height: u32,
    pub timestamp_ms: u64,
    pub device_pub_key: [u8; 32],
    pub org_name: String,
    pub device_signature: [u8; 64],      // excluded from signing bytes
    pub authority_cert: AuthorityCertificate,
}
```

`to_signing_bytes(&self) -> Vec<u8>`

Produces the canonical byte sequence for signing. All fields EXCEPT `device_signature` and `authority_cert` are included (the cert has its own independent signature). Field order is fixed. All integers are little-endian. Variable-length fields are u32 length-prefixed.

```
phash_original (32)
|| phash_watermarked (32)
|| len(tile_phashes) as u32 LE (4) || tile_phashes[0..N] (32 each)
|| tiles_x as u16 LE (2) || tiles_y as u16 LE (2)
|| original_width as u32 LE (4) || original_height as u32 LE (4)
|| timestamp_ms as u64 LE (8)
|| device_pub_key (32)
|| len(org_name) as u32 LE (4) || org_name (variable)
```

**Ledger write-time verification** (`verify_entry_for_acceptance`):

When a ledger node receives a submission, it checks:
1. Certificate signature valid against `K_master_pub` -> device was legitimately provisioned.
2. Certificate not expired.
3. `device_signature` valid against `cert.device_pub` over `entry.to_signing_bytes()` -> entry was created by the claimed device.
4. `entry.device_pub_key == cert.device_pub` -> no key mismatch between entry and certificate.

All four must pass, or the entry is rejected. Rejection reasons: `InvalidCertificateSignature`, `CertificateExpired`, `InvalidDeviceSignature`, `DeviceKeyMismatch`.

### 4.2 Multi-Index Hashing (`mih.rs`)

Near-$O(1)$ search for 256-bit pHashes under Hamming distance $d \le 40$.

**Index construction**: Split each 256-bit hash into $r = 8$ blocks of 32 bits. Maintain 8 hash tables — table $i$ maps a 32-bit block value to a list of entry IDs.

**Query**: Split query into 8 blocks. By pigeonhole, any stored hash within distance $d$ must match on at least one block within distance $k = \lfloor 40/8 \rfloor = 5$. For each of the 8 blocks, generate all 32-bit values within Hamming distance 5 ($\sum_{j=0}^{5}\binom{32}{j} = 242{,}825$ values), look up each in the table, collect candidate IDs. Deduplicate, then verify each candidate with full 256-bit Hamming distance.

**Functions**:

`build_mih_index(entries: &[LedgerEntry]) -> MihIndex`
`mih_query(index: &MihIndex, query: &PHash256, max_distance: u32) -> Vec<usize>`
`hamming_ball_32(value: u32, k: u32) -> Vec<u32>` — recursive bit-flip enumeration

**Unit tests**:
- Insert 10,000 random 256-bit hashes. Query with 38 bit flips. Must achieve 100% recall and sub-millisecond lookup (vs. linear scan baseline).

### 4.3 Merkle Tree (`merkle.rs`)

Append-only binary Merkle tree. Leaves are `SHA256(CBOR-serialized LedgerEntry)`. Internal nodes are `SHA256(left || right)`. Inclusion proofs are a path of $\lceil\log_2(N)\rceil$ sibling hashes from leaf to root.

### 4.4 HTTP Client (`client.rs`)

`submit_entry(entry: &LedgerEntry, client: &LedgerClient) -> Result<MerkleInclusionProof, LedgerError>`
`query_by_tile_hashes(query_hashes: &[PHash256], client: &LedgerClient, limit: usize) -> Result<Vec<LedgerEntry>, LedgerError>`

### 4.5 Serialization (`serialize.rs`)

CBOR and JSON serialization for ledger entries. CBOR for Merkle leaf hashing and wire format. JSON for metadata chunks in images.

---

## Phase 5: CLI Binaries

### 5.1 Embedding Binary (`wm-embed`)

The full embedding flow, step by step:

```
 1. Load image from disk.
 2. Reject if smaller than 256x256.
 3. Load device credentials (K_device_secret, K_device_pub, AuthorityCertificate) from key file.
 4. K_master_pub is a compile-time constant (include_bytes!).
 5. Compute grid: tiles_x = width/256, tiles_y = height/256.
 6. Compute pHash_original = compute_phash256(image).
 7. Derive payload = HMAC(K_device_secret, "wm-payload-v1" || pHash_original).
 8. Derive spreading_seed = HMAC(K_device_secret, pHash_original).
 9. Convert image to YCbCr.

--- GLOBAL RADIAL DFT MODULATION (Layer 1 signal) ---
10. Compute 2D DFT of Y channel.
11. Convert to polar coordinates.
12. Compute radial profile A(f).
13. Compute coarse_hash from the original image (8x8 grayscale, nearest-neighbor).
14. For each frequency bin f in [f_low, f_high]:
      a. Compute bit index: (f - f_low) % 256
      b. Extract corresponding payload bit.
      c. Compute perceptual delta: delta = get_perceptual_delta(f)
      d. Compute per-frequency offset from K_master_pub + coarse_hash.
      e. Apply QIM: A'(f) = qim_embed(A(f), bit, delta, offset)
      f. (Alignment step: if equidistant from both grids, pick the one
          that maximizes correlation with the public reference vector r(f))
15. Reconstruct polar magnitudes: scale by A'(f)/A(f) at each radial bin.
16. Convert back to Cartesian DFT.
17. Inverse DFT -> modified Y channel.

--- PER-TILE DCT EMBEDDING (Layer 3 signal) ---
18. For each tile (tile_idx = 0 .. total_tiles-1):
      a. Compute tile origin: tx = (tile_idx % tiles_x) * 256,
                               ty = (tile_idx / tiles_x) * 256
      b. Extract 256x256 tile from Y channel.
      c. For each payload bit (bit_idx = 0..255):
           i.   Get bit value from payload byte array.
           ii.  Derive per-tile-per-bit seed: seed_tb = HMAC(spreading_seed, tile_idx || bit_idx)
           iii. Select 20 coefficient indices via ChaCha20 from DCT band [5,13].
           iv.  For each of the 20 indices (block_row, block_col, coeff_zigzag):
                  - Extract 8x8 pixel block from tile.
                  - Forward DCT.
                  - QIM-embed the bit into the coefficient at coeff_zigzag.
                    (offset = 0.0 for per-tile DCT embedding)
                  - Inverse DCT.
                  - Write block back to tile.
      d. Write modified tile back to Y channel.

--- POST-WATERMARK OPERATIONS ---
19. Convert YCbCr back to RGB.
20. Compute pHash_watermarked = compute_phash256(watermarked_image).
21. For each tile: compute tile_phashes[i] = compute_phash256(tile_i).
22. Record tile positions as JSON:
      {"tiles_x": N, "tiles_y": M, "tile_size": 256, "positions": [[x0,y0], [x1,y1], ...]}
23. Write metadata JSON into image:
      PNG: tEXt chunk with key "wm_grid_metadata"
      JPEG: COM marker with prefix "wm_grid_metadata:"

--- LEDGER SUBMISSION ---
24. Construct LedgerEntry with all fields. device_signature initially zeroed.
25. Compute signing bytes = entry.to_signing_bytes().
26. Sign: device_signature = ed25519_sign(K_device_secret, signing_bytes).
27. Submit (entry + certificate) to ledger.
28. Ledger node runs verify_entry_for_acceptance (checks cert sig, expiry,
    device sig, key match). Accepts or rejects.
29. On acceptance, ledger returns MerkleInclusionProof.
30. Save watermarked image to disk.
```

### 5.2 Verification Binary (`wm-verify`)

The full verification flow:

```
 1. Load suspect image from disk.
 2. K_master_pub is a compile-time constant.
 3. Connect to ledger.

=== LAYER 1: PHYSICAL PRESENCE DETECTION ===
 4. Compute coarse_hash of suspect image.
 5. Generate M=100 reference vectors from K_master_pub + coarse_hash.
 6. Compute radial DFT profile of the suspect image.
 7. Compute M projection correlations.
 8. Run binomial sign test.
 9. Report: "Layer 1: DETECTED (p=X.XXe-YY)" or "NOT DETECTED".

=== LAYER 2: LEDGER AUTHENTICATION ===

--- Stage 0: Metadata fast-path ---
10. Check image metadata for "wm_grid_metadata" chunk.
11. If present and valid JSON with tile positions:
      a. Extract tiles at the exact coordinates from metadata.
      b. Compute pHash of each extracted tile.
      c. Query ledger for matches via MIH.
      d. If match found:
           i.  Verify cert.signature against K_master_pub.
           ii. Verify device_signature against cert.device_pub.
           iii. If both pass -> AUTHENTICATED. Return result. Done.
      e. If no match or signatures fail -> fall through to Stage 1.
12. If metadata missing or corrupted -> fall through to Stage 1.

--- Stage 1: Default 8px stride search ---
13. Generate 1,024 offset positions: x,y in {0, 8, 16, ..., 248}.
14. For each offset:
      a. Extract 256x256 tile at (x, y).
      b. Compute pHash.
      c. Query ledger via MIH.
      d. On match with valid signatures -> AUTHENTICATED. Return. Done.

--- Stage 2: Rotation fallback (OPT-IN, not default) ---
15. Only if caller has enabled rotation mode AND Stage 1 found nothing.
16. 24 candidate angles: {0, 90, 180, 270, -5, -4.5, ..., -0.5, 0.5, ..., 5.0}.
17. For each angle:
      a. Rotate the suspect image by this angle.
      b. Generate 256 offset positions: x,y in {0, 16, 32, ..., 240}.
      c. For each offset:
           Extract tile, compute pHash, query ledger, check signatures.
      d. On match -> AUTHENTICATED. Return. Done.
18. If nothing found after all stages -> "NO MATCH FOUND".

=== LAYER 3: DEVICE KEY EXTRACTION (optional, requires K_device_secret) ===
19. If a device key file was provided:
      a. Compute approximate pHash of the suspect image.
      b. Derive spreading_seed = HMAC(K_device_secret, pHash_approx).
      c. Derive expected payload = generate_payload(K_device_secret, pHash_approx).
      d. For each tile:
           For each of 256 bits:
             Derive seed_tb, select 20 coefficients, extract DCT values,
             QIM-decode each, majority vote -> decoded bit.
           Compare decoded 256-bit payload against expected payload.
           Report: "Tile X: Y/256 bits match, confidence Z%".

=== LAYER 4: AUTHORITY EXTRACTION (server-side only) ===
20. Server holds K_master_secret.
21. From the ledger entry's certificate, retrieve device_id and nonce.
22. Re-derive K_device_secret = HKDF(K_master_secret, salt=device_id||nonce, info="wm-device-key-v1").
23. Run the exact same extraction as Layer 3 using the re-derived key.
24. This is the last resort for heavily modified images.
```

---

## Phase 6: Integration Testing and Benchmarking

### 6.1 Unit Test Summary

Every module must include a `#[cfg(test)]` block. Minimum required tests per module:

| Module | Tests |
|---|---|
| `color.rs` | Round-trip RGB<->YCbCr, known-value pixel conversion |
| `phash.rs` | Identity, JPEG stability (Hamming < 20 at Q75), different-image distance (> 80) |
| `dft.rs` | Round-trip to $10^{-9}$, Parseval's theorem |
| `polar.rs` | Round-trip magnitude preservation |
| `radial.rs` | Identity reconstruction (A'=A -> no change) |
| `qim.rs` | Recovery for random inputs, noise tolerance at $\pm\Delta/4$ |
| `tiles.rs` | Grid math for multiple image sizes, extraction round-trip |
| `spreading.rs` | Determinism, distribution across blocks |
| `dct.rs` | 8x8 round-trip, constant block, zig-zag mapping |
| `master.rs` | Keypair generation produces valid Ed25519 pair |
| `device.rs` | HKDF determinism, derived key produces valid signatures |
| `certificates.rs` | Full chain: derive key -> generate cert -> verify cert, tamper detection, expiry check |
| `signing.rs` | Ed25519 sign/verify, HMAC determinism |
| `coarse_hash.rs` | Determinism, JPEG stability |
| `projection.rs` | Reference vector determinism, sign test true/false positive |
| `entry.rs` | Serialization determinism, signing bytes canonical order |
| `mih.rs` | 10K insertion, query with 38 flips -> 100% recall |
| `merkle.rs` | Append, inclusion proof verification |

### 6.2 Integration Tests (`tests/integration_tests.rs`)

**Test 1 — Happy path (unmodified image)**:
1. Generate test master keypair.
2. Derive a test device key + certificate.
3. Load a 1024x1024 test image.
4. Run the full embedding pipeline -> watermarked image + mock ledger entry.
5. Layer 1 detection on watermarked image -> must return `detected = true`.
6. Layer 2 verification with metadata fast-path -> must return AUTHENTICATED.
7. Layer 2 verification with metadata stripped -> Stage 1 (8px search) must still find it.
8. Layer 3 extraction -> all 16 tiles must show >= 240/256 bits matching.

**Test 2 — Framing attack prevention**:
1. Take a clean unwatermarked image.
2. Manually construct a LedgerEntry with the image's pHashes.
3. Sign it with a random (non-derived) Ed25519 key and a forged certificate.
4. Attempt to submit -> ledger must reject with `InvalidCertificateSignature`.
5. Query the ledger for the clean image -> must return no match.

**Test 3 — Certificate expiry**:
1. Generate a certificate with `expiry_ms` in the past.
2. Attempt to submit a properly signed entry -> ledger must reject with `CertificateExpired`.

**Test 4 — Metadata fast-path with stripped metadata**:
1. Embed watermark (writes metadata).
2. Strip the `wm_grid_metadata` chunk from the image.
3. Run verification -> Stage 0 must fail (no metadata), Stage 1 (8px search) must succeed.

### 6.3 Robustness Benchmarks (`tests/robustness_benchmarks.rs`)

Run with `cargo test --release --test robustness_benchmarks -- --nocapture`.

**Sweep A — JPEG compression decay**:
- Compress watermarked image at Q = 100, 95, 90, 75, 50, 30, 20, 10.
- For Q >= 50: Layer 1 detection rate >= 99%. Layer 2 ledger query must match.
- For Q < 30: Layer 1 may degrade. Layer 4 (authority extraction) should recover payload from surviving coefficients.

**Sweep B — Crop and translation**:
- Crop by 10%, 25%, 50%. Add translation offsets of 1, 3, 7, 15 pixels.
- Layer 1 must detect (DFT magnitude is translation-invariant).
- Layer 2 (8px stride search) must find the ledger entry.

**Sweep C — Rotation**:
- Rotate by 1, 3, 5, and 90 degrees.
- Layer 1 must detect (radial DFT is rotation-invariant by construction).
- Layer 2 default search (no rotation) will fail for non-cardinal angles. Rotation mode (16px stride + 24 angles) must succeed.

**Sweep D — Combined attacks**:
- JPEG Q50 + 25% crop: both layers must survive.
- JPEG Q20 + 50% crop: marginal — document the degradation.

---

## Open Parameters

These values require empirical calibration through benchmarking. Starting values are provided:

| Parameter | Description | Starting Value |
|---|---|---|
| $\Delta(f)$ | QIM step for global radial DFT | $[8.0, 32.0]$, scaling with $f$ |
| $d$ | Hamming distance threshold for MIH | $\le 40$ bits |
| $M$ | Number of projection vectors (Layer 1) | 100 |
| $f_{low}$, $f_{high}$ | Frequency band for global DFT watermark | TBD empirically (~10 to ~200) |
| DCT $\Delta$ | QIM step for per-tile 8x8 coefficient embedding | TBD, independent of global $\Delta$ |

Calibrate $\Delta(f)$: embed watermarks in 1,000 test images at various schedules, measure PSNR (target >= 42 dB) and detection rate (target >= 99.9%) under JPEG Q50.

Calibrate $d$: compute pHash256 on test images, apply JPEG Q20/Q50/Q75, measure Hamming distance distribution. Set $d$ such that true positive rate >= 99% at Q50 and false positive rate < $10^{-6}$ on random pairs.
