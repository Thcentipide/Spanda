# Implementation Blueprint & Task List (task.md)

This blueprint outlines the step-by-step task checklist, architectural guide, and testing strategy for implementing the AI Image Watermarking System.

---

## I. Task Checklist

- `[x]` **Phase 1: Core Foundation (`wm-core`)**
  - `[x]` Implement RGB $\leftrightarrow$ YCbCr conversion (`color.rs`)
  - `[x]` Implement 256-bit post-watermarked pHash calculation using 16×16 DCT subblock (`phash.rs`)
  - `[x]` Implement forward/inverse 2D DFT transforms using a fast library (`dft.rs`)
  - `[x]` Implement Cartesian $\leftrightarrow$ Polar coordinate mapping (`polar.rs`)
  - `[x]` Implement radial profile integration and magnitude spectrum reconstruction (`radial.rs`)
  - `[x]` Implement Quantization Index Modulation (QIM) embed/decode functions utilizing `K_master_pub` for offset generation to enable presence detection (`qim.rs`)
  - `[x]` Implement grid calculation logic for fixed 256×256 tiles (`tiles.rs`)
  - `[x]` Implement spreading seed calculation from `K_device_secret` and image `pHash_original` to ensure unique watermarks (`spreading.rs`)
  - `[x]` Unit test all core modules individually
- `[x]` **Phase 2: Cryptographic Key Management (`wm-keys`)**
  - `[x]` Implement HKDF key derivation for `K_device_secret` (`device.rs`)
  - `[x]` Set up Ed25519 keypair handling and signature verification (`signing.rs`)
  - `[x]` Implement certificate serialization and validation (`certificates.rs`)
  - `[x]` Unit test certificates and key relationships
- `[x]` **Phase 3: Radial DFT Statistical Detection (`wm-detect`)**
  - `[x]` Implement $8 \times 8$ grayscale coarse visual hash (`coarse_hash.rs`)
  - `[x]` Implement pseudorandom reference vector generation from `K_master_pub` (`projection.rs`)
  - `[x]` Implement projection correlation calculation and the binomial sign test
  - `[x]` Unit test Layer 1 presence detection
- `[x]` **Phase 4: Ledger Client & MIH Indexing (`wm-ledger`)**
  - `[x]` Define `LedgerEntry` storing both `phash_original` (pre-watermark) and `phash_watermarked`/`tile_phashes` (post-watermark), the device public key/ID (generated to verify signatures while keeping the private key secret), organization name, timestamp (date & time), and original image dimensions, with serialization (JSON/CBOR) and hashing (`entry.rs`, `serialize.rs`, `merkle.rs`)
  - `[x]` Implement Multi-Index Hashing (MIH) search structure indexing post-watermark hashes with 8 tables (`mih.rs`)
  - `[x]` Implement HTTP ledger client (`client.rs`) and local HTTP ledger server binary (`server.rs`, `bin/wm-ledger-server.rs`) for insertion and lookup query, ensuring the query uses the watermarked hash/tile hashes from the suspect image to search the ledger
  - `[x]` Unit test MIH search efficiency (collision/recall rates at $d \le 40$) and HTTP server round-trip/rejection/persistence
- `[x]` **Phase 5: CLI Binaries (`wm-embed` & `wm-verify`)**
  - `[x]` Implement `wm-embed` embedding tool (plus `wm-keygen` provisioning utility and dev `K_master_pub.const`)
  - `[x]` Implement `wm-verify` verification tool (including Layer 3 device extraction and Layer 4 authority helper)
  - `[x]` Integrate metadata-guided fast-path search layer (looks at image metadata to find tile locations and query the ledger/watermark entry), falling back if the entry is missing or the tile location in metadata doesn't exist to the search pattern of 8px usual stride or 16px stride with rotations ("turns") to look for tiles
- `[x]` **Phase 6: Integration Testing & Benchmarking**
  - `[x]` Run end-to-end integration tests (`tests/integration_tests.rs`: 1024×1024 Embed → Detect → Query Ledger → L3/L4, metadata stripping)
  - `[x]` Run robustness benchmark sweeps (`tests/robustness_benchmarks.rs`: JPEG Q100→Q10, crop/translation, rotation, combined attacks)
  - `[x]` Execute security attack simulations (framing, org tampering, key mismatch, invalid signature, expiry, statistical averaging & oracle checks)

---

## II. Architectural & Operational Flow Guide

### Data Pipeline Flow
```
1. Image Load ──► YCbCr Conversion ──► Y Channel Extract
2. Y Channel ──► 2D DFT (Fourier Magnitude) ──► Polar Coordinate Conversion
3. Polar Magnitude ──► Radial Profile Integration A(f)
4. A(f) ──► QIM Embed (aligned with K_master_pub reference vectors) ──► A'(f)
5. A'(f) ──► Polar Magnitude Reconstruct ──► 2D IDFT ──► Watermarked Image
```

### Component Inter-dependencies
* `wm-embed` depends on `wm-core` (for DFT/QIM), `wm-keys` (for signature), and `wm-ledger` (for submission).
* `wm-verify` depends on `wm-core` (for DFT), `wm-detect` (for Level 1 projection), and `wm-ledger` (for lookup).
* `wm-detect` depends on `wm-core` (for radial profiling).

---

## III. Bulletproof Testing Strategy

To ensure correctness and robustness under attacks, we implement a strict testing pyramid.

```
                  ┌───────────────────────┐
                  │  Robustness Sweeps    │ <-- JPEG, crop, rotate
                  └───────────────────────┘
                  │  Integration Tests    │ <-- End-to-end embed/verify
                  └───────────────────────┘
                  │      Unit Tests       │ <-- Math correctness (DFT, QIM)
                  └───────────────────────┘
```

### 1. Unit Tests (Crate-Level)

Each module must include a `#[cfg(test)]` block.

#### A. `wm-core::qim`
* **Test Case**: Quantization recovery.
  * *Verification*: Verify `qim_decode_single(qim_embed(x, bit, delta, offset), delta, offset) == bit` for random values of $x \in [-1000.0, 1000.0]$, $\text{bit} \in \{0, 1\}$, and random offsets.
* **Test Case**: Noise threshold boundaries.
  * *Verification*: Assert that decoded bit is unchanged when noise $n \in (-\Delta/4, \Delta/4)$ is added to the quantized value.

#### B. `wm-core::dft`
* **Test Case**: Lossless DFT/IDFT round-trip.
  * *Verification*: Perform DFT followed by IDFT on random image matrices. Check that the output matches the input to within floating-point precision ($10^{-9}$).

#### C. `wm-keys`
* **Test Case**: Certificate Validation.
  * *Verification*: Generate a valid certificate. Verify that signature verification returns `true` under the correct public key and `false` under a mismatched key or modified certificate payload.

#### D. `wm-detect`
* **Test Case**: Sign Test Math.
  * *Verification*: Feed a set of correlations with $80\%$ positive entries into the sign test. Verify that it correctly flags a match. Feed $50\%$ positive correlations and verify it rejects.

#### E. `wm-ledger::mih`
* **Test Case**: MIH Correctness.
  * *Verification*: Insert $10,000$ random 256-bit hashes. Retrieve matches for a query with $38$ random bit flips. Ensure $100\%$ recall (all correct matches returned) and near $O(1)$ computation time compared to a linear scan.

---

### 2. Integration Tests (End-to-End)

Located in `tests/integration_tests.rs`.

#### Test Case 1: The Happy Path (Unmodified Image)
1. Generate test Ed25519 master keys and device keys.
2. Load a test image (e.g., $1024 \times 1024$ grayscale grid).
3. Run the embedding pipeline $\to$ outputs `watermarked.png` and logs entry to a mock ledger.
4. Run Layer 1 detection on `watermarked.png` $\to$ must return `true`.
5. Run Layer 2 verification (ledger query + signature check) $\to$ must match and authenticate successfully.

#### Test Case 2: Framing Attack Prevention
1. Take a clean, unwatermarked image.
2. Attempt to manually construct a `LedgerEntry` containing the pHashes of the unwatermarked image.
3. Try to submit the entry to the ledger using:
   - An invalid/forged signature.
   - A certificate with a forged organization name.
4. The ledger's signature validation must reject the write.
5. Querying the ledger for the clean image must return `CANNOT VERIFY`.

---

### 3. Parameter Sweep & Robustness Benchmarking

To prove that the watermark cannot be removed without visually destroying the image, we run automated benchmarking scripts:

```bash
cargo test --release --test robustness_benchmarks -- --nocapture
```

#### Sweep Case A: JPEG Compression Decay
* **Procedure**: Compress a watermarked image at JPEG quality levels from $100$ down to $10$.
* **Assertion**: 
  - For $Q \ge 50$, Layer 1 detection rate must remain $\ge 99\%$, and Layer 2 ledger query must match.
  - For $Q < 30$ (where image shows heavy block compression artifacts), Layer 1 can degrade, but Layer 4 (authority extraction) must successfully recover the payload from surviving coefficient remnants.

#### Sweep Case B: Crop/Translation Grid Recovery
* **Procedure**: Crop the image by $10\%, 25\%$, and $50\%$. Add translation offsets of $1, 3, 7,$ and $15$ pixels.
* **Assertion**: 
  - Layer 1 (radial DFT) must detect presence immediately (since DFT magnitude is translation-invariant).
  - Layer 2 search (using the 8px default stride search) must locate the ledger entry and verify the signature.

#### Sweep Case C: Rotation Robustness
* **Procedure**: Rotate the image by $1^\circ, 3^\circ, 5^\circ$, and $90^\circ$.
* **Assertion**:
  - Layer 1 must detect presence immediately (due to radial DFT integration).
  - Layer 2 default search will fail, but the fallback **Rotation Mode** (16px stride + 24 angle sweep) must successfully match the ledger entry.
