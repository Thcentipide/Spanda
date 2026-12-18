use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use wm_core::RadialProfile;
use wm_keys::hmac_sha256;

/// Default number of pseudorandom projection reference vectors for Layer 1 detection.
/// Calibrated in Phase 6 with matched-filter consensus allocation (`31/32` Q50 survival at `p < 1e-6`, `0/32` false positives).
pub const DEFAULT_NUM_PROJECTIONS: usize = 200;

/// Maximum upper-tail p-value threshold required to report a Layer 1 detection.
pub const DETECTION_P_THRESHOLD: f64 = 1e-6;

/// Computes the size-normalized mid-frequency radial band `(f_low, f_high)` (inclusive)
/// for a radial DFT profile of length `radial_bins`.
///
/// Uses `f_low = max(24, 12% * radial_bins)` and `f_high = min(radial_bins - 5, max(f_low + 85, 44% * radial_bins))`
/// to avoid dominant low-frequency image energy while keeping the band resilient to JPEG Q50.
pub fn default_frequency_band(radial_bins: usize) -> (usize, usize) {
    if radial_bins < 16 {
        return (0, radial_bins.saturating_sub(1));
    }
    let f_low = (radial_bins * 12 / 100).max(24).min(radial_bins.saturating_sub(6));
    let max_hi = radial_bins.saturating_sub(5);
    let f_high = (radial_bins * 44 / 100).max(f_low + 85).min(max_hi);
    if f_low > f_high {
        (0, radial_bins.saturating_sub(1))
    } else {
        (f_low, f_high)
    }
}

/// Generates `m` pseudorandom ±1 reference vectors of length `band_len` from
/// `k_master_pub` and `coarse_hash` via HMAC-SHA256 seeded ChaCha20.
pub fn generate_reference_vectors(
    k_master_pub: &[u8; 32],
    coarse_hash: u64,
    m: usize,
    band_len: usize,
) -> Vec<Vec<f64>> {
    let mut vectors = Vec::with_capacity(m);

    for j in 0..m {
        let mut msg = Vec::with_capacity(8 + 4);
        msg.extend_from_slice(&coarse_hash.to_le_bytes());
        msg.extend_from_slice(&(j as u32).to_le_bytes());
        let seed = hmac_sha256(k_master_pub, &msg);

        let mut rng = ChaCha20Rng::from_seed(seed);
        let mut vec = Vec::with_capacity(band_len);
        for _ in 0..band_len {
            let rand_val: f64 = rng.gen();
            vec.push(if rand_val < 0.5 { -1.0 } else { 1.0 });
        }
        vectors.push(vec);
    }

    vectors
}

/// Computes projection correlations between the locally detrended relative radial energy
/// profile inside `band_range` `(f_low, f_high)` (inclusive) and each reference vector.
///
/// Local detrending `(A(f) - local_mean(f)) / (local_mean(f) + 1e-6)` removes the steep
/// natural 1/f spectral slope so random ±1 projections remain zero-mean under the null
/// hypothesis and retain high SNR for embedded radial modulations.
pub fn compute_projections(
    radial_profile: &RadialProfile,
    ref_vectors: &[Vec<f64>],
    band_range: (usize, usize),
) -> Vec<f64> {
    let (f_low, f_high) = band_range;
    let n_bins = radial_profile.values.len();
    if n_bins == 0 || f_low > f_high || f_high >= n_bins {
        return vec![0.0; ref_vectors.len()];
    }

    let len = f_high - f_low + 1;
    let mut residual = Vec::with_capacity(len);
    for f in f_low..=f_high {
        let start = f.saturating_sub(4);
        let end = (f + 4).min(n_bins - 1);
        let mut sum = 0.0;
        let mut cnt = 0usize;
        for k in start..=end {
            if k != f {
                sum += radial_profile.values[k];
                cnt += 1;
            }
        }
        let local_mean = if cnt > 0 {
            sum / cnt as f64
        } else {
            radial_profile.values[f]
        };
        residual.push((radial_profile.values[f] - local_mean) / (local_mean + 1e-6));
    }

    ref_vectors
        .iter()
        .map(|r_j| {
            residual
                .iter()
                .zip(r_j.iter())
                .map(|(&res, &ref_val)| res * ref_val)
                .sum::<f64>()
        })
        .collect()
}

/// Computes the upper-tail probability P(X >= k) for X ~ Binomial(n, p)
/// in log-space to avoid factorial overflow for large `n`.
pub fn binomial_upper_tail(n: usize, k: usize, p: f64) -> f64 {
    if k == 0 {
        return 1.0;
    }
    if k > n {
        return 0.0;
    }
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }

    // Prefix sums of ln(1..=n) so ln(i!) is exact in O(1) per term.
    let mut log_fact = Vec::with_capacity(n + 1);
    log_fact.push(0.0f64);
    for i in 1..=n {
        log_fact.push(log_fact[i - 1] + (i as f64).ln());
    }

    let log_p = p.ln();
    let log_q = (1.0 - p).ln();

    let mut total = 0.0f64;
    for i in k..=n {
        let log_choose = log_fact[n] - log_fact[i] - log_fact[n - i];
        let log_prob = log_choose + (i as f64) * log_p + ((n - i) as f64) * log_q;
        total += log_prob.exp();
    }

    total.clamp(0.0, 1.0)
}

/// Runs a one-sided binomial sign test over projection correlations against B(M, 0.5).
/// Returns `(detected, p_value)` where `detected` is true iff `p_value < 1e-6`.
pub fn verify_projections_sign_test(correlations: &[f64]) -> (bool, f64) {
    let m = correlations.len();
    if m == 0 {
        return (false, 1.0);
    }
    let n_pos = correlations.iter().filter(|&&c| c > 0.0).count();
    let p_value = binomial_upper_tail(m, n_pos, 0.5);
    (p_value < DETECTION_P_THRESHOLD, p_value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reference_vectors_determinism() {
        let k_pub = [42u8; 32];
        let k_other = [99u8; 32];
        let ch = 0x1234_5678_9abc_def0;

        let v1 = generate_reference_vectors(&k_pub, ch, 100, 150);
        let v2 = generate_reference_vectors(&k_pub, ch, 100, 150);
        assert_eq!(v1, v2);
        assert_eq!(v1.len(), 100);
        assert_eq!(v1[0].len(), 150);
        for vec in &v1 {
            for &elem in vec {
                assert!(elem == 1.0 || elem == -1.0);
            }
        }

        let v_diff_key = generate_reference_vectors(&k_other, ch, 100, 150);
        assert_ne!(v1, v_diff_key);

        let v_diff_hash = generate_reference_vectors(&k_pub, ch ^ 1, 100, 150);
        assert_ne!(v1, v_diff_hash);
    }

    #[test]
    fn test_binomial_upper_tail_known_values() {
        // P(X >= 50) for X ~ B(100, 0.5) = 0.53979461869...
        let p50 = binomial_upper_tail(100, 50, 0.5);
        assert!((p50 - 0.5397946187).abs() < 1e-6, "p50 = {}", p50);

        // Threshold crossing around 73 vs 74 for M=100 at 1e-6
        let p73 = binomial_upper_tail(100, 73, 0.5);
        let p74 = binomial_upper_tail(100, 74, 0.5);
        assert!(p73 > 1e-6, "p73 = {}", p73);
        assert!(p74 < 1e-6, "p74 = {}", p74);

        // P(X >= 80) ~ 5.5795e-10
        let p80 = binomial_upper_tail(100, 80, 0.5);
        assert!((p80 - 5.5795e-10).abs() < 1e-12, "p80 = {}", p80);

        assert_eq!(binomial_upper_tail(100, 0, 0.5), 1.0);
        assert_eq!(binomial_upper_tail(100, 101, 0.5), 0.0);
    }

    #[test]
    fn test_sign_test_true_and_false_positive() {
        // 80% positive correlations -> must detect (p << 1e-6)
        let mut mostly_pos = vec![1.0; 80];
        mostly_pos.extend(vec![-1.0; 20]);
        let (detected, p_val) = verify_projections_sign_test(&mostly_pos);
        assert!(detected, "Expected detection for 80/100 positive, p={}", p_val);
        assert!(p_val < 1e-6);

        // 50% positive correlations -> must NOT detect
        let mut balanced = vec![1.0; 50];
        balanced.extend(vec![-1.0; 50]);
        let (detected_50, p_val_50) = verify_projections_sign_test(&balanced);
        assert!(!detected_50, "Unexpected false positive at 50/100, p={}", p_val_50);
        assert!(p_val_50 > 0.4);

        // Empty input guard
        assert_eq!(verify_projections_sign_test(&[]), (false, 1.0));
    }

    #[test]
    fn test_compute_projections_bounds_and_signal() {
        let k_pub = [7u8; 32];
        let ch = 0xfeed_face_cafe_beef;
        let band = default_frequency_band(363);
        let len = band.1 - band.0 + 1;
        let refs = generate_reference_vectors(&k_pub, ch, 100, len);

        // Smooth decaying profile with zero watermark signal
        let mut smooth = vec![0.0; 363];
        for f in 0..363 {
            smooth[f] = 100_000.0 / ((f + 1) as f64).powf(1.2);
        }
        let clean_profile = RadialProfile {
            values: smooth.clone(),
        };
        let clean_corrs = compute_projections(&clean_profile, &refs, band);
        let (clean_det, _) = verify_projections_sign_test(&clean_corrs);
        assert!(!clean_det, "Smooth clean profile falsely triggered detection");

        // Add consensus-aligned modulation to the radial profile
        let mut modulated = smooth;
        for (i, f) in (band.0..=band.1).enumerate() {
            let consensus: f64 = refs.iter().map(|r| r[i]).sum();
            modulated[f] *= 1.0 + 0.03 * consensus;
        }
        let wm_profile = RadialProfile { values: modulated };
        let wm_corrs = compute_projections(&wm_profile, &refs, band);
        let (wm_det, wm_p) = verify_projections_sign_test(&wm_corrs);
        assert!(wm_det, "Modulated profile was not detected (p={})", wm_p);

        // Out-of-bounds band must safely return zeros rather than panic
        let oob = compute_projections(&wm_profile, &refs, (500, 600));
        assert_eq!(oob.len(), 100);
        assert!(oob.iter().all(|&v| v == 0.0));
    }
}
