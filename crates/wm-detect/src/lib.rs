pub mod coarse_hash;
pub mod projection;

pub use coarse_hash::compute_coarse_hash;
pub use projection::{
    binomial_upper_tail, compute_projections, default_frequency_band, generate_reference_vectors,
    verify_projections_sign_test, DEFAULT_NUM_PROJECTIONS, DETECTION_P_THRESHOLD,
};

use image::DynamicImage;
use wm_core::{compute_2d_dft, compute_radial_profile, dft_to_polar, rgb_to_ycbcr};

/// Output of Layer 1 public physical presence detection.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Layer1Result {
    /// True if upper-tail p-value falls strictly below `1e-6`.
    pub detected: bool,
    /// Binomial sign-test upper-tail p-value under H0: B(M, 0.5).
    pub p_value: f64,
}

/// Runs public, offline Layer 1 physical presence detection on a suspect image
/// using only `k_master_pub`.
pub fn verify_layer1(image: &DynamicImage, k_master_pub: &[u8; 32]) -> Layer1Result {
    verify_layer1_with_config(image, k_master_pub, DEFAULT_NUM_PROJECTIONS, None)
}

/// Runs Layer 1 detection with explicit projection count `num_projections` and an
/// optional fixed radial frequency band `(f_low, f_high)`.
pub fn verify_layer1_with_config(
    image: &DynamicImage,
    k_master_pub: &[u8; 32],
    num_projections: usize,
    band_range: Option<(usize, usize)>,
) -> Layer1Result {
    if num_projections == 0 || image.width() < 16 || image.height() < 16 {
        return Layer1Result {
            detected: false,
            p_value: 1.0,
        };
    }

    let coarse_hash = compute_coarse_hash(image);
    let ycbcr = rgb_to_ycbcr(image);
    let dft = compute_2d_dft(&ycbcr);
    let polar = dft_to_polar(&dft);
    let radial_profile = compute_radial_profile(&polar);

    let band = band_range.unwrap_or_else(|| default_frequency_band(radial_profile.values.len()));
    if band.0 > band.1 || band.1 >= radial_profile.values.len() {
        return Layer1Result {
            detected: false,
            p_value: 1.0,
        };
    }

    let band_len = band.1 - band.0 + 1;
    let ref_vectors = generate_reference_vectors(k_master_pub, coarse_hash, num_projections, band_len);
    let correlations = compute_projections(&radial_profile, &ref_vectors, band);
    let (detected, p_value) = verify_projections_sign_test(&correlations);

    Layer1Result { detected, p_value }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Rgb, RgbImage};

    #[test]
    fn test_verify_layer1_rejects_clean_and_tiny_images() {
        let mut rgb = RgbImage::new(256, 256);
        for (x, y, px) in rgb.enumerate_pixels_mut() {
            let v = (((x * 3 + y * 5) % 200) + 20) as u8;
            *px = Rgb([v, v, v]);
        }
        let img = DynamicImage::ImageRgb8(rgb);
        let k_pub = [101u8; 32];
        let res = verify_layer1(&img, &k_pub);
        assert!(!res.detected, "Clean image falsely detected: p={}", res.p_value);

        let tiny = DynamicImage::ImageRgb8(RgbImage::new(8, 8));
        let tiny_res = verify_layer1(&tiny, &k_pub);
        assert!(!tiny_res.detected);
        assert_eq!(tiny_res.p_value, 1.0);
    }
}
