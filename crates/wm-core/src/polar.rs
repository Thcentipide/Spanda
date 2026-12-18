use num_complex::Complex;
use crate::dft::DftImage;

/// Represents the DFT spectrum in Polar Coordinates centered around the DC term.
pub struct PolarDftImage {
    pub width: usize,                 // Original Cartesian image width
    pub height: usize,                // Original Cartesian image height
    pub radial_bins: usize,           // Number of radial bins (Nr)
    pub angular_bins: usize,          // Number of angular bins (Ntheta)
    pub magnitude: Vec<f64>,          // Grid of size radial_bins * angular_bins in row-major order
    pub phase: Vec<f64>,              // Polar phase grid in row-major order
    pub cartesian_data: Vec<Complex<f64>>, // Preserved Cartesian DFT spectrum (for lossless phase preservation)
    pub initial_magnitude: Vec<f64>,  // Snapshot of initial polar magnitudes at conversion time
    pub cb: Vec<f64>,                 // Preserved Cb color channel
    pub cr: Vec<f64>,                 // Preserved Cr color channel
}

impl PolarDftImage {
    /// Creates a minimal `PolarDftImage` for tests or standalone radial manipulation.
    pub fn from_polar(
        width: usize,
        height: usize,
        radial_bins: usize,
        angular_bins: usize,
        magnitude: Vec<f64>,
        phase: Vec<f64>,
    ) -> Self {
        Self {
            width,
            height,
            radial_bins,
            angular_bins,
            initial_magnitude: magnitude.clone(),
            magnitude,
            phase,
            cartesian_data: Vec::new(),
            cb: Vec::new(),
            cr: Vec::new(),
        }
    }
}

/// Bilinearly samples centered Cartesian DFT magnitude at continuous frequency `(x, y)`.
fn sample_dft_magnitude_bilinear(dft: &DftImage, x: f64, y: f64) -> f64 {
    let w = dft.width as i32;
    let h = dft.height as i32;
    let x0 = x.floor() as i32;
    let y0 = y.floor() as i32;
    let x1 = x0 + 1;
    let y1 = y0 + 1;

    let tx = x - x0 as f64;
    let ty = y - y0 as f64;

    let mag_at = |ux: i32, vy: i32| -> f64 {
        let u = ux.rem_euclid(w) as usize;
        let v = vy.rem_euclid(h) as usize;
        dft.data[v * dft.width + u].norm()
    };

    let m00 = mag_at(x0, y0);
    let m10 = mag_at(x1, y0);
    let m01 = mag_at(x0, y1);
    let m11 = mag_at(x1, y1);

    (1.0 - tx) * (1.0 - ty) * m00
        + tx * (1.0 - ty) * m10
        + (1.0 - tx) * ty * m01
        + tx * ty * m11
}

/// Maps a Cartesian DFT representation to Polar coordinates centered around the DC term
/// using bilinear interpolation while preserving the original Cartesian spectrum/phases.
pub fn dft_to_polar(dft: &DftImage) -> PolarDftImage {
    let w = dft.width;
    let h = dft.height;

    let r_max = ((w as f64 / 2.0).powi(2) + (h as f64 / 2.0).powi(2)).sqrt();
    let radial_bins = (r_max.floor() as usize) + 1;
    let angular_bins = 360;

    let size = radial_bins * angular_bins;
    let mut magnitude = vec![0.0; size];
    let mut phase = vec![0.0; size];

    let w_half = w as f64 / 2.0;
    let h_half = h as f64 / 2.0;

    for r_idx in 0..radial_bins {
        let r = if radial_bins > 1 {
            (r_idx as f64) * r_max / ((radial_bins - 1) as f64)
        } else {
            0.0
        };
        for theta_idx in 0..angular_bins {
            let theta = (theta_idx as f64) * 2.0 * std::f64::consts::PI / (angular_bins as f64);

            // Centered coordinates (origin is DC term)
            let x = r * theta.cos();
            let y = r * theta.sin();

            let idx = r_idx * angular_bins + theta_idx;
            if x >= -w_half && x < w_half && y >= -h_half && y < h_half {
                magnitude[idx] = sample_dft_magnitude_bilinear(dft, x, y);

                let u_nearest = x.round() as i32;
                let v_nearest = y.round() as i32;
                let u_f = u_nearest.rem_euclid(w as i32) as usize;
                let v_f = v_nearest.rem_euclid(h as i32) as usize;
                phase[idx] = dft.data[v_f * w + u_f].arg();
            }
        }
    }

    PolarDftImage {
        width: w,
        height: h,
        radial_bins,
        angular_bins,
        initial_magnitude: magnitude.clone(),
        magnitude,
        phase,
        cartesian_data: dft.data.clone(),
        cb: dft.cb.clone(),
        cr: dft.cr.clone(),
    }
}

/// Looks up the radial modification scale factor `new_mag / initial_mag` at `(r_pos, theta_pos)`.
/// Snaps radially to `r_nearest` to avoid blurring alternating radial frequency bin modulations
/// while preserving angular continuity and leaving unmodified frequencies at `1.0`.
fn sample_polar_scale(polar: &PolarDftImage, r_pos: f64, theta_pos: f64) -> f64 {
    let nr = polar.radial_bins;
    let nt = polar.angular_bins;
    if nr == 0 || nt == 0 {
        return 1.0;
    }

    let r_nearest = r_pos.round().clamp(0.0, (nr - 1) as f64) as usize;
    let t_wrapped = theta_pos.rem_euclid(nt as f64);
    let t0 = (t_wrapped.floor() as usize) % nt;
    let t1 = (t0 + 1) % nt;
    let tt = t_wrapped - t0 as f64;

    let ratio_at = |ri: usize, ti: usize| -> f64 {
        let idx = ri * nt + ti;
        let init = polar.initial_magnitude[idx];
        let curr = polar.magnitude[idx];
        if (curr - init).abs() <= 1e-12 {
            1.0
        } else if init > 1e-9 {
            curr / init
        } else {
            1.0
        }
    };

    let s0 = ratio_at(r_nearest, t0);
    let s1 = ratio_at(r_nearest, t1);
    (1.0 - tt) * s0 + tt * s1
}

/// Maps a Polar DFT representation back to Cartesian coordinates centered around the DC term.
/// When original Cartesian DFT data is present, scales each Cartesian coefficient by the
/// polar magnitude ratio while keeping phases and unmodified frequencies exact.
pub fn polar_to_dft(polar: &PolarDftImage) -> DftImage {
    let w = polar.width;
    let h = polar.height;
    let r_max = ((w as f64 / 2.0).powi(2) + (h as f64 / 2.0).powi(2)).sqrt();

    let nr = polar.radial_bins;
    let n_theta = polar.angular_bins;
    let size = w * h;
    let mut data = vec![Complex::default(); size];

    let has_cartesian =
        polar.cartesian_data.len() == size && polar.initial_magnitude.len() == polar.magnitude.len();

    for v in 0..h {
        let y = if v >= h / 2 { (v as f64) - (h as f64) } else { v as f64 };
        for u in 0..w {
            let x = if u >= w / 2 { (u as f64) - (w as f64) } else { u as f64 };

            let r = (x.powi(2) + y.powi(2)).sqrt();
            let mut theta = y.atan2(x);
            if theta < 0.0 {
                theta += 2.0 * std::f64::consts::PI;
            }

            let r_pos = if r_max > 0.0 && nr > 1 {
                r * ((nr - 1) as f64) / r_max
            } else {
                0.0
            };
            let theta_pos = theta * (n_theta as f64) / (2.0 * std::f64::consts::PI);

            if has_cartesian {
                let scale = sample_polar_scale(polar, r_pos, theta_pos);
                data[v * w + u] = polar.cartesian_data[v * w + u] * scale;
            } else {
                let r_nearest = r_pos.round().clamp(0.0, (nr - 1) as f64) as usize;
                let t_nearest =
                    ((theta_pos.round() as i32).rem_euclid(n_theta as i32)) as usize;
                let idx = r_nearest * n_theta + t_nearest;
                data[v * w + u] = Complex::from_polar(polar.magnitude[idx], polar.phase[idx]);
            }
        }
    }

    DftImage {
        width: w,
        height: h,
        data,
        cb: polar.cb.clone(),
        cr: polar.cr.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::color::YCbCrImage;
    use crate::dft::{compute_2d_dft, compute_2d_idft};

    #[test]
    fn test_polar_round_trip() {
        let w = 64;
        let h = 64;
        let size = w * h;

        let mut y = Vec::with_capacity(size);
        for i in 0..size {
            y.push(((i as f64 * 0.25).sin() * 50.0) + 128.0);
        }

        let original_ycbcr = YCbCrImage {
            width: w as u32,
            height: h as u32,
            y,
            cb: vec![128.0; size],
            cr: vec![128.0; size],
        };

        let dft = compute_2d_dft(&original_ycbcr);
        let polar = dft_to_polar(&dft);

        assert_eq!(polar.width, w);
        assert_eq!(polar.height, h);
        assert_eq!(polar.angular_bins, 360);

        let reconstructed_dft = polar_to_dft(&polar);
        for i in 0..size {
            let mag_diff = (dft.data[i].norm() - reconstructed_dft.data[i].norm()).abs();
            assert!(
                mag_diff < 1e-6,
                "DFT magnitude mismatch at index {}: diff={}",
                i,
                mag_diff
            );
        }

        let reconstructed_ycbcr = compute_2d_idft(&reconstructed_dft);
        for i in 0..size {
            let diff = (original_ycbcr.y[i] - reconstructed_ycbcr.y[i]).abs();
            assert!(
                diff < 1e-6,
                "Spatial mismatch at index {}, diff={}",
                i,
                diff
            );
        }
    }

    #[test]
    fn test_polar_phase_preservation_on_radial_scaling() {
        let w = 64;
        let h = 64;
        let size = w * h;
        let y: Vec<f64> = (0..size)
            .map(|i| 128.0 + 40.0 * (i as f64 * 0.13).sin())
            .collect();
        let img = YCbCrImage {
            width: w as u32,
            height: h as u32,
            y,
            cb: vec![128.0; size],
            cr: vec![128.0; size],
        };
        let dft = compute_2d_dft(&img);
        let mut polar = dft_to_polar(&dft);
        let old = crate::radial::compute_radial_profile(&polar);
        let mut new_prof = old.clone();
        for f in 10..20 {
            new_prof.values[f] *= 1.1;
        }
        crate::radial::reconstruct_polar_magnitude(&mut polar, &new_prof, &old);
        let modified_dft = polar_to_dft(&polar);

        // DC component must remain bit-for-bit untouched
        assert!((modified_dft.data[0] - dft.data[0]).norm() < 1e-9);
    }
}
