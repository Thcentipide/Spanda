use image::{imageops::FilterType, DynamicImage};

/// Computes the 64-bit coarse visual hash used as a deterministic public-key seed
/// for Layer 1 reference vector generation and per-frequency QIM offsets.
///
/// Converts the image to luminance grayscale, reduces it to an 8x8 cell grid
/// via block averaging (or bilinear resize when dimensions are below 8px), and
/// thresholds each cell against the 64-cell mean (MSB-first `u64`).
pub fn compute_coarse_hash(image: &DynamicImage) -> u64 {
    let gray = image.to_luma8();
    let (w, h) = (gray.width(), gray.height());

    let mut cells = [0.0f64; 64];
    if w < 8 || h < 8 {
        let small = image::imageops::resize(&gray, 8, 8, FilterType::Triangle);
        for y in 0..8 {
            for x in 0..8 {
                cells[(y * 8 + x) as usize] = small.get_pixel(x, y)[0] as f64;
            }
        }
    } else {
        for by in 0..8 {
            let y0 = by * h / 8;
            let y1 = ((by + 1) * h / 8).max(y0 + 1);
            for bx in 0..8 {
                let x0 = bx * w / 8;
                let x1 = ((bx + 1) * w / 8).max(x0 + 1);
                let mut sum = 0.0;
                let mut cnt = 0usize;
                for y in y0..y1 {
                    for x in x0..x1 {
                        sum += gray.get_pixel(x, y)[0] as f64;
                        cnt += 1;
                    }
                }
                cells[(by * 8 + bx) as usize] = sum / cnt as f64;
            }
        }
    }

    let mean = cells.iter().sum::<f64>() / 64.0;
    let mut hash = 0u64;
    for (i, &val) in cells.iter().enumerate() {
        if val > mean {
            hash |= 1u64 << (63 - i);
        }
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageFormat, Rgb, RgbImage};
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    fn make_textured_image(w: u32, h: u32, seed: u64) -> DynamicImage {
        let mut img = RgbImage::new(w, h);
        let mut rng = ChaCha20Rng::seed_from_u64(seed + 42);
        let phase = seed as f64 * 0.9;
        for (x, y, px) in img.enumerate_pixels_mut() {
            let xf = x as f64 / w as f64;
            let yf = y as f64 / h as f64;
            let noise: f64 = rng.gen_range(-6.0..6.0);
            let v = (128.0
                + 45.0 * (xf * 6.283 * 2.3 + phase).sin() * (yf * 6.283 * 1.7 + phase).cos()
                + 30.0 * ((xf + yf) * 6.283 * 4.5 + phase).sin()
                + noise)
                .clamp(0.0, 255.0) as u8;
            *px = Rgb([v, v.saturating_add(10), v.saturating_sub(10)]);
        }
        DynamicImage::ImageRgb8(img)
    }

    #[test]
    fn test_coarse_hash_determinism() {
        let img = make_textured_image(256, 256, 1);
        let h1 = compute_coarse_hash(&img);
        let h2 = compute_coarse_hash(&img);
        assert_eq!(h1, h2);
        assert_ne!(h1, 0);
    }

    #[test]
    fn test_coarse_hash_jpeg_stability() {
        let img = make_textured_image(512, 512, 7);
        let h_orig = compute_coarse_hash(&img);

        for quality in [75u8, 50u8] {
            let mut jpeg_bytes = Vec::new();
            let mut encoder =
                image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg_bytes, quality);
            encoder.encode_image(&img).unwrap();
            let compressed =
                image::load_from_memory_with_format(&jpeg_bytes, ImageFormat::Jpeg).unwrap();
            let h_jpeg = compute_coarse_hash(&compressed);
            assert_eq!(
                h_orig, h_jpeg,
                "Coarse hash changed under JPEG Q{} (hamming dist={})",
                quality,
                (h_orig ^ h_jpeg).count_ones()
            );
        }
    }

    #[test]
    fn test_coarse_hash_distinct_images() {
        let img1 = make_textured_image(256, 256, 1);
        let img2 = make_textured_image(256, 256, 5);
        let h1 = compute_coarse_hash(&img1);
        let h2 = compute_coarse_hash(&img2);
        assert!(
            (h1 ^ h2).count_ones() >= 10,
            "Distinct images yielded overly close coarse hashes: dist={}",
            (h1 ^ h2).count_ones()
        );
    }
}
