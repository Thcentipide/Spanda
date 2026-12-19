use crate::color::YCbCrImage;
use image::DynamicImage;
use serde::{Serialize, Deserialize};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

pub const TILE_SIZE: u32 = 256;

/// Maximum JSON byte length accepted when parsing `wm_grid_metadata` from an untrusted image.
pub const MAX_METADATA_JSON_BYTES: usize = 64 * 1024;

/// Maximum number of tile coordinates accepted when parsing `wm_grid_metadata` from an untrusted image.
pub const MAX_METADATA_POSITIONS: usize = 4096;

/// Represents the tile grid configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grid {
    /// Number of tiles horizontally.
    pub tiles_x: u32,
    /// Number of tiles vertically.
    pub tiles_y: u32,
    /// Total number of tiles in the grid.
    pub total_tiles: u32,
}

/// Helper struct for image metadata storage and extraction.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct GridMetadata {
    pub tiles_x: u32,
    pub tiles_y: u32,
    pub tile_size: u32,
    pub positions: Vec<[u32; 2]>,
}

/// Computes the tile grid dimensions for an image.
/// The image must be at least 256x256 pixels.
pub fn compute_grid(width: u32, height: u32) -> Option<Grid> {
    if width < TILE_SIZE || height < TILE_SIZE {
        return None;
    }
    let tiles_x = width / TILE_SIZE;
    let tiles_y = height / TILE_SIZE;
    Some(Grid {
        tiles_x,
        tiles_y,
        total_tiles: tiles_x * tiles_y,
    })
}

/// Extracts a 256x256 pixel sub-image (tile) from a DynamicImage at the specified position.
pub fn extract_tile_at(image: &DynamicImage, pos: (u32, u32)) -> Option<DynamicImage> {
    let (x, y) = pos;
    if x + TILE_SIZE <= image.width() && y + TILE_SIZE <= image.height() {
        Some(image.crop_imm(x, y, TILE_SIZE, TILE_SIZE))
    } else {
        None
    }
}

/// Extracts a tile's Y (luminance) channel values from a YCbCrImage at the given pixel coordinates.
/// Returns a flat vector of size 256 * 256 = 65,536 in row-major order.
pub fn extract_tile_y_channel(image: &YCbCrImage, x: u32, y: u32) -> Vec<f64> {
    let mut tile = vec![0.0; (TILE_SIZE * TILE_SIZE) as usize];
    for dy in 0..TILE_SIZE {
        let y_coord = y + dy;
        let row_offset = (y_coord * image.width) as usize;
        let tile_offset = (dy * TILE_SIZE) as usize;
        for dx in 0..TILE_SIZE {
            let x_coord = x + dx;
            tile[tile_offset + dx as usize] = image.y[row_offset + x_coord as usize];
        }
    }
    tile
}

/// Writes a modified tile's Y channel values back into the source YCbCrImage buffer.
pub fn write_tile_y_channel(image: &mut YCbCrImage, x: u32, y: u32, tile: &[f64]) {
    for dy in 0..TILE_SIZE {
        let y_coord = y + dy;
        let row_offset = (y_coord * image.width) as usize;
        let tile_offset = (dy * TILE_SIZE) as usize;
        for dx in 0..TILE_SIZE {
            let x_coord = x + dx;
            image.y[row_offset + x_coord as usize] = tile[tile_offset + dx as usize];
        }
    }
}

/// Computes standard IEEE 802.3 CRC-32 checksum (polynomial 0xEDB88320).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFFFFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB88320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const PNG_META_PREFIX: &[u8] = b"wm_grid_metadata\0";
const JPEG_META_PREFIX: &[u8] = b"wm_grid_metadata:";

/// Embeds `grid_meta` into raw PNG (`tEXt` chunk) or JPEG (`COM` marker) image bytes.
pub fn embed_grid_metadata_in_bytes(
    bytes: &[u8],
    grid_meta: &GridMetadata,
) -> Result<Vec<u8>, std::io::Error> {
    if bytes.len() >= 8 && bytes[0..8] == PNG_SIG {
        embed_grid_metadata_png_bytes(bytes, grid_meta)
    } else if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        embed_grid_metadata_jpeg_bytes(bytes, grid_meta)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Target image is neither a valid PNG nor a valid JPEG",
        ))
    }
}

/// Extracts `GridMetadata` from raw PNG (`tEXt` chunk) or JPEG (`COM` marker) image bytes.
pub fn extract_grid_metadata_from_bytes(bytes: &[u8]) -> Option<GridMetadata> {
    if bytes.len() >= 8 && bytes[0..8] == PNG_SIG {
        extract_grid_metadata_png_bytes(bytes)
    } else if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        extract_grid_metadata_jpeg_bytes(bytes)
    } else {
        None
    }
}

fn embed_grid_metadata_png_bytes(
    bytes: &[u8],
    grid_meta: &GridMetadata,
) -> Result<Vec<u8>, std::io::Error> {
    if bytes.len() < 8 || bytes[0..8] != PNG_SIG {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Target file is not a valid PNG image",
        ));
    }

    let json_str = serde_json::to_string(grid_meta)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

    let mut chunk_data = Vec::with_capacity(PNG_META_PREFIX.len() + json_str.len());
    chunk_data.extend_from_slice(PNG_META_PREFIX);
    chunk_data.extend_from_slice(json_str.as_bytes());

    let chunk_len = chunk_data.len() as u32;
    let chunk_type = b"tEXt";

    let mut crc_payload = Vec::with_capacity(4 + chunk_data.len());
    crc_payload.extend_from_slice(chunk_type);
    crc_payload.extend_from_slice(&chunk_data);
    let crc_val = crc32(&crc_payload);

    let mut new_bytes = Vec::with_capacity(bytes.len() + 12 + chunk_data.len());
    new_bytes.extend_from_slice(&bytes[0..8]);

    let mut cursor = 8;
    let mut ihdr_written = false;

    while cursor + 8 <= bytes.len() {
        let len = u32::from_be_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]) as usize;
        let chunk_t = &bytes[cursor + 4..cursor + 8];
        let total_chunk_len = match 12usize.checked_add(len) {
            Some(n) => n,
            None => break,
        };

        if cursor.checked_add(total_chunk_len).map_or(true, |end| end > bytes.len()) {
            break;
        }

        // Skip any existing wm_grid_metadata tEXt chunk so updates don't duplicate it.
        let is_old_meta = chunk_t == b"tEXt"
            && bytes[cursor + 8..cursor + 8 + len].starts_with(PNG_META_PREFIX);

        if !is_old_meta {
            new_bytes.extend_from_slice(&bytes[cursor..cursor + total_chunk_len]);
        }

        if chunk_t == b"IHDR" && !ihdr_written {
            new_bytes.extend_from_slice(&chunk_len.to_be_bytes());
            new_bytes.extend_from_slice(chunk_type);
            new_bytes.extend_from_slice(&chunk_data);
            new_bytes.extend_from_slice(&crc_val.to_be_bytes());
            ihdr_written = true;
        }

        cursor += total_chunk_len;
    }

    Ok(new_bytes)
}

fn parse_grid_metadata(json_bytes: &[u8]) -> Option<GridMetadata> {
    if json_bytes.len() > MAX_METADATA_JSON_BYTES {
        return None;
    }
    let json_str = std::str::from_utf8(json_bytes).ok()?;
    let grid_meta = serde_json::from_str::<GridMetadata>(json_str).ok()?;
    if grid_meta.tile_size != TILE_SIZE
        || grid_meta.tiles_x == 0
        || grid_meta.tiles_y == 0
        || grid_meta.positions.is_empty()
        || grid_meta.positions.len() > MAX_METADATA_POSITIONS
    {
        return None;
    }
    Some(grid_meta)
}

fn extract_grid_metadata_png_bytes(bytes: &[u8]) -> Option<GridMetadata> {
    if bytes.len() < 8 || bytes[0..8] != PNG_SIG {
        return None;
    }

    let mut cursor = 8;
    while cursor + 8 <= bytes.len() {
        let len = u32::from_be_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]) as usize;
        let chunk_t = &bytes[cursor + 4..cursor + 8];
        let total_chunk_len = 12usize.checked_add(len)?;

        if cursor.checked_add(total_chunk_len)? > bytes.len() {
            break;
        }

        if chunk_t == b"tEXt" {
            let data = &bytes[cursor + 8..cursor + 8 + len];
            if let Some(json_bytes) = data.strip_prefix(PNG_META_PREFIX) {
                if let Some(grid_meta) = parse_grid_metadata(json_bytes) {
                    return Some(grid_meta);
                }
            }
        }

        cursor += total_chunk_len;
    }

    None
}

fn embed_grid_metadata_jpeg_bytes(
    bytes: &[u8],
    grid_meta: &GridMetadata,
) -> Result<Vec<u8>, std::io::Error> {
    if bytes.len() < 2 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Target file is not a valid JPEG image",
        ));
    }

    let json_str = serde_json::to_string(grid_meta)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

    let mut payload = Vec::with_capacity(JPEG_META_PREFIX.len() + json_str.len());
    payload.extend_from_slice(JPEG_META_PREFIX);
    payload.extend_from_slice(json_str.as_bytes());

    let seg_len = 2 + payload.len();
    if seg_len > u16::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Grid metadata exceeds maximum JPEG COM marker size",
        ));
    }

    let mut out = Vec::with_capacity(bytes.len() + 2 + seg_len);
    out.extend_from_slice(&bytes[0..2]); // SOI
    out.extend_from_slice(&[0xFF, 0xFE]); // COM marker
    out.extend_from_slice(&(seg_len as u16).to_be_bytes());
    out.extend_from_slice(&payload);

    // Copy remaining segments while stripping any previous wm_grid_metadata COM marker.
    let mut pos = 2;
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            out.extend_from_slice(&bytes[pos..]);
            break;
        }
        let marker_start = pos;
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            out.extend_from_slice(&bytes[marker_start..]);
            break;
        }
        let marker = bytes[pos];
        pos += 1;

        // Standalone markers (RST0..7, SOI, EOI, 0x00, 0x01) or SOS (entropy stream follows).
        if marker == 0xDA || marker == 0xD9 {
            out.extend_from_slice(&bytes[marker_start..]);
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            out.extend_from_slice(&bytes[marker_start..pos]);
            continue;
        }
        if pos + 2 > bytes.len() {
            out.extend_from_slice(&bytes[marker_start..]);
            break;
        }
        let len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if len < 2 || pos + len > bytes.len() {
            out.extend_from_slice(&bytes[marker_start..]);
            break;
        }
        let seg_end = pos + len;
        let is_old_meta =
            marker == 0xFE && bytes[pos + 2..seg_end].starts_with(JPEG_META_PREFIX);
        if !is_old_meta {
            out.extend_from_slice(&bytes[marker_start..seg_end]);
        }
        pos = seg_end;
    }

    Ok(out)
}

fn extract_grid_metadata_jpeg_bytes(bytes: &[u8]) -> Option<GridMetadata> {
    if bytes.len() < 2 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }

    let mut pos = 2;
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            break;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;

        if marker == 0xDA || marker == 0xD9 {
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if pos + 2 > bytes.len() {
            break;
        }
        let len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if len < 2 || pos + len > bytes.len() {
            break;
        }
        if marker == 0xFE {
            let payload = &bytes[pos + 2..pos + len];
            if let Some(json_bytes) = payload.strip_prefix(JPEG_META_PREFIX) {
                if let Some(meta) = parse_grid_metadata(json_bytes) {
                    return Some(meta);
                }
            }
        }
        pos += len;
    }

    None
}

/// Serializes and embeds the tile grid layout metadata into a PNG (`tEXt`) or JPEG (`COM`) file.
pub fn embed_grid_metadata(file_path: &Path, grid_meta: &GridMetadata) -> Result<(), std::io::Error> {
    let mut file = File::open(file_path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;

    let new_bytes = embed_grid_metadata_in_bytes(&bytes, grid_meta)?;

    let mut out_file = File::create(file_path)?;
    out_file.write_all(&new_bytes)?;
    Ok(())
}

/// Extracts the embedded grid layout metadata from a PNG (`tEXt`) or JPEG (`COM`) file.
pub fn extract_grid_metadata(file_path: &Path) -> Option<GridMetadata> {
    let mut file = File::open(file_path).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;

    extract_grid_metadata_from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_grid_calculation() {
        assert_eq!(compute_grid(200, 200), None);
        assert_eq!(compute_grid(256, 255), None);

        let g256 = compute_grid(256, 256).unwrap();
        assert_eq!(g256.tiles_x, 1);
        assert_eq!(g256.tiles_y, 1);
        assert_eq!(g256.total_tiles, 1);

        let g512 = compute_grid(512, 300).unwrap();
        assert_eq!(g512.tiles_x, 2);
        assert_eq!(g512.tiles_y, 1);
        assert_eq!(g512.total_tiles, 2);

        let g1024 = compute_grid(1024, 1024).unwrap();
        assert_eq!(g1024.tiles_x, 4);
        assert_eq!(g1024.tiles_y, 4);
        assert_eq!(g1024.total_tiles, 16);

        let g1080p = compute_grid(1920, 1080).unwrap();
        assert_eq!(g1080p.tiles_x, 7);
        assert_eq!(g1080p.tiles_y, 4);
        assert_eq!(g1080p.total_tiles, 28);
    }

    #[test]
    fn test_tile_extraction_and_insertion() {
        let mut img = YCbCrImage {
            width: 512,
            height: 256,
            y: (0..512*256).map(|v| v as f64 + 1.0).collect(),
            cb: (0..512*256).map(|v| (v as f64 + 1.0) * 0.1).collect(),
            cr: (0..512*256).map(|v| (v as f64 + 1.0) * 0.2).collect(),
        };

        let tile = extract_tile_y_channel(&img, 256, 0);
        assert_eq!(tile.len(), 256 * 256);
        
        // Verify values are from the correct region
        assert_eq!(tile[0], img.y[256]);
        assert_eq!(tile[256], img.y[256 + 512]);

        // Modify tile Y channel
        let modified_tile = vec![0.0; 256 * 256];

        write_tile_y_channel(&mut img, 256, 0, &modified_tile);
        // Verify changes are written back to the correct region
        assert_eq!(img.y[256], 0.0);
        assert_eq!(img.y[256 + 512], 0.0);
        // Region 0 should remain unchanged
        assert_ne!(img.y[0], 0.0);
    }

    #[test]
    fn test_metadata_embedding_round_trip() {
        let grid_meta = GridMetadata {
            tiles_x: 2,
            tiles_y: 2,
            tile_size: 256,
            positions: vec![[0, 0], [256, 0], [0, 256], [256, 256]],
        };
        
        let dummy_png_bytes: [u8; 45] = [
            137, 80, 78, 71, 13, 10, 26, 10, // signature
            0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 144, 110, 255, 63, // IHDR
            0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130 // IEND
        ];
        
        let temp_path = std::env::temp_dir().join("aluvex_test_metadata_embed.png");
        {
            let mut file = File::create(&temp_path).unwrap();
            file.write_all(&dummy_png_bytes).unwrap();
        }
        
        embed_grid_metadata(&temp_path, &grid_meta).unwrap();
        let extracted_meta = extract_grid_metadata(&temp_path).unwrap();
        assert_eq!(extracted_meta, grid_meta);

        // Re-embedding should cleanly update without duplicating
        let mut updated_meta = grid_meta.clone();
        updated_meta.tiles_x = 4;
        embed_grid_metadata(&temp_path, &updated_meta).unwrap();
        assert_eq!(extract_grid_metadata(&temp_path).unwrap(), updated_meta);
        
        std::fs::remove_file(&temp_path).ok();
    }

    #[test]
    fn test_jpeg_metadata_embedding_round_trip() {
        let grid_meta = GridMetadata {
            tiles_x: 1,
            tiles_y: 1,
            tile_size: 256,
            positions: vec![[0, 0]],
        };

        let img = DynamicImage::ImageRgb8(image::RgbImage::new(16, 16));
        let mut jpeg_bytes = Vec::new();
        let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg_bytes, 85);
        encoder.encode_image(&img).unwrap();

        let temp_path = std::env::temp_dir().join("aluvex_test_metadata_embed.jpg");
        std::fs::write(&temp_path, &jpeg_bytes).unwrap();

        embed_grid_metadata(&temp_path, &grid_meta).unwrap();
        let extracted = extract_grid_metadata(&temp_path).unwrap();
        assert_eq!(extracted, grid_meta);

        // Must still decode cleanly as a valid JPEG image
        let decoded = image::open(&temp_path).unwrap();
        assert_eq!(decoded.width(), 16);
        assert_eq!(decoded.height(), 16);

        std::fs::remove_file(&temp_path).ok();
    }

    #[test]
    fn test_metadata_bounds_rejected() {
        let oversized = GridMetadata {
            tiles_x: 1,
            tiles_y: 1,
            tile_size: TILE_SIZE,
            positions: vec![[0, 0]; MAX_METADATA_POSITIONS + 1],
        };
        let json = serde_json::to_vec(&oversized).unwrap();
        assert!(parse_grid_metadata(&json).is_none());

        let wrong_tile_size = GridMetadata {
            tiles_x: 1,
            tiles_y: 1,
            tile_size: 128,
            positions: vec![[0, 0]],
        };
        let json = serde_json::to_vec(&wrong_tile_size).unwrap();
        assert!(parse_grid_metadata(&json).is_none());
    }
}
