use crate::entry::LedgerEntry;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use wm_core::{hamming_distance, PHash256};

/// Default Hamming distance threshold for 256-bit pHash matching.
pub const DEFAULT_MAX_HAMMING_DISTANCE: u32 = 40;

/// Threshold below which exact linear scan over packed 32-byte hashes is faster than
/// probing `8 * sum_{j=0..5} C(32, j) = 1,942,600` Hamming-ball entries per query.
const MIH_LINEAR_FAST_PATH_LIMIT: usize = 50_000;

/// Fast non-cryptographic hasher for 32-bit MIH block table lookups.
#[derive(Default)]
pub struct FastU32Hasher(u64);

impl Hasher for FastU32Hasher {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x517c_c1b7_2722_0a95).wrapping_add(b as u64);
        }
    }

    fn write_u32(&mut self, i: u32) {
        let mut x = (i as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        self.0 = x ^ (x >> 31);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

type BlockTable = HashMap<u32, Vec<u32>, BuildHasherDefault<FastU32Hasher>>;

/// Multi-Index Hashing (MIH) index splitting each 256-bit pHash into `8` blocks of `32` bits.
///
/// By the pigeonhole principle, any stored hash within Hamming distance `d` of a query
/// must match on at least one of the 8 blocks within distance `k = floor(d / 8)`.
#[derive(Debug, Clone)]
pub struct MihIndex {
    tables: [BlockTable; 8],
    hashes: Vec<(PHash256, usize)>,
}

impl Default for MihIndex {
    fn default() -> Self {
        Self::new()
    }
}

fn split_blocks(hash: &PHash256) -> [u32; 8] {
    let mut blocks = [0u32; 8];
    for (i, slot) in blocks.iter_mut().enumerate() {
        let base = i * 4;
        *slot = u32::from_le_bytes([
            hash.0[base],
            hash.0[base + 1],
            hash.0[base + 2],
            hash.0[base + 3],
        ]);
    }
    blocks
}

impl MihIndex {
    pub fn new() -> Self {
        Self {
            tables: std::array::from_fn(|_| HashMap::default()),
            hashes: Vec::new(),
        }
    }

    pub fn num_hashes(&self) -> usize {
        self.hashes.len()
    }

    /// Indexes a single 256-bit pHash associated with `entry_id`.
    pub fn insert_hash(&mut self, entry_id: usize, hash: &PHash256) {
        let rec_id = self.hashes.len() as u32;
        self.hashes.push((*hash, entry_id));
        let blocks = split_blocks(hash);
        for (table_idx, &block) in blocks.iter().enumerate() {
            self.tables[table_idx].entry(block).or_default().push(rec_id);
        }
    }

    /// Indexes both the full-image `phash_watermarked` and every tile pHash in `entry`.
    pub fn insert_entry(&mut self, entry_id: usize, entry: &LedgerEntry) {
        self.insert_hash(entry_id, &entry.phash_watermarked);
        for tile_hash in &entry.tile_phashes {
            self.insert_hash(entry_id, tile_hash);
        }
    }

    /// Queries the 8 pigeonhole hash tables directly without allocating the full Hamming ball.
    /// Returns deduplicated `entry_id` values sorted by ascending minimum Hamming distance.
    pub fn query_via_tables(&self, query: &PHash256, max_distance: u32) -> Vec<usize> {
        let k = max_distance / 8;
        let query_blocks = split_blocks(query);
        let mut seen_rec_ids = HashSet::new();

        for (table_idx, &q_block) in query_blocks.iter().enumerate() {
            let table = &self.tables[table_idx];
            if table.is_empty() {
                continue;
            }
            visit_hamming_ball_32(q_block, k, 0, &mut |candidate| {
                if let Some(ids) = table.get(&candidate) {
                    for &id in ids {
                        seen_rec_ids.insert(id);
                    }
                }
            });
        }

        let mut best_by_entry: HashMap<usize, u32> = HashMap::new();
        for rec_id in seen_rec_ids {
            let (stored_hash, entry_id) = &self.hashes[rec_id as usize];
            let dist = hamming_distance(query, stored_hash);
            if dist <= max_distance {
                best_by_entry
                    .entry(*entry_id)
                    .and_modify(|d| {
                        if dist < *d {
                            *d = dist;
                        }
                    })
                    .or_insert(dist);
            }
        }

        let mut matches: Vec<(usize, u32)> = best_by_entry.into_iter().collect();
        matches.sort_by_key(|&(entry_id, dist)| (dist, entry_id));
        matches.into_iter().map(|(entry_id, _)| entry_id).collect()
    }

    /// Exact linear scan returning `(entry_id, min_hamming_distance)` matches sorted by distance.
    pub fn query_with_distances(&self, query: &PHash256, max_distance: u32) -> Vec<(usize, u32)> {
        if self.hashes.len() >= MIH_LINEAR_FAST_PATH_LIMIT {
            let entry_ids = self.query_via_tables(query, max_distance);
            let mut out = Vec::with_capacity(entry_ids.len());
            for eid in entry_ids {
                // Recompute best distance for ranking
                let best = self
                    .hashes
                    .iter()
                    .filter(|(_, id)| *id == eid)
                    .map(|(h, _)| hamming_distance(query, h))
                    .min()
                    .unwrap_or(max_distance);
                out.push((eid, best));
            }
            out.sort_by_key(|&(eid, d)| (d, eid));
            return out;
        }

        let mut best_by_entry: HashMap<usize, u32> = HashMap::new();
        for &(stored_hash, entry_id) in &self.hashes {
            let dist = hamming_distance(query, &stored_hash);
            if dist <= max_distance {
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
        let mut matches: Vec<(usize, u32)> = best_by_entry.into_iter().collect();
        matches.sort_by_key(|&(entry_id, dist)| (dist, entry_id));
        matches
    }
}

fn visit_hamming_ball_32<F: FnMut(u32)>(val: u32, k: u32, start_bit: u32, f: &mut F) {
    f(val);
    if k == 0 {
        return;
    }
    for bit in start_bit..32 {
        visit_hamming_ball_32(val ^ (1u32 << bit), k - 1, bit + 1, f);
    }
}

/// Generates all 32-bit values within Hamming distance `k` of `value`.
pub fn hamming_ball_32(value: u32, k: u32) -> Vec<u32> {
    let mut results = Vec::new();
    visit_hamming_ball_32(value, k, 0, &mut |v| results.push(v));
    results
}

/// Builds an MIH index from a slice of `LedgerEntry` values (entry ID = slice index).
pub fn build_mih_index(entries: &[LedgerEntry]) -> MihIndex {
    let mut index = MihIndex::new();
    for (entry_id, entry) in entries.iter().enumerate() {
        index.insert_entry(entry_id, entry);
    }
    index
}

/// Queries `index` for entry IDs having a hash within Hamming distance `max_distance` of `query`.
/// Uses the linear fast-path below `MIH_LINEAR_FAST_PATH_LIMIT` and the 8-table MIH pigeonhole
/// lookup at larger scales.
pub fn mih_query(index: &MihIndex, query: &PHash256, max_distance: u32) -> Vec<usize> {
    if index.num_hashes() >= MIH_LINEAR_FAST_PATH_LIMIT {
        index.query_via_tables(query, max_distance)
    } else {
        index
            .query_with_distances(query, max_distance)
            .into_iter()
            .map(|(eid, _)| eid)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_hamming_ball_32_counts() {
        // C(32, 0) = 1
        assert_eq!(hamming_ball_32(0, 0).len(), 1);
        // 1 + 32 = 33
        assert_eq!(hamming_ball_32(0x1234_5678, 1).len(), 33);
        // 1 + 32 + 496 = 529
        assert_eq!(hamming_ball_32(0xDEAD_BEEF, 2).len(), 529);
    }

    #[test]
    fn test_mih_10k_recall_38_flips() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xCAFE_BABE);
        let mut index = MihIndex::new();
        let mut target_hash = PHash256([0u8; 32]);
        let target_id = 4_321usize;

        for id in 0..10_000usize {
            let mut bytes = [0u8; 32];
            rng.fill(&mut bytes);
            let h = PHash256(bytes);
            if id == target_id {
                target_hash = h;
            }
            index.insert_hash(id, &h);
        }

        // Flip 38 distinct bits in the target hash.
        let mut flipped = target_hash;
        let mut bit_positions: Vec<usize> = (0..256).collect();
        for i in (1..256).rev() {
            let j = rng.gen_range(0..=i);
            bit_positions.swap(i, j);
        }
        for &bit in &bit_positions[..38] {
            flipped.0[bit / 8] ^= 1 << (bit % 8);
        }
        assert_eq!(hamming_distance(&target_hash, &flipped), 38);

        // Explicitly exercise the 8-table MIH pigeonhole lookup.
        let via_tables = index.query_via_tables(&flipped, 40);
        assert!(
            via_tables.contains(&target_id),
            "MIH missed target hash at 38 bit flips! got {:?}",
            via_tables
        );

        let via_public = mih_query(&index, &flipped, 40);
        assert_eq!(via_tables, via_public);
    }
}
