use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Append-only binary Merkle tree over 32-byte leaf hashes (`SHA256(CBOR(LedgerEntry))`).
///
/// Odd trailing nodes at any level are paired with themselves (`SHA256(h || h)`).
#[derive(Debug, Clone, Default)]
pub struct MerkleTree {
    leaves: Vec<[u8; 32]>,
}

/// Inclusion proof binding a leaf hash to a checkpoint Merkle root.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MerkleInclusionProof {
    /// 0-based index of the leaf in the tree.
    pub leaf_index: u64,
    /// `SHA256(CBOR-serialized LedgerEntry)`.
    pub leaf_hash: [u8; 32],
    /// Sibling hashes from leaf to root: `(sibling_hash, is_right_sibling)`.
    pub path: Vec<([u8; 32], bool)>,
    /// Merkle root when the proof was generated.
    pub root: [u8; 32],
}

impl MerkleInclusionProof {
    /// Verifies that `leaf_hash` hashes up through `path` to `root`.
    pub fn verify(&self) -> bool {
        let mut current = self.leaf_hash;
        for &(sibling, is_right) in &self.path {
            current = if is_right {
                hash_pair(&current, &sibling)
            } else {
                hash_pair(&sibling, &current)
            };
        }
        current == self.root
    }
}

impl MerkleTree {
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Computes the current Merkle root (`[0u8; 32]` when empty).
    pub fn root(&self) -> [u8; 32] {
        if self.leaves.is_empty() {
            return [0u8; 32];
        }
        let mut level = self.leaves.clone();
        while level.len() > 1 {
            let mut next = Vec::with_capacity((level.len() + 1) / 2);
            for chunk in level.chunks(2) {
                let left = chunk[0];
                let right = if chunk.len() == 2 { chunk[1] } else { chunk[0] };
                next.push(hash_pair(&left, &right));
            }
            level = next;
        }
        level[0]
    }

    /// Generates an inclusion proof for `leaf_index` against the current root.
    pub fn proof(&self, leaf_index: usize) -> Option<MerkleInclusionProof> {
        if leaf_index >= self.leaves.len() {
            return None;
        }
        let leaf_hash = self.leaves[leaf_index];
        let mut level = self.leaves.clone();
        let mut idx = leaf_index;
        let mut path = Vec::new();

        while level.len() > 1 {
            let (sibling, is_right) = if idx % 2 == 0 {
                let sib = if idx + 1 < level.len() {
                    level[idx + 1]
                } else {
                    level[idx]
                };
                (sib, true)
            } else {
                (level[idx - 1], false)
            };
            path.push((sibling, is_right));

            let mut next = Vec::with_capacity((level.len() + 1) / 2);
            for chunk in level.chunks(2) {
                let left = chunk[0];
                let right = if chunk.len() == 2 { chunk[1] } else { chunk[0] };
                next.push(hash_pair(&left, &right));
            }
            level = next;
            idx /= 2;
        }

        Some(MerkleInclusionProof {
            leaf_index: leaf_index as u64,
            leaf_hash,
            path,
            root: level[0],
        })
    }
}

/// Appends a leaf hash to `tree` and returns its inclusion proof against the new root.
pub fn merkle_append(tree: &mut MerkleTree, entry_hash: [u8; 32]) -> MerkleInclusionProof {
    let idx = tree.leaves.len();
    tree.leaves.push(entry_hash);
    tree.proof(idx).expect("just-inserted leaf must exist")
}

/// Verifies a Merkle inclusion proof.
pub fn merkle_verify(proof: &MerkleInclusionProof) -> bool {
    proof.verify()
}

/// Verifies that `proof` binds the exact expected `entry_hash` (`SHA256(CBOR(entry))`)
/// to `proof.root` via `proof.path`.
pub fn merkle_verify_entry(entry_hash: &[u8; 32], proof: &MerkleInclusionProof) -> bool {
    proof.leaf_hash == *entry_hash && proof.verify()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_append_and_verify_multiple_sizes() {
        let mut tree = MerkleTree::new();
        assert_eq!(tree.root(), [0u8; 32]);

        for n in 1..=25u8 {
            let proof = merkle_append(&mut tree, [n; 32]);
            assert_eq!(proof.leaf_index, (n - 1) as u64);
            assert!(merkle_verify(&proof), "Proof failed immediately after append {}", n);

            let current_root = tree.root();
            for i in 0..tree.len() {
                let p = tree.proof(i).unwrap();
                assert_eq!(p.root, current_root);
                assert!(merkle_verify(&p), "Proof failed for leaf {} at tree len {}", i, tree.len());
            }
        }

        // Tampering with leaf or sibling must break verification
        let mut tampered = tree.proof(3).unwrap();
        tampered.leaf_hash[0] ^= 1;
        assert!(!merkle_verify(&tampered));

        let mut tampered_path = tree.proof(3).unwrap();
        tampered_path.path[0].0[0] ^= 1;
        assert!(!merkle_verify(&tampered_path));

        // Proof bound to leaf 3 must match leaf 3's hash and reject leaf 4's hash
        let p3 = tree.proof(3).unwrap();
        assert!(merkle_verify_entry(&[4u8; 32], &p3));
        assert!(!merkle_verify_entry(&[5u8; 32], &p3));
    }
}
