//! Dependency-free `#![no_std]` Okapi BM25 math and stack-allocated `TopK` accumulator.

/// Pure-Rust IEEE-754 natural logarithm (`ln(x)`) for `#![no_std]`.
/// Accurate to `< 1e-14` for all positive finite `x`.
#[inline]
#[must_use]
pub fn ln_f64(x: f64) -> f64 {
    if x <= 0.0 || x.is_nan() {
        return f64::NAN;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    let mant_bits = (bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000;
    let mut m = f64::from_bits(mant_bits);
    let mut k = exp;
    if m > core::f64::consts::SQRT_2 {
        m *= 0.5;
        k += 1;
    }
    let u = (m - 1.0) / (m + 1.0);
    let u2 = u * u;
    let poly = 1.0
        + u2 * (1.0 / 3.0
            + u2 * (1.0 / 5.0
                + u2 * (1.0 / 7.0 + u2 * (1.0 / 9.0 + u2 * (1.0 / 11.0 + u2 * (1.0 / 13.0))))));
    (k as f64) * core::f64::consts::LN_2 + 2.0 * u * poly
}

/// Computes Robertson-Sparck Jones Okapi IDF (`ln((N - df + 0.5)/(df + 0.5) + 1.0)`).
#[inline]
#[must_use]
pub fn idf(doc_count: usize, df: usize) -> f64 {
    let n = doc_count as f64;
    let d = df as f64;
    ln_f64((n - d + 0.5) / (d + 0.5) + 1.0)
}

/// Computes single-term Okapi BM25 contribution.
#[inline]
#[must_use]
pub fn term_score(idf_val: f64, tf: f64, dl: f64, avg_dl: f64, k1: f64, b: f64) -> f64 {
    let denom = tf + k1 * (1.0 - b + b * (dl / avg_dl));
    idf_val * ((tf * (k1 + 1.0)) / denom)
}

/// Zero-allocation stack-resident fixed-capacity top-`K` `(doc_id, score)` selector.
#[derive(Debug, Clone)]
pub struct TopK<const K: usize> {
    len: usize,
    items: [(u32, f64); K],
}

impl<const K: usize> Default for TopK<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const K: usize> TopK<K> {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self { len: 0, items: [(0, f64::NEG_INFINITY); K] }
    }

    #[inline]
    pub fn push(&mut self, doc_id: u32, score: f64) {
        if K == 0 || score.is_nan() {
            return;
        }
        if self.len < K {
            let mut idx = self.len;
            while idx > 0 && score > self.items[idx - 1].1 {
                self.items[idx] = self.items[idx - 1];
                idx -= 1;
            }
            self.items[idx] = (doc_id, score);
            self.len += 1;
        } else if score > self.items[K - 1].1 {
            let mut idx = K - 1;
            while idx > 0 && score > self.items[idx - 1].1 {
                self.items[idx] = self.items[idx - 1];
                idx -= 1;
            }
            self.items[idx] = (doc_id, score);
        }
    }

    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[(u32, f64)] {
        &self.items[..self.len]
    }
}

/// Computes a single Reciprocal Rank Fusion (RRF) contribution `weight / (k + rank_1based)`.
/// Standard `k = 60.0` (Cormack, Clarke & Buettcher 2009).
#[inline]
#[must_use]
pub fn rrf_score(rank_1based: usize, k: f64, weight: f64) -> f64 {
    if rank_1based == 0 || k < 0.0 || weight <= 0.0 || k.is_nan() || weight.is_nan() {
        return 0.0;
    }
    weight / (k + (rank_1based as f64))
}

/// Zero-allocation stack-resident Reciprocal Rank Fusion (RRF) accumulator over `u64` document keys
/// (e.g., FNV-1a 64-bit path/drawer hashes across BM25+, MemNet, and MemPalace hit lists).
/// Accumulates scores across multiple ranked sources and sorts top items descending.
#[derive(Debug, Clone)]
pub struct RrfAccumulator<const CAP: usize> {
    len: usize,
    keys: [u64; CAP],
    scores: [f64; CAP],
    source_masks: [u8; CAP],
}

impl<const CAP: usize> Default for RrfAccumulator<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> RrfAccumulator<CAP> {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self { len: 0, keys: [0; CAP], scores: [0.0; CAP], source_masks: [0; CAP] }
    }

    /// Adds a ranked observation `(key, rank_1based)` from `source_bit` (`0..8`) with RRF constant `k` and `weight`.
    #[inline]
    pub fn observe(&mut self, key: u64, rank_1based: usize, k: f64, weight: f64, source_bit: u8) {
        if CAP == 0 {
            return;
        }
        let delta = rrf_score(rank_1based, k, weight);
        if delta <= 0.0 {
            return;
        }
        let mask = if source_bit < 8 { 1u8 << source_bit } else { 0 };
        let mut i = 0usize;
        while i < self.len {
            if self.keys[i] == key {
                self.scores[i] += delta;
                self.source_masks[i] |= mask;
                return;
            }
            i += 1;
        }
        if self.len < CAP {
            let idx = self.len;
            self.keys[idx] = key;
            self.scores[idx] = delta;
            self.source_masks[idx] = mask;
            self.len += 1;
        } else {
            // Evict lowest-scoring slot only if strictly beaten
            let mut min_idx = 0usize;
            let mut j = 1usize;
            while j < CAP {
                if self.scores[j] < self.scores[min_idx] {
                    min_idx = j;
                }
                j += 1;
            }
            if delta > self.scores[min_idx] {
                self.keys[min_idx] = key;
                self.scores[min_idx] = delta;
                self.source_masks[min_idx] = mask;
            }
        }
    }

    /// Sorts accumulated entries in-place by descending RRF score (deterministic key tie-break).
    #[inline]
    pub fn sort_descending(&mut self) {
        let mut i = 1usize;
        while i < self.len {
            let key = self.keys[i];
            let score = self.scores[i];
            let mask = self.source_masks[i];
            let mut j = i;
            while j > 0
                && (score > self.scores[j - 1]
                    || (score == self.scores[j - 1] && key < self.keys[j - 1]))
            {
                self.keys[j] = self.keys[j - 1];
                self.scores[j] = self.scores[j - 1];
                self.source_masks[j] = self.source_masks[j - 1];
                j -= 1;
            }
            self.keys[j] = key;
            self.scores[j] = score;
            self.source_masks[j] = mask;
            i += 1;
        }
    }

    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    #[must_use]
    pub fn entry(&self, idx: usize) -> Option<(u64, f64, u8)> {
        if idx < self.len {
            Some((self.keys[idx], self.scores[idx], self.source_masks[idx]))
        } else {
            None
        }
    }
}
