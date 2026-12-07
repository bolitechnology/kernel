// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! Lock parameters (paper Sections 5.2.4, 6.3 and 6.4) and the figures derived from them.

use crate::u256::{self, U};

/// secp256k1 order as f64 log2, used for the probability formulas.
const LOG2_Q: f64 = 256.0; // q = 2^256 minus about 2^128: the difference is below f64 resolution

#[derive(Clone, Debug)]
pub struct Params {
    pub name: &'static str,
    /// Positions (ECDSA blocks).
    pub h: usize,
    /// Commitments in the pool.
    pub n: usize,
    /// Pinned positions (the first c).
    pub c: usize,
    /// Cap on the arrangements of a released signature.
    pub mu: u64,
    /// Total length limit D of the short signature T at each position.
    pub d: Vec<u32>,
    /// Forgery target the paper tabulates for this layout, when it does.
    pub paper_bits: Option<f64>,
    /// Expected nonce count the paper tabulates (log2), when it does.
    pub paper_log2_trials: Option<f64>,
}

/// log2 of the length of r in DER: x(G/2) is 166 bits, so 21 bytes (paper Section 5.2.4, [27]).
pub const LEN_R: u32 = 21;

/// L_D = 2^(8b-1) - 1 with b = D - 7 - Len(r): the largest t whose DER integer payload is at most b bytes.
pub fn l_of(d: u32) -> U { u256::pow2_minus_1(8 * (d - 7 - LEN_R) - 1) }
/// p_D = 4 L_D / q as a log2 value.
pub fn log2_p(d: u32) -> f64 { 2.0 + ((8 * (d - 7 - LEN_R) - 1) as f64) - LOG2_Q }
fn p(d: u32) -> f64 { 2f64.powf(log2_p(d)) }

impl Params {
    fn base(name: &'static str, first: u32, paper_bits: Option<f64>, paper_log2_trials: Option<f64>) -> Params {
        let mut d = vec![59u32; 9];
        d[0] = first;
        Params { name, h: 9, n: 79, c: 4, mu: 120, d, paper_bits, paper_log2_trials }
    }
    /// Layouts by level name. The 80, 88 and 91 bit rows are the paper's Table 1. The other names are the same 79-commitment
    /// layout with a longer first signature (each byte is 8 bits), for tests and distribution runs.
    pub fn level(name: &str) -> Option<Params> {
        Some(match name {
            "debug-56" => Self::base("debug-56", 59, None, None),
            "debug-64" => Self::base("debug-64", 58, None, None),
            "debug-72" => Self::base("debug-72", 57, None, None),
            "segwit-80" => Self::base("segwit-80", 56, Some(80.09), Some(31.79)),
            "segwit-88" => Self::base("segwit-88", 55, Some(88.09), Some(39.79)),
            "segwit-91" => {
                let mut d = vec![59u32; 8];
                d[0] = 54;
                Params { name: "segwit-91", h: 8, n: 110, c: 4, mu: 24, d, paper_bits: Some(91.42), paper_log2_trials: Some(42.64) }
            }
            _ => return None,
        })
    }
    pub fn names() -> &'static [&'static str] { &["debug-56", "debug-64", "debug-72", "segwit-80", "segwit-88", "segwit-91"] }

    /// Pool commitments dropped at the end.
    pub fn leftover(&self) -> usize { self.n - self.h - self.c }
    /// Counted operations of the script (paper Section 6.3).
    pub fn counted_ops(&self) -> usize { 16 * self.h + 6 * self.c + (self.leftover() + 1) / 2 }
    /// Largest window half-width over the positions: keys are placed so that all acceptance sets are disjoint for it.
    pub fn l_max(&self) -> U { l_of(*self.d.iter().max().unwrap()) }

    /// log2 of the first term of the forgery bound, mu * prod p_l (Section 6.3). The correction terms are of the order of
    /// 2^-100 and below, far under the first term at every tabulated level.
    pub fn log2_forgery_first_term(&self) -> f64 {
        (self.mu as f64).log2() + self.d.iter().map(|&d| log2_p(d)).sum::<f64>()
    }
    /// Per-position probability that a fresh challenge has t of exactly the length D: p_D - p_(D-1).
    pub fn log2_a(&self, pos: usize) -> f64 { (p(self.d[pos]) - p(self.d[pos] - 1)).log2() }
    /// Number of ways to fill the h positions (Section 6.3).
    pub fn log2_w(&self) -> f64 {
        let (n, c, h) = (self.n as i64, self.c as i64, self.h as i64);
        let mut s = 0.0;
        for i in 1..=c { s += ((n - 3 * i + 2) as f64).log2(); }
        for l in (c + 1)..=h { s += ((n - c - l + 1) as f64).log2(); }
        s
    }
    /// log2 of the expected nonce count 1/(f W prod a_l), for a given fraction f of candidates with at most mu arrangements.
    pub fn log2_expected_trials(&self, f: f64) -> f64 {
        -(f.log2() + self.log2_w() + (0..self.h).map(|l| self.log2_a(l)).sum::<f64>())
    }
}
