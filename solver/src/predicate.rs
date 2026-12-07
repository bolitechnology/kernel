// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! The distance predicate (paper Sections 5.2.1 and 5.2.4) with the exact-length window, a sorted table of +-s_j for the
//! O(log N) lookup, and the pool rules that decide which assignments the script accepts (Sections 6.1 and 6.2).

use crate::params::{l_of, Params};
use crate::u256::{self, U};

#[derive(Clone, Copy, Debug)]
pub struct Entry { pub x: U, pub key: usize, pub neg: bool }

/// A window of distances (lo, hi]: t with Len(t) exactly b bytes.
#[derive(Clone, Copy)]
pub struct Window { pub lo1: U, pub hi: U }
impl Window {
    pub fn for_length(d: u32) -> Window {
        let hi = l_of(d);
        let lo1 = u256::add_carry(&l_of(d - 1), &[0, 0, 0, 1]).0; // L_(D-1) + 1
        Window { lo1, hi }
    }
}

pub struct Table {
    /// +-s_j sorted ascending (values mod q).
    pub sorted: Vec<Entry>,
    pub windows: Vec<Window>,
}

impl Table {
    pub fn new(p: &Params, scalars: &[U]) -> Table {
        let mut sorted = vec![];
        for (j, s) in scalars.iter().enumerate() {
            sorted.push(Entry { x: *s, key: j, neg: false });
            sorted.push(Entry { x: u256::neg_mod(s), key: j, neg: true });
        }
        sorted.sort_by(|a, b| a.x.cmp(&b.x));
        Table { sorted, windows: p.d.iter().map(|&d| Window::for_length(d)).collect() }
    }

    /// First entry with value in the cyclic interval [lo, hi] (values mod q).
    #[inline(always)]
    fn first_in(&self, lo: &U, hi: &U) -> Option<&Entry> {
        let i = self.sorted.partition_point(|e| e.x < *lo);
        if lo <= hi {
            self.sorted.get(i).filter(|e| e.x <= *hi)
        } else {
            // wrapped: [lo, q) or [0, hi]
            self.sorted.get(i).or_else(|| self.sorted.first().filter(|e| e.x <= *hi)).filter(|e| e.x >= *lo || e.x <= *hi)
        }
    }

    /// Sorted lookup: an entry x with dist(x, d) in the window of position `pos`, if any (at most one by disjointness).
    #[inline(always)]
    pub fn lookup(&self, d: &U, pos: usize) -> Option<&Entry> {
        let w = &self.windows[pos];
        // x - d in [lo1, hi]  or  d - x in [lo1, hi]
        let a = u256::add_mod(d, &w.lo1);
        let b = u256::add_mod(d, &w.hi);
        if let Some(e) = self.first_in(&a, &b) { return Some(e); }
        let c = u256::sub_mod(d, &w.hi);
        let e_ = u256::sub_mod(d, &w.lo1);
        self.first_in(&c, &e_)
    }
    /// Reference lookup: a linear scan that evaluates the definition directly on every +-s_j.
    pub fn lookup_linear(&self, d: &U, pos: usize) -> Option<&Entry> {
        let w = &self.windows[pos];
        self.sorted.iter().find(|e| { let t = u256::dist_mod(&e.x, d); t >= w.lo1 && t <= w.hi })
    }
    /// The search's cheap test, without building the result (used in the hot loop).
    #[inline(always)]
    pub fn hit(&self, d: &U, pos: usize) -> bool { self.lookup(d, pos).is_some() }
    /// Unsorted variant of the hot-loop test, the way a first implementation would write it.
    pub fn hit_linear(&self, d: &U, pos: usize) -> bool { self.lookup_linear(d, pos).is_some() }
}

/// d = (z_cur - z_prev) / kappa = 2 (z_cur - z_prev) mod q.
#[inline(always)]
pub fn challenge(z_prev: &U, z_cur: &U) -> U {
    let diff = u256::sub_mod(&u256::reduce(z_cur), &u256::reduce(z_prev));
    u256::add_mod(&diff, &diff)
}

/// What a released signature uses: for each position, the opened key and the pin keys (positions 1..c).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    /// key index opened at each position
    pub keys: Vec<usize>,
    /// For each position: the value of the sign: the matched entry was -s (true) or +s (false)
    pub neg: Vec<bool>,
    /// key index taken by the pin of position i (i = 1..=c), index i-1
    pub pins: Vec<usize>,
    /// witness index item (pool depth of the selected commitment before its removal) per position
    pub index: Vec<u32>,
    pub arrangements: u64,
}

/// Simulates the pool rule for an ordered list of opened keys. Returns the pin keys and indices, or None if the script
/// would not accept (a pin has no commitment below its selection).
pub fn simulate_pool(p: &Params, keys: &[usize]) -> Option<(Vec<usize>, Vec<u32>)> {
    let mut pool: Vec<usize> = (0..p.n).collect(); // increasing push order; the last is the top
    let (mut pins, mut index) = (vec![], vec![]);
    for (l, &k) in keys.iter().enumerate() {
        let at = pool.iter().position(|&x| x == k)?;
        let depth = (pool.len() - 1 - at) as u32;
        index.push(depth);
        pool.remove(at);
        if l < p.c {
            let i = l + 1;
            let below = (depth as usize) + i - 1; // depth in the pool after removal
            if below >= pool.len() { return None; }
            let pos = pool.len() - 1 - below;
            pins.push(pool.remove(pos));
        }
    }
    Some((pins, index))
}

/// Number of orders of the opened keys that the script accepts when only the c pin tags can be shown (Section 6.2).
/// Stops counting past `cap`.
pub fn count_arrangements(p: &Params, opened: &[usize], pins: &[usize], cap: u64) -> u64 {
    fn rec(p: &Params, l: usize, pool: &mut Vec<usize>, left: &mut Vec<usize>, pins: &[usize], cap: u64, total: &mut u64) {
        if *total > cap { return; }
        if l == p.c {
            let k = left.len() as u64;
            let f: u64 = (1..=k).product();
            *total += f; // positions without a pin: the remaining openings in any order
            return;
        }
        for idx in 0..left.len() {
            let k = left[idx];
            let at = match pool.iter().position(|&x| x == k) { Some(a) => a, None => continue };
            let depth = pool.len() - 1 - at;
            let i = l + 1;
            pool.remove(at);
            let below = depth + i - 1;
            if below < pool.len() {
                let pos = pool.len() - 1 - below;
                let target = pool[pos];
                if pins.contains(&target) {
                    pool.remove(pos);
                    left.remove(idx);
                    rec(p, l + 1, pool, left, pins, cap, total);
                    left.insert(idx, k);
                    pool.insert(pos, target);
                }
            }
            pool.insert(at, k);
        }
    }
    let mut pool: Vec<usize> = (0..p.n).collect();
    let mut left = opened.to_vec();
    let mut total = 0;
    rec(p, 0, &mut pool, &mut left, pins, cap, &mut total);
    total
}

/// Full evaluation of the ten digests z_0..z_h: every position must hit a distinct key, the pool rule must accept, and the
/// arrangement count must be at most mu. Returns the assignment, or None.
pub fn evaluate(p: &Params, table: &Table, z: &[U]) -> Option<Assignment> {
    let (mut keys, mut neg) = (vec![], vec![]);
    for l in 0..p.h {
        let d = challenge(&z[l], &z[l + 1]);
        let e = table.lookup(&d, l)?;
        if keys.contains(&e.key) { return None; }
        keys.push(e.key);
        neg.push(e.neg);
    }
    let (pins, index) = simulate_pool(p, &keys)?;
    let arr = count_arrangements(p, &keys, &pins, p.mu);
    if arr == 0 || arr > p.mu { return None; }
    Some(Assignment { keys, neg, pins, index, arrangements: arr })
}
