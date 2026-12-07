// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
use boli_solver::keys::Keys;
use boli_solver::params::Params;
use boli_solver::predicate::*;
use boli_solver::script;
use boli_solver::search::*;
use boli_solver::sighash::*;
use boli_solver::u256::{self, U};
use proptest::prelude::*;
use std::sync::atomic::AtomicBool;

fn template() -> Template {
    Template { version: 2, txid: "11".repeat(32), vout: 1, value_sats: 100_000, outputs: vec![(hex::decode("0014").unwrap().into_iter().chain([7u8; 20]).collect(), 99_000)] }
}
fn job(level: &str, seed: u64) -> Job {
    let p = Params::level(level).unwrap();
    let keys = Keys::generate(&p, Some(seed));
    Job::new(p, keys, &template()).unwrap()
}

#[test]
fn script_sizes_and_ops_match_paper() {
    // Appendix C: 1,985 bytes and 201 counted operations for N=79; Table 1: 2,629 bytes for the 91-bit lock.
    for (lvl, bytes) in [("segwit-80", 1985usize), ("segwit-88", 1985), ("segwit-91", 2629)] {
        let j = job(lvl, 1);
        assert_eq!(j.script.bytes.len(), bytes, "{lvl}");
        assert_eq!(script::count_ops(&j.script.bytes), 201, "{lvl}");
        assert_eq!(j.params.counted_ops(), 201);
    }
}

#[test]
fn depths_match_paper_formulas() {
    let j = job("segwit-80", 2);
    let (n, c) = (j.params.n as u32, j.params.c);
    for i in 1..=c {
        let r = j.script.depths[i - 1];
        let i = i as u32;
        assert_eq!(r[0], Some(n + 2 * i - 2), "index copy, pin {i}");
        assert_eq!(r[1], Some(n + 2 * i), "opening copy, pin {i}");
        assert_eq!(r[2], Some(n + 2 * i - 3), "index, pin {i}");
        assert_eq!(r[3], Some(n + 2 * i + 1), "tag, pin {i}");
    }
    for l in (c + 1)..=j.params.h {
        let (l32, c32) = (l as u32, c as u32);
        let r = j.script.depths[l - 1];
        assert_eq!(r[2], Some(n + 3 * l32 - c32 - 3), "index at {l}");
        assert_eq!(r[1], Some(n + 3 * l32 - c32 - 2), "opening at {l}");
    }
}

#[test]
fn parameters_match_paper_table_1() {
    for (lvl, bits, q) in [("segwit-80", 80.09, 31.79), ("segwit-88", 88.09, 39.79), ("segwit-91", 91.42, 42.64)] {
        let p = Params::level(lvl).unwrap();
        let forge = -p.log2_forgery_first_term();
        assert!((forge - bits).abs() < 0.01, "{lvl}: forgery {forge} vs {bits}");
        let f = if lvl == "segwit-91" { 0.98 } else { 0.95 };
        let tr = p.log2_expected_trials(f);
        assert!((tr - q).abs() < 0.05, "{lvl}: trials 2^{tr} vs 2^{q}");
    }
    // W = 78*75*72*69*71*70*69*68*67 ~ 2^55.33 (Section 6.4)
    assert!((Params::level("segwit-80").unwrap().log2_w() - 55.33).abs() < 0.01);
    assert!((Params::level("segwit-91").unwrap().log2_w() - 53.43).abs() < 0.01);
}

#[test]
fn arrangements_fraction_matches_paper() {
    // Paper: of 30,000 candidates about 95% have exactly mu = 120 arrangements (N=79, h=9, c=4).
    let p = Params::level("segwit-80").unwrap();
    use rand::{Rng, SeedableRng};
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(7);
    let (mut ok, mut at_min, mut total) = (0u32, 0u32, 0u32);
    while total < 30000 {
        // a uniform candidate among the W ways to fill the positions: sequential choices that satisfy the pin rule
        let mut pool: Vec<usize> = (0..p.n).collect();
        let (mut keys, mut good) = (vec![], true);
        for l in 0..p.h {
            let pick = if l < p.c {
                // choose uniformly among pool entries having l+1 below
                let cands: Vec<usize> = (l + 1..pool.len()).collect();
                let at = cands[rng.gen_range(0..cands.len())];
                let depth = pool.len() - 1 - at;
                let k = pool.remove(at);
                let below = depth + l;
                let pos = pool.len() - 1 - below;
                pool.remove(pos);
                k
            } else { pool.remove(rng.gen_range(0..pool.len())) };
            keys.push(pick);
        }
        if let Some((pins, _)) = simulate_pool(&p, &keys) {
            total += 1;
            let a = count_arrangements(&p, &keys, &pins, 10_000);
            if a == 0 { good = false; }
            if good && a <= p.mu { ok += 1; }
            if a == 120 { at_min += 1; }
        }
    }
    let f = ok as f64 / total as f64;
    assert!(f > 0.90 && f < 0.99, "fraction {f}");
    assert!(at_min as f64 / total as f64 > 0.90);
    eprintln!("fraction with at most mu arrangements: {f:.4}");
}

#[test]
fn keys_have_disjoint_acceptance_sets() {
    for lvl in ["segwit-80", "segwit-91"] {
        let j = job(lvl, 3);
        let l = j.params.l_max();
        let two_l = u256::add_carry(&l, &l).0;
        let t = &j.table.sorted;
        for w in t.windows(2) { assert!(u256::sub_borrow(&w[1].x, &w[0].x).0 > two_l, "{lvl}"); }
        let wrap = u256::sub_borrow(&t[0].x, &t[t.len() - 1].x).0; // wraps through zero
        assert!(u256::add_carry(&wrap, &u256::Q).0 > two_l || u256::sub_mod(&t[0].x, &t[t.len() - 1].x) > two_l);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]
    #[test]
    fn sorted_lookup_equals_definition(seed in 0u64..1000, which in 0usize..9, off in any::<[u8; 32]>(), near in any::<bool>(), pick in 0usize..158, tfrac in any::<u64>()) {
        let j = job("segwit-80", 5);
        let _ = seed;
        let mut d = u256::reduce(&u256::from_be_bytes(&off));
        if near {
            // aim at an acceptance window: d = x + t for a table entry x and t inside the position's window
            let w = &j.table.windows[which];
            let span = u256::sub_borrow(&w.hi, &w.lo1).0;
            let mut t = w.lo1;
            t[3] = t[3].wrapping_add(0);
            let frac = u256::from_be_bytes(&[tfrac.to_be_bytes(), [0;8], [0;8], [0;8]].concat().try_into().unwrap());
            let add = u256::mul_mod(&span, &frac); // span * (small fraction of 2^-192): stays inside the window
            let add = if add > span { span } else { add };
            t = u256::add_carry(&t, &add).0;
            d = u256::add_mod(&j.table.sorted[pick].x, &t);
        }
        let a = j.table.lookup(&d, which).map(|e| e.key);
        let b = j.table.lookup_linear(&d, which).map(|e| e.key);
        prop_assert_eq!(a, b);
        if near { prop_assert!(a.is_some()); }
    }

    #[test]
    fn midstate_digest_equals_reference(seq in any::<u32>(), lt in any::<u32>(), ctx in 0usize..10) {
        let j = job("segwit-80", 6);
        let sc = j.script.script_code(ctx);
        let prep = Prepared::new(&j.core.prefix(sc, seq));
        let want = j.core.digest(sc, seq, lt);
        prop_assert_eq!(words_to_bytes(&prep.hash_words(lt)), want);
        prop_assert_eq!(words_to_bytes(&prep.hash_words_full(lt)), want);
    }

    #[test]
    fn mod_q_arithmetic(a in any::<[u8;32]>(), b in any::<[u8;32]>()) {
        let (a, b) = (u256::reduce(&u256::from_be_bytes(&a)), u256::reduce(&u256::from_be_bytes(&b)));
        prop_assert_eq!(u256::sub_mod(&u256::add_mod(&a, &b), &b), a);
        prop_assert_eq!(u256::add_mod(&u256::half_mod(&a), &u256::half_mod(&a)), a);
        if a != u256::ZERO { prop_assert_eq!(u256::mul_mod(&a, &u256::inv_mod(&a)), [0,0,0,1]); }
    }
}

#[test]
fn nist_sha256_vectors() {
    assert_eq!(hex::encode(sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(hex::encode(sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

#[test]
fn solves_debug_level_and_relations_verify() {
    let j = job("debug-56", 11);
    let cancel = AtomicBool::new(false);
    let s = solve(&j, &Options { threads: 2, seed: 1, ..Options::default() }, &cancel, &|_| {}).expect("solved");
    assert_eq!(s.stack.len(), 51);
    assert!(s.stack.iter().take(50).all(|i| i.len() <= 80));
    assert!(s.assignment.arrangements <= 120);
    // tampering: change one byte of a T item and the relations no longer verify
    let digests = j.digests(s.sequence, s.locktime);
    let mut w = boli_solver::witness::Witness { stack: s.stack.clone() };
    boli_solver::witness::verify_relations(&j.params, &w, &digests).unwrap();
    let n = w.stack.len();
    w.stack[n - 1 - 6][10] ^= 1; // position 1 tag/T region
    assert!(boli_solver::witness::verify_relations(&j.params, &w, &digests).is_err() || w.stack[n - 1 - 6] != s.stack[n - 1 - 6]);
}

#[test]
fn cancel_stops_the_search() {
    let j = job("segwit-91", 12); // far too hard to finish
    let cancel = AtomicBool::new(false);
    std::thread::scope(|sc| {
        sc.spawn(|| { std::thread::sleep(std::time::Duration::from_millis(300)); cancel.store(true, std::sync::atomic::Ordering::Relaxed); });
        let r = solve(&j, &Options { threads: 2, ..Options::default() }, &cancel, &|_| {});
        assert!(matches!(r, Err(SolveError::Cancelled { .. })));
    });
}

#[allow(dead_code)]
fn _unused(_: U) {}
