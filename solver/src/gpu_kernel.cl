// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
// Search kernel for the P2WSH introspection-signature lock, written from the PQSB paper's description of a trial
// (Sections 5.2.1, 5.2.4, 8.1) and from the CPU path in search.rs. One work item is one nLockTime value for a fixed
// nSequence: it computes the top 64 bits of the BIP143 digests z_0 and z_1 (script contexts 0 and 1) from precomputed
// SHA-256 midstates and reports the trial if 2(z_1 - z_0) could lie in the position-1 window of a committed scalar.
// The test is deliberately a little wide (it never misses); the host repeats every reported trial exactly on the CPU.
//
// Build-time constants: NT0, NT1 (tail blocks per context, 1 or 2), LTW0, LTW1 (word of the tail that holds the first
// nLockTime byte), LTS0, LTS1 (byte offset inside that word, 0..3).

__constant uint K[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u };

#define ROTR(x, n) rotate((uint)(x), (uint)(32 - (n)))
#define CH(e, f, g) bitselect((g), (f), (e))
#define MAJ(a, b, c) bitselect((a), (b), ((a) ^ (c)))
#define BS0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BS1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SS0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SS1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))
#define RND(a, b, c, d, e, f, g, h, k, wv) { uint t1 = h + BS1(e) + CH(e, f, g) + (k) + (wv); uint t2 = BS0(a) + MAJ(a, b, c); d += t1; h = t1 + t2; }
#define W0(i) w[i]
#define WX(i) (w[(i) & 15] += SS1(w[((i) - 2) & 15]) + w[((i) - 7) & 15] + SS0(w[((i) - 15) & 15]))
#define R8(j, X) \
  RND(a, b, c, d, e, f, g, h, K[(j) * 8 + 0], X((j) * 8 + 0)) RND(h, a, b, c, d, e, f, g, K[(j) * 8 + 1], X((j) * 8 + 1)) \
  RND(g, h, a, b, c, d, e, f, K[(j) * 8 + 2], X((j) * 8 + 2)) RND(f, g, h, a, b, c, d, e, K[(j) * 8 + 3], X((j) * 8 + 3)) \
  RND(e, f, g, h, a, b, c, d, K[(j) * 8 + 4], X((j) * 8 + 4)) RND(d, e, f, g, h, a, b, c, K[(j) * 8 + 5], X((j) * 8 + 5)) \
  RND(c, d, e, f, g, h, a, b, K[(j) * 8 + 6], X((j) * 8 + 6)) RND(b, c, d, e, f, g, h, a, K[(j) * 8 + 7], X((j) * 8 + 7))

// One SHA-256 compression: s is the chaining value (updated), m the 16 message words.
static inline void compress(uint *s, const uint *m) {
  uint w[16];
  for (int i = 0; i < 16; i++) w[i] = m[i];
  uint a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
  R8(0, W0) R8(1, W0) R8(2, WX) R8(3, WX) R8(4, WX) R8(5, WX) R8(6, WX) R8(7, WX)
  s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

// Top 64 bits of SHA-256(SHA-256(message)) given the midstate, the tail words and the nLockTime bytes to place.
static inline ulong digest_top(__global const uint *p, uint v, const int nt, const int ltw, const int lts) {
  uint s[8], m[32];
  for (int i = 0; i < 8; i++) s[i] = p[i];
  for (int i = 0; i < 16 * nt; i++) m[i] = p[8 + i];
  if (lts == 0) { m[ltw] = v; } else { m[ltw] |= v >> (8 * lts); m[ltw + 1] |= v << (32 - 8 * lts); }
  compress(s, m);
  if (nt == 2) compress(s, m + 16);
  uint o[16];
  for (int i = 0; i < 8; i++) o[i] = s[i];
  o[8] = 0x80000000u;
  for (int i = 9; i < 15; i++) o[i] = 0;
  o[15] = 256;
  uint t[8] = { 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u };
  compress(t, o);
  return ((ulong)t[0] << 32) | (ulong)t[1];
}

// params: [0..8) midstate 0, [8..40) tail words 0, [40..48) midstate 1, [48..80) tail words 1 (nLockTime bytes zero).
// xs: top 64 bits of the sorted table values +-s_j. radius2 = 2 * radius, radius = window half-width in units of 2^192
// plus slack. bitmap: 65536 bits, one per value of the top 16 bits of the challenge that can hit at all.
__kernel void scan(__global const uint *params, __global const ulong *xs, const uint nx, const ulong radius, const ulong radius2,
                   __global const uint *bitmap, const uint lt_start, __global volatile uint *count, __global uint *hits, const uint cap) {
  const uint gid = (uint)get_global_id(0);
  const uint lt = lt_start + gid;
  // nLockTime is little-endian in the preimage; SHA-256 words are big-endian.
  const uint v = (lt << 24) | ((lt & 0xff00u) << 8) | ((lt >> 8) & 0xff00u) | (lt >> 24);
  const ulong z0 = digest_top(params, v, NT0, LTW0, LTS0);
  const ulong z1 = digest_top(params + 40, v, NT1, LTW1, LTS1);
  const ulong dd = (z1 - z0) << 1;
  const uint top = (uint)(dd >> 48);
  if (((bitmap[top >> 5] >> (top & 31)) & 1u) == 0u) return;
  const ulong lo = dd - radius;
  uint a = 0, b = nx;
  while (a < b) { uint mid = (a + b) >> 1; if (xs[mid] < lo) a = mid + 1; else b = mid; }
  const ulong x = xs[a == nx ? 0 : a];
  if (x - lo <= radius2) {
    uint idx = atomic_inc(count);
    if (idx < cap) hits[idx] = gid;
  }
}
