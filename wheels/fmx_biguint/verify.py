#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan adversarial verifier for fmx_biguint."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_biguint.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_biguint_lib.h"

typedef unsigned __int128 u128;

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t next_u64(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

static BigUint zero_big(void) {
    BigUint x;
    memset(&x, 0, sizeof(x));
    return x;
}

static BigUint from_u64(uint64_t v) {
    BigUint x = zero_big();
    assert(big_from_u64(v, &x) == BigUintErr_Ok);
    return x;
}

static BigUint from_parts(uint64_t hi, uint64_t lo) {
    BigUint x = zero_big();
    if (hi != 0) {
        x.limbs[0] = lo;
        x.limbs[1] = hi;
        x.len = 2;
    } else if (lo != 0) {
        x.limbs[0] = lo;
        x.len = 1;
    }
    return x;
}

static BigUint from_dec(const char *s) {
    BigUint x = zero_big();
    BigUintErr e = big_from_decimal(
        (const uint8_t *)s, strlen(s), &x
    );
    assert(e == BigUintErr_Ok);
    return x;
}

static void check_canonical(const BigUint *a) {
    assert(a->len >= 0 && a->len <= big_max_limbs());
    for (int64_t i = a->len; i < big_max_limbs(); i++) {
        assert(a->limbs[i] == 0);
    }
    if (a->len > 0) {
        assert(a->limbs[a->len - 1] != 0);
    }
}

static void check_zero(const BigUint *a) {
    check_canonical(a);
    assert(a->len == 0);
    assert(big_is_zero(*a) == 1);
    assert(big_bit_len(*a) == 0);
}

static void assert_eq_u64(const BigUint *a, uint64_t v) {
    check_canonical(a);
    if (v == 0) {
        assert(a->len == 0);
    } else {
        assert(a->len == 1 && a->limbs[0] == v);
    }
}

static void assert_eq_u128(const BigUint *a, u128 v) {
    check_canonical(a);
    uint64_t lo = (uint64_t)v;
    uint64_t hi = (uint64_t)(v >> 64);
    if (hi != 0) {
        assert(a->len == 2 && a->limbs[0] == lo && a->limbs[1] == hi);
    } else if (lo != 0) {
        assert(a->len == 1 && a->limbs[0] == lo);
    } else {
        assert(a->len == 0);
    }
}

static void assert_dec(const BigUint *a, const char *expected) {
    uint8_t buf[4096];
    int64_t n = -1;
    assert(big_to_decimal(*a, buf, sizeof(buf), &n) == BigUintErr_Ok);
    assert(n == (int64_t)strlen(expected));
    assert(memcmp(buf, expected, (size_t)n) == 0);
}

static void check_div_identity(BigUint a, BigUint b) {
    BigUint q = zero_big();
    BigUint r = zero_big();
    BigUint q2 = zero_big();
    BigUint r2 = zero_big();
    BigUint prod = zero_big();
    BigUint sum = zero_big();
    assert(big_div_rem(a, b, &q, &r) == BigUintErr_Ok);
    check_canonical(&q);
    check_canonical(&r);
    assert(big_cmp(r, b) < 0);
    assert(big_mul(q, b, &prod) == BigUintErr_Ok);
    assert(big_add(prod, r, &sum) == BigUintErr_Ok);
    assert(big_beq(sum, a) == 1);
    assert(big_div(a, b, &q2) == BigUintErr_Ok);
    assert(big_mod(a, b, &r2) == BigUintErr_Ok);
    assert(big_beq(q, q2) == 1);
    assert(big_beq(r, r2) == 1);
}

static void test_boundaries_and_decimal(void) {
    BigUint a = from_u64(0);
    BigUint b = from_u64(1);
    BigUint u64max = from_u64(UINT64_MAX);
    BigUint p64 = from_dec("18446744073709551616");       /* 2^64 */
    BigUint p128 = from_dec("340282366920938463463374607431768211456"); /* 2^128 */
    BigUint p128p1 = from_dec("340282366920938463463374607431768211457"); /* 2^128 + 1 */
    BigUint p128m1 = from_dec("340282366920938463463374607431768211455"); /* 2^128 - 1 */
    BigUint p256 = from_dec(
        "115792089237316195423570985008687907853269984665640564039457584007913129639936"
    );
    BigUint p3_100 = from_dec("515377520732011331036461129765621272702107522001");
    BigUint p10_100 = from_dec(
        "10000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    );

    check_zero(&a);
    assert_eq_u64(&b, 1);
    assert_eq_u64(&u64max, UINT64_MAX);
    assert(big_bit_len(b) == 1);
    assert(big_bit_len(u64max) == 64);
    assert(big_bit_len(p64) == 65);
    assert(big_bit_len(p128) == 129);
    assert(big_bit_len(p128m1) == 128);
    assert(big_bit_len(p256) == 257);

    assert_dec(&a, "0");
    assert_dec(&u64max, "18446744073709551615");
    assert_dec(&p64, "18446744073709551616");
    assert_dec(&p128, "340282366920938463463374607431768211456");
    assert_dec(&p256,
        "115792089237316195423570985008687907853269984665640564039457584007913129639936");
    assert_dec(&p3_100, "515377520732011331036461129765621272702107522001");
    assert_dec(&p10_100,
        "10000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");

    check_canonical(&p128);
    assert(p128.len == 3 && p128.limbs[0] == 0 && p128.limbs[1] == 0 && p128.limbs[2] == 1);
    check_canonical(&p128p1);
    assert(p128p1.len == 3 && p128p1.limbs[0] == 1 && p128p1.limbs[1] == 0 && p128p1.limbs[2] == 1);

    // Decimal overflow beyond 8192-bit capacity is rejected cleanly.
    char huge_dec[5001];
    memset(huge_dec, '9', 5000);
    huge_dec[5000] = '\0';
    BigUint huge_out = from_u64(7);
    assert(big_from_decimal((const uint8_t *)huge_dec, 5000, &huge_out) ==
           BigUintErr_CapacityExceeded);
    check_zero(&huge_out);

    // Leading zeros are accepted and normalized.
    BigUint lead = from_dec("00000000000000000000000000123");
    assert_eq_u64(&lead, 123);
    BigUint allzero = from_dec("0000000000000000000000000000000000");
    check_zero(&allzero);

    // Invalid decimal strings are rejected with typed error and zeroed output.
    const char *bad[] = {
        "", "-1", "+1", " 1", "1 ", "12a", "0x10", "1.0", "18446744073709551616x", "\xff"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        BigUint out = from_u64(77);
        BigUintErr e = big_from_decimal(
            (const uint8_t *)bad[i], strlen(bad[i]), &out
        );
        if (strcmp(bad[i], "\xff") == 0) {
            e = big_from_decimal((const uint8_t *)bad[i], 1, &out);
        }
        assert(e == BigUintErr_InvalidDecimal);
        check_zero(&out);
    }

    // to_decimal buffer-too-small rejection.
    uint8_t tiny[2] = {0xAA, 0xBB};
    int64_t out_len = 99;
    assert(big_to_decimal(p128, tiny, sizeof(tiny), &out_len) == BigUintErr_BufferTooSmall);
    assert(out_len == 0);
    assert(tiny[0] == 0xAA && tiny[1] == 0xBB);
    assert(big_to_decimal(a, tiny, 0, &out_len) == BigUintErr_BufferTooSmall);
    assert(out_len == 0);

    // Comparison predicates.
    assert(big_cmp(a, b) < 0);
    assert(big_cmp(b, a) > 0);
    assert(big_cmp(b, b) == 0);
    assert(big_cmp(p128m1, p128) < 0);
    assert(big_beq(p64, p64) == 1);
    assert(big_beq(p64, p128) == 0);
    assert(big_ble(a, b) == 1);
    assert(big_ble(b, b) == 1);
    assert(big_ble(b, a) == 0);
}

static void test_arith_and_chains(void) {
    BigUint one = from_u64(1);
    BigUint max64 = from_u64(UINT64_MAX);
    BigUint a, out, tmp;

    // 0 + 0, identity, u64::MAX + 1 == 2^64 carry chain.
    assert(big_add(from_u64(0), from_u64(0), &out) == BigUintErr_Ok);
    check_zero(&out);
    assert(big_add(max64, one, &out) == BigUintErr_Ok);
    assert(out.len == 2 && out.limbs[0] == 0 && out.limbs[1] == 1);
    assert_dec(&out, "18446744073709551616");

    // 2^64 - 1 borrow and sub_sat truncated semantics (Lean Nat.sub).
    BigUint p64 = out;
    assert(big_sub_sat(p64, max64, &out) == BigUintErr_Ok);
    assert_eq_u64(&out, 1);
    assert(big_sub_sat(max64, p64, &out) == BigUintErr_Ok);
    check_zero(&out);
    assert(big_sub_sat(max64, max64, &out) == BigUintErr_Ok);
    check_zero(&out);
    assert(big_sub_sat(from_u64(0), from_u64(0), &out) == BigUintErr_Ok);
    check_zero(&out);

    // sub_checked rejects underflow.
    out = from_u64(55);
    assert(big_sub_checked(from_u64(3), from_u64(5), &out) == BigUintErr_Underflow);
    check_zero(&out);
    assert(big_sub_checked(p64, from_u64(2), &out) == BigUintErr_Ok);
    assert_dec(&out, "18446744073709551614");
    assert(big_sub_checked(from_u64(9), from_u64(9), &out) == BigUintErr_Ok);
    check_zero(&out);

    // (2^64 - 1)^2 == 2^128 - 2^65 + 1 (mul64 64x64 -> 128 edge).
    assert(big_mul(max64, max64, &out) == BigUintErr_Ok);
    check_canonical(&out);
    assert(out.len == 2 && out.limbs[0] == 1 && out.limbs[1] == UINT64_MAX - 1);
    assert_dec(&out, "340282366920938463426481119284349108225");

    // Limb-boundary shift carry/borrow chains.
    assert(big_shl(from_u64(UINT64_MAX), 1, &out) == BigUintErr_Ok);
    check_canonical(&out);
    assert(out.len == 2 && out.limbs[0] == UINT64_MAX - 1 && out.limbs[1] == 1);
    assert(big_shr(out, 1, &tmp) == BigUintErr_Ok);
    assert_eq_u64(&tmp, UINT64_MAX);

    // 2^4096 - 1: 64 limbs of all-ones; +1 carry chain; -1 borrow chain.
    BigUint pow4096 = from_u64(1);
    assert(big_shl(pow4096, 4096, &out) == BigUintErr_Ok);
    BigUint all_ones = zero_big();
    assert(big_sub_sat(out, one, &all_ones) == BigUintErr_Ok);
    check_canonical(&all_ones);
    assert(all_ones.len == 64);
    for (int i = 0; i < 64; i++) {
        assert(all_ones.limbs[i] == UINT64_MAX);
    }
    assert(big_bit_len(all_ones) == 4096);
    assert(big_add(all_ones, one, &tmp) == BigUintErr_Ok);
    assert(tmp.len == 65 && tmp.limbs[64] == 1);
    for (int i = 0; i < 64; i++) {
        assert(tmp.limbs[i] == 0);
    }
    assert(big_sub_sat(tmp, one, &a) == BigUintErr_Ok);
    assert(big_beq(a, all_ones) == 1);

    // Full sustained 128-bit carry chain: (2^128 - 1) + 1 == 2^128.
    BigUint p128m1 = from_dec("340282366920938463463374607431768211455");
    assert(big_add(p128m1, one, &out) == BigUintErr_Ok);
    assert(out.len == 3 && out.limbs[0] == 0 && out.limbs[1] == 0 && out.limbs[2] == 1);

    // Multiplication and addition round-trip on a 2-limb value.
    BigUint x = from_u64(0x123456789abcdef0ULL);
    BigUint y = from_u64(0xfedcba9876543210ULL);
    assert(big_mul(x, y, &out) == BigUintErr_Ok);
    check_canonical(&out);
    u128 prod = (u128)0x123456789abcdef0ULL * (u128)0xfedcba9876543210ULL;
    assert_eq_u128(&out, prod);
    BigUint zero = from_u64(0);
    assert(big_mul(x, zero, &out) == BigUintErr_Ok);
    check_zero(&out);
    assert(big_mul(zero, y, &out) == BigUintErr_Ok);
    check_zero(&out);

    // Multi-limb schoolbook multiplication against known decimal vectors.
    BigUint p128m1_mul = from_dec("340282366920938463463374607431768211455");
    assert(big_mul(p128m1_mul, p128m1_mul, &out) == BigUintErr_Ok);
    assert_dec(
        &out,
        "115792089237316195423570985008687907852589419931798687112530834793049593217025"
    );

    BigUint p256m1 = from_dec(
        "115792089237316195423570985008687907853269984665640564039457584007913129639935"
    );
    BigUint p256p1 = from_dec(
        "115792089237316195423570985008687907853269984665640564039457584007913129639937"
    );
    assert(big_mul(p256m1, p256p1, &out) == BigUintErr_Ok);
    assert_dec(&out,
        "13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095");

    // 10^100 * 10^100 == 10^200
    BigUint p10_100 = from_dec(
        "10000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    );
    assert(big_mul(p10_100, p10_100, &out) == BigUintErr_Ok);
    char exp200[202];
    exp200[0] = '1';
    memset(exp200 + 1, '0', 200);
    exp200[201] = '\0';
    assert_dec(&out, exp200);

    // 256-bit pseudo-random products round-trip through division.
    for (int iter = 0; iter < 50; iter++) {
        BigUint fa = from_parts(next_u64(), next_u64());
        BigUint fb = from_parts(next_u64() | 1ULL, next_u64());
        BigUint fp = zero_big();
        BigUint fq = zero_big();
        BigUint fr = zero_big();
        assert(big_mul(fa, fb, &fp) == BigUintErr_Ok);
        check_canonical(&fp);
        assert(big_div_rem(fp, fa, &fq, &fr) == BigUintErr_Ok);
        assert(big_beq(fq, fb) == 1);
        check_zero(&fr);
    }
}

static void test_shifts_and_bitlen(void) {
    BigUint one = from_u64(1);
    BigUint out, back;

    for (uint64_t k = 0; k <= 130; k++) {
        assert(big_shl(one, k, &out) == BigUintErr_Ok);
        check_canonical(&out);
        assert(big_bit_len(out) == (int64_t)k + 1);
        assert(big_shr(out, k, &back) == BigUintErr_Ok);
        assert(big_beq(back, one) == 1);
    }
    assert(big_shl(one, 63, &out) == BigUintErr_Ok);
    assert(out.len == 1 && out.limbs[0] == 0x8000000000000000ULL);
    assert(big_shl(one, 64, &out) == BigUintErr_Ok);
    assert(out.len == 2 && out.limbs[0] == 0 && out.limbs[1] == 1);
    assert(big_shl(one, 128, &out) == BigUintErr_Ok);
    assert(out.len == 3 && out.limbs[2] == 1 && out.limbs[0] == 0 && out.limbs[1] == 0);
    assert(big_shl(one, 8191, &out) == BigUintErr_Ok);
    check_canonical(&out);
    assert(out.len == 128 && out.limbs[127] == 0x8000000000000000ULL);
    assert(big_bit_len(out) == 8192);

    // Capacity gates.
    BigUint err_out = from_u64(9);
    assert(big_shl(one, 8192, &err_out) == BigUintErr_CapacityExceeded);
    check_zero(&err_out);
    assert(big_shl(one, 1000000, &err_out) == BigUintErr_CapacityExceeded);
    check_zero(&err_out);
    assert(big_shl(from_u64(0), 1000000, &err_out) == BigUintErr_Ok);
    check_zero(&err_out);

    // Right shifts beyond bit length yield zero.
    assert(big_shr(one, 8191, &out) == BigUintErr_Ok);
    assert_eq_u64(&out, 0);
    assert(big_shr(from_u64(0), 5, &out) == BigUintErr_Ok);
    check_zero(&out);
    assert(big_shr(from_u64(1), 0, &out) == BigUintErr_Ok);
    assert_eq_u64(&out, 1);

    // Shift by limb-multiple across multi-limb data.
    BigUint v = from_dec("340282366920938463463374607431768211455"); /* 2^128 - 1 */
    assert(big_shl(v, 64, &out) == BigUintErr_Ok);
    assert(out.len == 3 && out.limbs[0] == 0 && out.limbs[1] == UINT64_MAX &&
           out.limbs[2] == UINT64_MAX);
    assert(big_shr(out, 64, &back) == BigUintErr_Ok);
    assert(big_beq(back, v) == 1);
}

static void test_div_rem(void) {
    BigUint zero = from_u64(0);
    BigUint one = from_u64(1);
    BigUint a, b, q, r;

    // Division by zero is rejected on every entrypoint.
    assert(big_div_rem(from_u64(123), zero, &q, &r) == BigUintErr_DivisionByZero);
    check_zero(&q);
    check_zero(&r);
    q = from_u64(9);
    assert(big_div(from_u64(123), zero, &q) == BigUintErr_DivisionByZero);
    check_zero(&q);
    r = from_u64(9);
    assert(big_mod(from_u64(123), zero, &r) == BigUintErr_DivisionByZero);
    check_zero(&r);

    // 0 / b == 0, a / 1 == a, a % 1 == 0.
    assert(big_div_rem(zero, from_u64(7), &q, &r) == BigUintErr_Ok);
    check_zero(&q);
    check_zero(&r);
    a = from_dec("340282366920938463463374607431768211455");
    assert(big_div_rem(a, one, &q, &r) == BigUintErr_Ok);
    assert(big_beq(q, a) == 1);
    check_zero(&r);
    assert(big_mod(a, one, &r) == BigUintErr_Ok);
    check_zero(&r);

    // a < b => q == 0, r == a.
    a = from_u64(17);
    b = from_u64(100);
    assert(big_div_rem(a, b, &q, &r) == BigUintErr_Ok);
    check_zero(&q);
    assert(big_beq(r, a) == 1);
    assert(big_div_rem(a, a, &q, &r) == BigUintErr_Ok);
    assert_eq_u64(&q, 1);
    check_zero(&r);

    // (2^128 - 1) = (2^64 - 1) * (2^64 + 1)
    a = from_dec("340282366920938463463374607431768211455");
    b = from_u64(UINT64_MAX);
    assert(big_div_rem(a, b, &q, &r) == BigUintErr_Ok);
    check_canonical(&q);
    assert(q.len == 2 && q.limbs[0] == 1 && q.limbs[1] == 1);
    check_zero(&r);

    // Exact large division: (2^8192 - 1) / (2^4096 + 1) == 2^4096 - 1.
    BigUint p4096 = zero_big();
    assert(big_shl(one, 4096, &p4096) == BigUintErr_Ok);
    BigUint p4096m1 = zero_big();
    assert(big_sub_sat(p4096, one, &p4096m1) == BigUintErr_Ok);
    BigUint d = zero_big();
    assert(big_add(p4096, one, &d) == BigUintErr_Ok);
    BigUint maxv = zero_big();
    assert(big_mul(p4096m1, d, &maxv) == BigUintErr_Ok);
    check_canonical(&maxv);
    assert(maxv.len == 128 && big_bit_len(maxv) == 8192);
    assert(maxv.limbs[0] == UINT64_MAX && maxv.limbs[127] == UINT64_MAX);
    assert(big_div_rem(maxv, d, &q, &r) == BigUintErr_Ok);
    assert(big_beq(q, p4096m1) == 1);
    check_zero(&r);

    // Capacity overflow on max + 1 and max * 2.
    BigUint out = from_u64(9);
    assert(big_add(maxv, one, &out) == BigUintErr_CapacityExceeded);
    check_zero(&out);
    out = from_u64(9);
    assert(big_mul(maxv, from_u64(2), &out) == BigUintErr_CapacityExceeded);
    check_zero(&out);
}

static void test_pow(void) {
    BigUint zero = from_u64(0);
    BigUint one = from_u64(1);
    BigUint two = from_u64(2);
    BigUint out, exp;

    // 0^0 == 1 per Lean Nat.pow; a^0 == 1; 0^n == 0 (n > 0); 1^n == 1.
    exp = from_u64(0);
    assert(big_pow(zero, exp, &out) == BigUintErr_Ok);
    assert_eq_u64(&out, 1);
    assert(big_pow(from_u64(12345), exp, &out) == BigUintErr_Ok);
    assert_eq_u64(&out, 1);
    exp = from_u64(7);
    assert(big_pow(zero, exp, &out) == BigUintErr_Ok);
    check_zero(&out);
    assert(big_pow(one, exp, &out) == BigUintErr_Ok);
    assert_eq_u64(&out, 1);

    // 3^100 known decimal vector.
    exp = from_dec("100");
    BigUint three = from_u64(3);
    assert(big_pow(three, exp, &out) == BigUintErr_Ok);
    assert_dec(&out, "515377520732011331036461129765621272702107522001");

    // 2^256 known decimal vector.
    exp = from_dec("256");
    assert(big_pow(two, exp, &out) == BigUintErr_Ok);
    assert_dec(&out,
        "115792089237316195423570985008687907853269984665640564039457584007913129639936");

    // 2^4096 matches left shift.
    exp = from_dec("4096");
    assert(big_pow(two, exp, &out) == BigUintErr_Ok);
    BigUint shifted = zero_big();
    assert(big_shl(one, 4096, &shifted) == BigUintErr_Ok);
    assert(big_beq(out, shifted) == 1);

    // 2^8191 reports exactly 8192 bits; 2^8192 exceeds capacity.
    exp = from_dec("8191");
    assert(big_pow(two, exp, &out) == BigUintErr_Ok);
    assert(big_bit_len(out) == 8192);
    assert(out.len == 128 && out.limbs[127] == 0x8000000000000000ULL);

    exp = from_dec("8192");
    out = from_u64(5);
    assert(big_pow(two, exp, &out) == BigUintErr_CapacityExceeded);
    check_zero(&out);

    // Huge exponent rejects quickly via capacity gate (base >= 2).
    exp = zero_big();
    assert(big_shl(one, 1000, &exp) == BigUintErr_Ok);
    assert(big_pow(two, exp, &out) == BigUintErr_CapacityExceeded);
    check_zero(&out);
}

static void test_random_reference(void) {
    for (int iter = 0; iter < 300; iter++) {
        uint64_t x = next_u64();
        uint64_t y = next_u64();
        BigUint bx = from_u64(x);
        BigUint by = from_u64(y);
        BigUint out = zero_big();

        u128 sum = (u128)x + (u128)y;
        assert(big_add(bx, by, &out) == BigUintErr_Ok);
        assert_eq_u128(&out, sum);
        u128 prod = (u128)x * (u128)y;
        assert(big_mul(bx, by, &out) == BigUintErr_Ok);
        assert_eq_u128(&out, prod);
        assert(big_sub_sat(bx, by, &out) == BigUintErr_Ok);
        assert_eq_u128(&out, x >= y ? (u128)(x - y) : (u128)0);
        if (x >= y) {
            assert(big_sub_checked(bx, by, &out) == BigUintErr_Ok);
            assert_eq_u128(&out, (u128)(x - y));
        } else {
            assert(big_sub_checked(bx, by, &out) == BigUintErr_Underflow);
            check_zero(&out);
        }
        assert(big_cmp(bx, by) == (x < y ? -1 : (x > y ? 1 : 0)));
        assert(big_beq(bx, by) == (x == y));
        assert(big_ble(bx, by) == (x <= y));
    }

    // 128-bit division reference against compiler __int128.
    for (int iter = 0; iter < 200; iter++) {
        u128 x = ((u128)next_u64() << 64) | next_u64();
        u128 y = ((u128)next_u64() << 64) | next_u64();
        if (y == 0) {
            y = 1;
        }
        BigUint bx = from_parts((uint64_t)(x >> 64), (uint64_t)x);
        BigUint by = from_parts((uint64_t)(y >> 64), (uint64_t)y);
        BigUint q = zero_big();
        BigUint r = zero_big();
        assert(big_div_rem(bx, by, &q, &r) == BigUintErr_Ok);
        assert_eq_u128(&q, x / y);
        assert_eq_u128(&r, x % y);
        check_div_identity(bx, by);
    }
}

static void test_random_decimal_multilimb(void) {
    char digits[310];
    uint8_t formatted[310];

    for (int iter = 0; iter < 40; iter++) {
        int len = 1 + (int)(next_u64() % 300);
        digits[0] = (char)('1' + (next_u64() % 9));
        for (int i = 1; i < len; i++) {
            digits[i] = (char)('0' + (next_u64() % 10));
        }
        digits[len] = '\0';

        BigUint a = from_dec(digits);
        check_canonical(&a);
        int64_t out_len = 0;
        assert(big_to_decimal(a, formatted, sizeof(formatted), &out_len) == BigUintErr_Ok);
        assert(out_len == len);
        assert(memcmp(formatted, digits, (size_t)len) == 0);

        BigUint b = from_u64(next_u64() | 1ULL);
        check_div_identity(a, b);

        if (len >= 2) {
            BigUint divisor = from_dec(digits + len / 2);
            if (!big_is_zero(divisor)) {
                check_div_identity(a, divisor);
            }
        }
    }
}

static void test_corrupted_c_abi_inputs(void) {
    BigUint one = from_u64(1);
    BigUint out = from_u64(7);
    BigUint bad = zero_big();
    int64_t n = 99;
    uint8_t buf[64];

    // Corrupted len values must be rejected before any limb indexing.
    int64_t bad_lens[4] = {-1, big_max_limbs() + 1, 1000000, -1000000};
    for (int i = 0; i < 4; i++) {
        bad = zero_big();
        bad.len = bad_lens[i];
        bad.limbs[0] = 0xDEADBEEFULL;

        out = from_u64(7);
        assert(big_add(bad, one, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);
        out = from_u64(7);
        assert(big_add(one, bad, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);
        out = from_u64(7);
        assert(big_sub_sat(bad, one, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);
        out = from_u64(7);
        assert(big_sub_checked(one, bad, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);
        out = from_u64(7);
        assert(big_mul(one, bad, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);
        out = from_u64(7);
        assert(big_pow(bad, one, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);
        out = from_u64(7);
        assert(big_pow(one, bad, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);
        out = from_u64(7);
        assert(big_shl(bad, 1, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);
        out = from_u64(7);
        assert(big_shr(bad, 1, &out) == BigUintErr_CapacityExceeded);
        check_zero(&out);

        BigUint q = from_u64(9);
        BigUint r = from_u64(9);
        assert(big_div_rem(bad, one, &q, &r) == BigUintErr_CapacityExceeded);
        check_zero(&q);
        check_zero(&r);
        q = from_u64(9);
        r = from_u64(9);
        assert(big_div_rem(one, bad, &q, &r) == BigUintErr_CapacityExceeded);
        check_zero(&q);
        check_zero(&r);
        q = from_u64(9);
        assert(big_div(one, bad, &q) == BigUintErr_CapacityExceeded);
        check_zero(&q);
        r = from_u64(9);
        assert(big_mod(one, bad, &r) == BigUintErr_CapacityExceeded);
        check_zero(&r);

        n = 99;
        memset(buf, 0xAA, sizeof(buf));
        assert(big_to_decimal(bad, buf, sizeof(buf), &n) == BigUintErr_CapacityExceeded);
        assert(n == 0);

        assert(big_cmp(bad, one) == 0);
        assert(big_cmp(one, bad) == 0);
        assert(big_beq(bad, bad) == 0);
        assert(big_ble(bad, one) == 0);
        assert(big_is_zero(bad) == 0);
        assert(big_bit_len(bad) == 0);
    }

    // Non-canonical zero divisors (e.g. [0, 0] with len=2) are normalized and
    // rejected as DivisionByZero instead of dividing by a bogus value.
    BigUint z = zero_big();
    z.len = 2;
    z.limbs[0] = 0;
    z.limbs[1] = 0;
    BigUint q = from_u64(9);
    BigUint r = from_u64(9);
    assert(big_div_rem(from_u64(123), z, &q, &r) == BigUintErr_DivisionByZero);
    check_zero(&q);
    check_zero(&r);
    q = from_u64(9);
    assert(big_div(from_u64(123), z, &q) == BigUintErr_DivisionByZero);
    check_zero(&q);
    r = from_u64(9);
    assert(big_mod(from_u64(123), z, &r) == BigUintErr_DivisionByZero);
    check_zero(&r);

    // Non-canonical non-zero inputs are normalized to canonical values.
    BigUint nc_a = zero_big();
    nc_a.len = 2;
    nc_a.limbs[0] = 123;
    nc_a.limbs[1] = 0;
    BigUint nc_b = zero_big();
    nc_b.len = 2;
    nc_b.limbs[0] = 5;
    nc_b.limbs[1] = 0;
    q = zero_big();
    r = zero_big();
    assert(big_div_rem(nc_a, nc_b, &q, &r) == BigUintErr_Ok);
    assert_eq_u64(&q, 24);
    assert_eq_u64(&r, 3);
    assert(big_add(nc_a, nc_b, &out) == BigUintErr_Ok);
    assert_eq_u64(&out, 128);
    assert(big_is_zero(z) == 1);
    assert(big_bit_len(z) == 0);

    // Trailing garbage beyond len is ignored/cleared on load.
    BigUint dirty = zero_big();
    dirty.len = 1;
    dirty.limbs[0] = 5;
    dirty.limbs[1] = 0xFFFFFFFFFFFFFFFFULL;
    assert(big_cmp(dirty, from_u64(5)) == 0);
    assert(big_add(dirty, one, &out) == BigUintErr_Ok);
    assert_eq_u64(&out, 6);
    n = 99;
    assert(big_to_decimal(dirty, buf, sizeof(buf), &n) == BigUintErr_Ok);
    assert(n == 1 && buf[0] == '5');
}

int main(void) {
    test_boundaries_and_decimal();
    test_arith_and_chains();
    test_shifts_and_bitlen();
    test_div_rem();
    test_pow();
    test_random_reference();
    test_random_decimal_multilimb();
    test_corrupted_c_abi_inputs();

    printf("[fmx_biguint] PASS: boundaries, u64::MAX/2^64/2^128+, carry/borrow chains, "
           "div-by-zero, invalid decimal, pow/shl/shr, round-trip invariants\n");
    return 0;
}
"""


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_biguint wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_biguint_") as td:
        work = Path(td)
        diag = work / "fmx_biguint.diag"
        emit_prefix = work / "fmx_biguint_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        host_c = work / "host_c.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = work / "host_c"
        run(
            [
                *cc,
                "-std=c23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{work}",
                f"-I{args.runtime_dir}",
                str(host_c),
                str(emit_prefix.with_suffix(".c")),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        out = run([str(host_bin)], cwd=work, env=env)
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
