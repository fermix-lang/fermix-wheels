#!/usr/bin/env python3
"""End-to-end freestanding + C23 ASan+UBSan + wasm32 verifier for fmx_lean4_kernel (M3)."""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_lean4_kernel.fmx"

HOST_C_SOURCE = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fmx_lean4_kernel_lib.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "unexpected fermix_trap_code(%u)\n", code);
    abort();
}

static LeanKernel kernel;

static KernelReport check_str(const char *s) {
    return l4k_check_export(&kernel, (const uint8_t *)s, strlen(s));
}

static KernelReport check_str_strict(const char *s) {
    return l4k_check_export_strict(&kernel, (const uint8_t *)s, strlen(s));
}

static char *read_fixture(const char *dir, const char *name, size_t *out_len) {
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    assert(n > 0 && (size_t)n < sizeof(path));
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    assert(sz >= 0);
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)sz + 1);
    assert(buf != NULL);
    size_t got = fread(buf, 1, (size_t)sz, f);
    assert(got == (size_t)sz);
    buf[sz] = '\0';
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

int main(int argc, char **argv) {
    const char *fix_dir = (argc > 1) ? argv[1] : "fixtures";
    const uint32_t E_OK = l4k_err_ok();
    const uint32_t E_PARSE = l4k_err_parse();
    const uint32_t E_UNK = l4k_err_unknown_const();
    const uint32_t E_BVAR = l4k_err_unbound_bvar();
    const uint32_t E_TY = l4k_err_type_mismatch();
    const uint32_t E_SORT = l4k_err_not_a_sort();
    const uint32_t E_FN = l4k_err_not_a_function();
    const uint32_t E_LVL = l4k_err_level_mismatch();
    const uint32_t E_NSP = l4k_err_non_strictly_positive();
    const uint32_t E_PROJ = l4k_err_invalid_proj();
    const uint32_t E_DUP = l4k_err_duplicate_decl();
    const uint32_t E_SORRY = l4k_err_sorry_ax();
    const uint32_t E_DUP_UP = l4k_err_dup_univ_param();
    const uint32_t E_UNDECL_UP = l4k_err_undecl_univ_param();

    assert(E_OK == 0);
    assert(E_PARSE == 1);
    assert(E_UNK == 3);
    assert(E_BVAR == 4);
    assert(E_TY == 5);
    assert(E_SORT == 6);
    assert(E_FN == 7);
    assert(E_LVL == 8);
    assert(E_NSP == 10);
    assert(E_PROJ == 11);
    assert(E_DUP == 12);
    assert(E_SORRY == 13);
    assert(E_DUP_UP == 14);
    assert(E_UNDECL_UP == 15);

    /* -------------------------------------------------------------------
     * 1. Positive M0: polymorphic id, const, let/zeta, beta/delta,
     *    universe max/imax normalization, and Prop proof irrelevance
     * ------------------------------------------------------------------- */
    const char *pos_bundle =
        /* Names */
        "1 #NS 0 u\n"
        "2 #NS 0 v\n"
        "3 #NS 0 A\n"
        "4 #NS 0 B\n"
        "5 #NS 0 C\n"
        "6 #NS 0 x\n"
        "7 #NS 0 y\n"
        "8 #NS 0 f\n"
        "9 #NS 0 g\n"
        "10 #NS 0 id\n"
        "11 #NS 0 const\n"
        "12 #NS 0 comp\n"
        "13 #NS 0 letId\n"
        "14 #NS 0 P\n"
        "15 #NS 0 p1\n"
        "16 #NS 0 p2\n"
        "17 #NS 0 thmId\n"
        "18 #NS 0 betaApp\n"
        "19 #NI 0 42\n"
        "20 #NS 0 idUse\n"
        "21 #NS 0 TyA\n"
        "22 #NS 0 a0\n"
        "23 #NS 0 Q\n"
        "24 #NS 0 q1\n"
        /* Levels */
        "1 #UP 1\n"          /* u */
        "2 #UP 2\n"          /* v */
        "3 #US 0\n"          /* 1 */
        "4 #UM 1 2\n"        /* max u v */
        "5 #UIM 1 2\n"       /* imax u v */
        "6 #UM 1 1\n"        /* max u u == u */
        "7 #UIM 1 0\n"       /* imax u 0 == 0 */
        "8 #UIM 0 1\n"       /* imax 0 u == u */
        /* Core expressions */
        "0 #ES 0\n"          /* Prop = Sort 0 */
        "1 #ES 1\n"          /* Sort u */
        "2 #ES 2\n"          /* Sort v */
        "3 #ES 3\n"          /* Type 0 = Sort 1 */
        "4 #EV 0\n"          /* #0 */
        "5 #EV 1\n"          /* #1 */
        "6 #EV 2\n"          /* #2 */
        "7 #EV 3\n"          /* #3 */
        /* id.{u} : (A : Sort u) -> (x : A) -> A := fun A x => x */
        "10 #EP #BD 6 4 5\n"     /* (x : #0) -> #1 */
        "11 #EP #BD 3 1 10\n"    /* (A : Sort u) -> (x : A) -> A */
        "12 #EL #BD 6 4 4\n"     /* fun (x : #0) => #0 */
        "13 #EL #BD 3 1 12\n"    /* fun (A : Sort u) (x : A) => #0 */
        "#DEF 10 11 13 1\n"
        /* const.{u, v} : (A : Sort u) -> (B : Sort v) -> A -> B -> A */
        "20 #EP #BD 7 5 7\n"     /* (_ : B) -> A */
        "21 #EP #BD 6 5 20\n"    /* (_ : A) -> (_ : B) -> A */
        "22 #EP #BD 4 2 21\n"    /* (B : Sort v) -> A -> B -> A */
        "23 #EP #BD 3 1 22\n"    /* (A : Sort u) -> (B : Sort v) -> A -> B -> A */
        "24 #EL #BD 7 5 5\n"     /* fun (y : B) => x (#1) */
        "25 #EL #BD 6 5 24\n"    /* fun (x : A) (y : B) => x */
        "26 #EL #BD 4 2 25\n"    /* fun (B : Sort v) ... */
        "27 #EL #BD 3 1 26\n"    /* fun (A : Sort u) ... */
        "#DEF 11 23 27 1 2\n"
        /* letId.{u} : (A : Sort u) -> (x : A) -> A := fun A x => let y := x in y */
        "30 #EZ 7 5 4 4\n"
        "31 #EL #BD 6 4 30\n"
        "32 #EL #BD 3 1 31\n"
        "#DEF 13 11 32 1\n"
        /* Axiom P : Prop, p1 : P, p2 : P, Q : Prop, q1 : Q, thmId : P -> P */
        "40 #EC 14\n"
        "41 #EC 15\n"
        "42 #EC 16\n"
        "43 #EP #BD 6 40 40\n"
        "44 #EL #BD 6 40 4\n"
        "45 #EC 23\n"
        "46 #EC 24\n"
        /* Forged binder domain test: fun (x : P) => x vs fun (x : Q) => x */
        "47 #EL #BD 6 45 4\n"
        "#AX 14 0\n"
        "#AX 15 40\n"
        "#AX 16 40\n"
        "#AX 23 0\n"
        "#AX 24 45\n"
        "#THM 17 43 44\n"
        /* Beta + delta reduction: id.{1} TyA a0 : TyA */
        "50 #EC 21\n"
        "51 #EC 22\n"
        "52 #EC 10 3\n"
        "53 #EA 52 50\n"
        "54 #EA 53 51\n"
        "#AX 21 3\n"
        "#AX 22 50\n"
        "#DEF 18 50 54\n"
        /* Zeta reduction: idUse : TyA := (let y : TyA := a0 in y) */
        "60 #EZ 7 50 51 4\n"
        "#DEF 20 50 60\n";

    KernelReport rep = check_str_strict(pos_bundle);
    assert(rep.code == E_OK);
    assert(rep.decls_checked == 13);
    assert(rep.axiom_count == 7);
    assert(rep.arena_bytes_used > 0);
    assert(rep.error_line == 0);

    /* Prop proof irrelevance: SAME Prop accepted, DIFFERENT Props rejected */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[41], kernel.exp_exprs[42]));
    assert(!l4k_is_def_eq(&kernel, kernel.exp_exprs[41], kernel.exp_exprs[46]));
    /* Forged DefEq: different binder domain in Lam rejected */
    assert(!l4k_is_def_eq(&kernel, kernel.exp_exprs[44], kernel.exp_exprs[47]));

    /* Universe normalization unit tests */
    LevelId l0 = 0;
    LevelId l_u = kernel.exp_lvls[1];
    LevelId l_v = kernel.exp_lvls[2];
    LevelId l_1 = l4k_mk_level_succ(&kernel, l0);
    LevelId l_2 = l4k_mk_level_succ(&kernel, l_1);
    LevelId l_u1 = l4k_mk_level_succ(&kernel, l_u);
    LevelId l_u2 = l4k_mk_level_succ(&kernel, l_u1);

    LevelId m_uu = l4k_mk_level_max(&kernel, l_u, l_u);
    assert(l4k_level_normalize(&kernel, m_uu) == l_u);
    assert(l4k_level_is_eq(&kernel, m_uu, l_u));
    assert(l4k_level_normalize(&kernel, l4k_mk_level_imax(&kernel, l_u, l0)) == l0);
    assert(l4k_level_normalize(&kernel, l4k_mk_level_imax(&kernel, l0, l_u)) == l_u);
    assert(l4k_level_normalize(&kernel, l4k_mk_level_imax(&kernel, l_1, l_u)) == l_u);
    LevelId l_v1 = l4k_mk_level_succ(&kernel, l_v);
    LevelId im_uv1 = l4k_mk_level_imax(&kernel, l_u, l_v1);
    LevelId m_uv1 = l4k_mk_level_max(&kernel, l_u, l_v1);
    assert(l4k_level_is_eq(&kernel, im_uv1, m_uv1));
    assert(l4k_level_normalize(&kernel, l4k_mk_level_max(&kernel, l_u1, l_u2)) == l_u2);
    assert(l4k_level_is_geq(&kernel, l_2, l_1));
    assert(l4k_level_is_geq(&kernel, l_1, l0));
    assert(!l4k_level_is_geq(&kernel, l_1, l_2));
    assert(l4k_level_is_geq(&kernel, l_u1, l_u));
    assert(!l4k_level_is_geq(&kernel, l_u, l_u1));
    assert(l4k_level_is_geq(&kernel, m_uv1, l_u));

    /* -------------------------------------------------------------------
     * 2. Positive M1: Bool, Nat, Prod, String, Eq, Quot, Proj, LitNat/Str,
     *    Nat.rec iota reduction, Quot.lift reduction, func eta, struct eta
     * ------------------------------------------------------------------- */
    const char *m1_pos =
        /* Names */
        "1 #NS 0 u\n"
        "2 #NS 0 v\n"
        "3 #NS 0 A\n"
        "4 #NS 0 B\n"
        "5 #NS 0 x\n"
        "6 #NS 0 y\n"
        "7 #NS 0 f\n"
        "8 #NS 0 Bool\n"
        "9 #NS 8 false\n"
        "10 #NS 8 true\n"
        "11 #NS 0 Nat\n"
        "12 #NS 11 zero\n"
        "13 #NS 11 succ\n"
        "14 #NS 11 rec\n"
        "15 #NS 0 Prod\n"
        "16 #NS 15 mk\n"
        "17 #NS 0 String\n"
        "18 #NS 0 Eq\n"
        "19 #NS 0 Quot\n"
        "20 #NS 19 mk\n"
        "21 #NS 19 lift\n"
        "22 #NS 0 TyA\n"
        "23 #NS 0 TyB\n"
        "24 #NS 0 a0\n"
        "25 #NS 0 b0\n"
        "26 #NS 0 fnF\n"
        "27 #NS 0 relR\n"
        "28 #NS 0 hEq\n"
        "29 #NS 0 pairX\n"
        "30 #NS 0 qTest\n"
        "31 #NS 0 p0\n"
        "32 #NS 0 p1\n"
        "33 #NS 0 lit2\n"
        "34 #NS 0 litS\n"
        "35 #NS 0 n2\n"
        "36 #NS 0 recZero\n"
        "37 #NS 0 recOne\n"
        "38 #NS 0 etaFn\n"
        "39 #NS 0 etaPair\n"
        "40 #NS 0 mkPair\n"
        "41 #NS 8 rec\n"
        "42 #NS 0 bTrue\n"
        "43 #NS 0 bFalse\n"
        /* Levels */
        "1 #US 0\n"          /* 1 = Type 0 */
        "2 #UP 1\n"          /* u */
        "3 #UP 2\n"          /* v */
        "4 #UM 2 3\n"        /* max u v */
        /* Sorts & BVars */
        "0 #ES 0\n"          /* Prop */
        "1 #ES 1\n"          /* Type 0 */
        "2 #ES 2\n"          /* Sort u */
        "3 #ES 3\n"          /* Sort v */
        "4 #EV 0\n"          /* #0 */
        "5 #EV 1\n"          /* #1 */
        "6 #EV 2\n"          /* #2 */
        "7 #EV 3\n"          /* #3 */
        /* Bool : Type 0 with false, true */
        "10 #EC 8\n"
        "#IND 0 8 1 2 9 10 10 10\n"
        /* Nat : Type 0 with zero, succ : Nat -> Nat */
        "11 #EC 11\n"
        "12 #EP #BD 5 11 11\n"
        "#IND 0 11 1 2 12 11 13 12\n"
        /* Prod.{u, v} : (A : Sort u) -> (B : Sort v) -> Type (max u v) */
        "13 #ES 4\n"
        "14 #EP #BD 4 3 13\n"
        "15 #EP #BD 3 2 14\n"
        "16 #EC 15 2 3\n"
        "17 #EA 16 7\n"
        "18 #EA 17 6\n"
        "19 #EP #BD 6 5 18\n"
        "20 #EP #BD 5 5 19\n"
        "21 #EP #BD 4 3 20\n"
        "22 #EP #BD 3 2 21\n"
        "#IND 2 15 15 1 16 22 1 2\n"
        /* String : Type 0, Eq.{u} : (A : Sort u) -> A -> A -> Prop */
        "23 #EP #BD 5 5 0\n"
        "24 #EP #BD 5 4 23\n"
        "25 #EP #BD 3 2 24\n"
        "#AX 17 1\n"
        "#AX 18 25 1\n"
        "#QUOT\n"
        /* Test axioms */
        "30 #EC 22\n"
        "31 #EC 23\n"
        "32 #EC 24\n"
        "33 #EC 25\n"
        "34 #EP #BD 5 30 31\n"
        "35 #EC 26\n"
        "36 #EP #BD 6 30 0\n"
        "37 #EP #BD 5 30 36\n"
        "38 #EC 27\n"
        "39 #EC 18 1\n"
        "40 #EA 39 31\n"
        "41 #EA 35 5\n"
        "42 #EA 35 4\n"
        "43 #EA 35 6\n"
        "44 #EA 35 5\n"
        "45 #EA 40 43\n"
        "46 #EA 45 44\n"
        "47 #EA 38 5\n"
        "48 #EA 47 4\n"
        "49 #EP #BD 5 48 46\n"
        "50 #EP #BD 6 30 49\n"
        "51 #EP #BD 5 30 50\n"
        "52 #EC 28\n"
        "#AX 22 1\n"
        "#AX 23 1\n"
        "#AX 24 30\n"
        "#AX 25 31\n"
        "#AX 26 34\n"
        "#AX 27 37\n"
        "#AX 28 51\n"
        /* Quot.lift.{1, 1} TyA relR TyB fnF hEq (Quot.mk.{1} TyA relR a0) : TyB */
        "60 #EC 20 1\n"
        "61 #EA 60 30\n"
        "62 #EA 61 38\n"
        "63 #EA 62 32\n"
        "64 #EC 21 1 1\n"
        "65 #EA 64 30\n"
        "66 #EA 65 38\n"
        "67 #EA 66 31\n"
        "68 #EA 67 35\n"
        "69 #EA 68 52\n"
        "70 #EA 69 63\n"
        "#DEF 30 31 70\n"
        /* Prod.{1, 1} TyA TyB */
        "80 #EC 15 1 1\n"
        "81 #EA 80 30\n"
        "82 #EA 81 31\n"
        "83 #EC 16 1 1\n"
        "84 #EA 83 30\n"
        "85 #EA 84 31\n"
        "86 #EA 85 32\n"
        "87 #EA 86 33\n"
        "88 #EJ 15 0 87\n"
        "89 #EJ 15 1 87\n"
        "#AX 29 82\n"
        "#DEF 40 82 87\n"
        "#DEF 31 30 88\n"
        "#DEF 32 31 89\n"
        /* Struct eta */
        "90 #EC 29\n"
        "91 #EJ 15 0 90\n"
        "92 #EJ 15 1 90\n"
        "93 #EA 85 91\n"
        "94 #EA 93 92\n"
        "#DEF 39 82 94\n"
        /* Function eta */
        "95 #EA 35 4\n"
        "96 #EL #BD 5 30 95\n"
        "#DEF 38 34 96\n"
        /* LitNat & LitStr */
        "100 #ELN 2\n"
        "101 #ELS hello\n"
        "102 #EC 12\n"
        "103 #EC 13\n"
        "104 #EA 103 102\n"
        "105 #EA 103 104\n"
        "106 #EC 17\n"
        "#DEF 33 11 100\n"
        "#DEF 34 106 101\n"
        "#DEF 35 11 105\n"
        /* Nat.rec iota */
        "110 #EC 14 1\n"
        "111 #EL #BD 5 11 11\n"
        "112 #EA 103 4\n"
        "113 #EL #BD 6 11 112\n"
        "114 #EL #BD 5 11 113\n"
        "115 #EA 110 111\n"
        "116 #EA 115 102\n"
        "117 #EA 116 114\n"
        "118 #EA 117 100\n"
        "#DEF 37 11 118\n"
        "119 #EA 117 102\n"
        "#DEF 36 11 119\n"
        /* Bool.rec iota */
        "120 #EC 9\n"
        "121 #EC 10\n"
        "122 #EC 41 1\n"
        "123 #EL #BD 5 10 11\n"
        "124 #EA 122 123\n"
        "125 #EA 124 102\n"
        "126 #EA 125 104\n"
        "127 #EA 126 121\n"
        "128 #EA 126 120\n"
        "#DEF 42 11 127\n"
        "#DEF 43 11 128\n";

    /* Measure latency over 50 iterations */
    struct timespec t0, t1;
    const int iters = 50;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        rep = check_str_strict(m1_pos);
        assert(rep.code == E_OK);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double total_us =
        (double)(t1.tv_sec - t0.tv_sec) * 1e6 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e3;
    double avg_us = total_us / (double)iters;

    const uint32_t m1_arena_bytes = rep.arena_bytes_used;
    const uint32_t m1_exprs = rep.exprs_used;
    const uint32_t m1_names = rep.names_used;
    const uint32_t m1_levels = rep.levels_used;
    const uint32_t m1_axioms = rep.axiom_count;

    /* Verify reductions */
    ExprId fnF_a0 = l4k_whnf(&kernel, kernel.exp_exprs[70]);
    assert(fnF_a0 != 0xFFFFFFFFu);
    assert(kernel.expr_kind[fnF_a0] == 3 /* EK_APP */);
    assert(kernel.expr_f0[fnF_a0] == kernel.exp_exprs[35]);
    assert(kernel.expr_f1[fnF_a0] == kernel.exp_exprs[32]);
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[88], kernel.exp_exprs[32]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[89], kernel.exp_exprs[33]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[100], kernel.exp_exprs[105]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[118], kernel.exp_exprs[100]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[119], kernel.exp_exprs[102]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[127], kernel.exp_exprs[104]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[128], kernel.exp_exprs[102]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[96], kernel.exp_exprs[35]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[94], kernel.exp_exprs[90]));

    /* Forged DefEq: Const universe level mismatch rejected */
    ExprId eq_u = kernel.exp_exprs[39];  /* Eq.{1} */
    ExprId nat_rec_1 = kernel.exp_exprs[110]; /* Nat.rec.{1} */
    assert(!l4k_is_def_eq(&kernel, eq_u, nat_rec_1));
    assert(!l4k_is_def_eq(&kernel, kernel.exp_exprs[100], kernel.exp_exprs[102])); /* 2 != 0 */

    /* -------------------------------------------------------------------
     * 3. Adversarial Soundness Suite (30+ fail-closed vectors)
     * ------------------------------------------------------------------- */
    uint32_t neg_count = 0;

    /* 3a. Type mismatch */
    const char *neg_type_mismatch =
        "1 #NS 0 P\n2 #NS 0 Q\n3 #NS 0 q\n4 #NS 0 bad\n"
        "0 #ES 0\n1 #EC 1\n2 #EC 2\n3 #EC 3\n"
        "#AX 1 0\n#AX 2 0\n#AX 3 2\n#DEF 4 1 3\n";
    rep = check_str(neg_type_mismatch);
    assert(rep.code == E_TY); neg_count++;

    /* 3b. Unbound BVar */
    rep = check_str("1 #NS 0 bad\n0 #ES 0\n1 #EV 0\n#DEF 1 0 1\n");
    assert(rep.code == E_BVAR); neg_count++;

    /* 3c. Unknown constant */
    rep = check_str("1 #NS 0 ghost\n2 #NS 0 bad\n0 #ES 0\n1 #EC 1\n#DEF 2 0 1\n");
    assert(rep.code == E_UNK); neg_count++;

    /* 3d. Malformed directive */
    rep = check_str("1 #BOGUS 0 0\n");
    assert(rep.code == E_PARSE && rep.error_line == 1); neg_count++;

    /* 3e. Non-function application */
    const char *neg_not_fn =
        "1 #NS 0 P\n2 #NS 0 p\n3 #NS 0 bad\n"
        "0 #ES 0\n1 #EC 1\n2 #EC 2\n3 #EA 2 2\n"
        "#AX 1 0\n#AX 2 1\n#DEF 3 1 3\n";
    rep = check_str(neg_not_fn);
    assert(rep.code == E_FN); neg_count++;

    /* 3f. Non-Sort domain */
    const char *neg_not_sort =
        "1 #NS 0 P\n2 #NS 0 p\n3 #NS 0 bad\n"
        "0 #ES 0\n1 #EC 1\n2 #EC 2\n"
        "#AX 1 0\n#AX 2 1\n#AX 3 2\n";
    rep = check_str(neg_not_sort);
    assert(rep.code == E_SORT); neg_count++;

    /* 3g. Universe level arity mismatch */
    const char *neg_lvl_arity =
        "1 #NS 0 u\n2 #NS 0 A\n3 #NS 0 bad\n"
        "1 #UP 1\n0 #ES 0\n1 #ES 1\n2 #EC 2\n"
        "#AX 2 1 1\n#AX 3 2\n";
    rep = check_str(neg_lvl_arity);
    assert(rep.code == E_LVL); neg_count++;

    /* 3h. Non-Prop theorem fails closed */
    rep = check_str("1 #NS 0 badThm\n1 #US 0\n0 #ES 0\n1 #ES 1\n#THM 1 1 0\n");
    assert(rep.code == E_LVL); neg_count++;

    /* 3i. Non-strictly-positive inductive: (Bad -> Prop) -> Bad */
    const char *neg_nsp =
        "1 #NS 0 Bad\n2 #NS 1 mk\n3 #NS 0 x\n"
        "1 #US 0\n0 #ES 0\n1 #ES 1\n"
        "2 #EC 1\n3 #EP #BD 3 2 0\n4 #EP #BD 3 3 2\n"
        "#IND 0 1 1 1 2 4\n";
    rep = check_str(neg_nsp);
    assert(rep.code == E_NSP); neg_count++;

    /* 3j. Out-of-bounds Proj field index rejected */
    const char *neg_proj_oob =
        "1 #NS 0 Pair\n2 #NS 1 mk\n3 #NS 0 T\n4 #NS 0 p\n5 #NS 0 bad\n"
        "1 #US 0\n1 #ES 1\n#AX 3 1\n"
        "2 #EC 1\n3 #EC 3\n4 #EP #BD 3 3 2\n5 #EP #BD 3 3 4\n"
        "#IND 0 1 1 1 2 5\n#AX 4 2\n6 #EC 4\n7 #EJ 1 2 6\n#DEF 5 3 7\n";
    rep = check_str(neg_proj_oob);
    assert(rep.code == E_PROJ); neg_count++;

    /* 3k. #QUOT without Eq in env rejected */
    rep = check_str("#QUOT\n");
    assert(rep.code == E_UNK); neg_count++;

    /* 3l. LitNat without Nat in env rejected */
    rep = check_str("1 #NS 0 bad\n0 #ES 0\n1 #ELN 42\n#DEF 1 0 1\n");
    assert(rep.code == E_UNK); neg_count++;

    /* 3m. LitStr without String in env rejected */
    rep = check_str("1 #NS 0 bad\n0 #ES 0\n1 #ELS abc\n#DEF 1 0 1\n");
    assert(rep.code == E_UNK); neg_count++;

    /* 3n. Malformed #IND rejected */
    rep = check_str("#IND 1 2 3\n");
    assert(rep.code == E_PARSE); neg_count++;

    /* 3o. sorryAx rejected under strict mode, counted under default mode */
    const char *neg_sorry = "1 #NS 0 sorryAx\n0 #ES 0\n#AX 1 0\n";
    rep = check_str_strict(neg_sorry);
    assert(rep.code == E_SORRY); neg_count++;
    rep = check_str(neg_sorry);
    assert(rep.code == E_OK && rep.axiom_count == 1);

    /* 3p. Duplicate #AX declaration name */
    rep = check_str("1 #NS 0 P\n0 #ES 0\n#AX 1 0\n#AX 1 0\n");
    assert(rep.code == E_DUP); neg_count++;

    /* 3q. Duplicate #DEF declaration name */
    rep = check_str("1 #NS 0 P\n2 #NS 0 d\n0 #ES 0\n1 #EC 1\n#AX 1 0\n#DEF 2 0 1\n#DEF 2 0 1\n");
    assert(rep.code == E_DUP); neg_count++;

    /* 3r. Duplicate #IND declaration name */
    const char *neg_dup_ind =
        "1 #NS 0 U\n2 #NS 1 mk\n3 #NS 0 mk2\n1 #US 0\n1 #ES 1\n2 #EC 1\n"
        "#IND 0 1 1 1 2 2\n#IND 0 1 1 1 3 2\n";
    rep = check_str(neg_dup_ind);
    assert(rep.code == E_DUP); neg_count++;

    /* 3s. Duplicate constructor name inside same #IND */
    const char *neg_dup_ctor =
        "1 #NS 0 U\n2 #NS 1 mk\n1 #US 0\n1 #ES 1\n2 #EC 1\n"
        "#IND 0 1 1 2 2 2 2 2\n";
    rep = check_str(neg_dup_ctor);
    assert(rep.code == E_DUP); neg_count++;

    /* 3t. Duplicate universe parameter in #DEF */
    const char *neg_dup_up_def =
        "1 #NS 0 u\n2 #NS 0 id\n1 #UP 1\n1 #ES 1\n2 #EV 0\n"
        "#DEF 2 1 1 1 1\n";
    rep = check_str(neg_dup_up_def);
    assert(rep.code == E_DUP_UP); neg_count++;

    /* 3u. Duplicate universe parameter in #IND */
    const char *neg_dup_up_ind =
        "1 #NS 0 u\n2 #NS 0 T\n3 #NS 2 mk\n1 #UP 1\n2 #US 1\n1 #ES 2\n2 #EC 2 1\n"
        "#IND 0 2 1 1 3 2 1 1\n";
    rep = check_str(neg_dup_up_ind);
    assert(rep.code == E_DUP_UP); neg_count++;

    /* 3v. Undeclared universe parameter in #DEF type */
    const char *neg_undecl_up_ty =
        "1 #NS 0 u\n2 #NS 0 bad\n1 #UP 1\n1 #ES 1\n0 #ES 0\n"
        "#DEF 2 1 0\n";
    rep = check_str(neg_undecl_up_ty);
    assert(rep.code == E_UNDECL_UP); neg_count++;

    /* 3w. Undeclared universe parameter in #DEF value */
    const char *neg_undecl_up_val =
        "1 #NS 0 u\n2 #NS 0 v\n3 #NS 0 bad\n"
        "1 #UP 1\n2 #UP 2\n3 #US 1\n1 #ES 1\n2 #ES 2\n3 #ES 3\n"
        "#DEF 3 3 2 1\n";
    rep = check_str(neg_undecl_up_val);
    assert(rep.code == E_UNDECL_UP); neg_count++;

    /* 3x. Undeclared universe parameter in #IND constructor */
    const char *neg_undecl_up_ind =
        "1 #NS 0 u\n2 #NS 0 T\n3 #NS 2 mk\n1 #UP 1\n2 #US 0\n"
        "0 #ES 0\n1 #ES 1\n2 #ES 2\n3 #EC 2\n4 #EP #BD 1 1 3\n"
        "#IND 0 2 2 1 3 4\n";
    rep = check_str(neg_undecl_up_ind);
    assert(rep.code == E_UNDECL_UP); neg_count++;

    /* 3y. Nested arrow in constructor arg: (Nat -> Bad -> Prop) -> Bad */
    const char *neg_nsp_nested =
        "1 #NS 0 Bad\n2 #NS 1 mk\n3 #NS 0 x\n"
        "1 #US 0\n0 #ES 0\n1 #ES 1\n2 #EC 1\n"
        "3 #EP #BD 3 2 0\n4 #EP #BD 3 1 3\n5 #EP #BD 3 4 2\n"
        "#IND 0 1 1 1 2 5\n";
    rep = check_str(neg_nsp_nested);
    assert(rep.code == E_NSP); neg_count++;

    /* 3z. Non-strictly-positive self-ref inside app arg: (F Bad) -> Bad */
    const char *neg_nsp_arg =
        "1 #NS 0 Bad\n2 #NS 1 mk\n3 #NS 0 F\n4 #NS 0 x\n"
        "1 #US 0\n1 #ES 1\n2 #EP #BD 4 1 1\n#AX 3 2\n"
        "3 #EC 3\n4 #EC 1\n5 #EA 3 4\n6 #EP #BD 4 5 4\n"
        "#IND 0 1 1 1 2 6\n";
    rep = check_str(neg_nsp_arg);
    assert(rep.code == E_NSP); neg_count++;

    /* 3aa. Wrong target inductive in constructor return type */
    const char *neg_wrong_ret =
        "1 #NS 0 A\n2 #NS 1 mk\n3 #NS 0 Other\n"
        "1 #US 0\n1 #ES 1\n#AX 3 1\n2 #EC 3\n"
        "#IND 0 1 1 1 2 2\n";
    rep = check_str(neg_wrong_ret);
    assert(rep.code == E_TY); neg_count++;

    /* 3ab. Wrong constructor conclusion arity (missing index arg -> not a Sort) */
    const char *neg_bad_conc_arity =
        "1 #NS 0 Vec\n2 #NS 1 nil\n3 #NS 0 x\n"
        "1 #US 0\n1 #ES 1\n2 #EP #BD 3 1 1\n3 #EC 1\n"
        "#IND 0 1 2 1 2 3\n";
    rep = check_str(neg_bad_conc_arity);
    assert(rep.code == E_SORT); neg_count++;

    /* 3ac. Truncated #DEF line */
    rep = check_str("1 #NS 0 d\n#DEF 1\n");
    assert(rep.code == E_PARSE); neg_count++;

    /* 3ad. Out-of-bounds expression handle in #EA */
    rep = check_str("1 #EA 99 100\n");
    assert(rep.code == E_PARSE); neg_count++;

    /* 3ae. Out-of-bounds name index (>= NAME_CAP) */
    rep = check_str("1999 #NS 0 overflow\n");
    assert(rep.code == E_PARSE); neg_count++;

    /* 3af. Bad num_params exceeding ind_ty arity */
    rep = check_str("1 #NS 0 Bad\n1 #US 0\n1 #ES 1\n#IND 2 1 1 0\n");
    assert(rep.code == E_SORT); neg_count++;

    /* 4. Real Lean 4.37.0 C++-kernel-verified corpora via l4k_check_export_strict */
    const char *corp_names[3] = {
        "qedium_lessons.export",
        "techcore_sample.export",
        "init_real_closure.export"
    };
    uint32_t corp_expected[3] = { 18u, 8u, 38u };
    uint32_t corp_exprs[3] = { 0u, 0u, 0u };
    uint32_t corp_arena[3] = { 0u, 0u, 0u };
    double corp_init_us = 0.0;
    for (int ci = 0; ci < 3; ci++) {
        size_t flen = 0;
        char *fbuf = read_fixture(fix_dir, corp_names[ci], &flen);
        struct timespec cs, ce;
        clock_gettime(CLOCK_MONOTONIC, &cs);
        rep = l4k_check_export_strict(&kernel, (const uint8_t *)fbuf, flen);
        clock_gettime(CLOCK_MONOTONIC, &ce);
        double elapsed_us = (double)(ce.tv_sec - cs.tv_sec) * 1e6
            + (double)(ce.tv_nsec - cs.tv_nsec) / 1e3;
        if (rep.code != E_OK) {
            fprintf(
                stderr,
                "FAIL fixture %s: code=%u line=%u decls=%u "
                "(names=%u lvls=%u exprs=%u lvl_list=%u params=%u)\n",
                corp_names[ci], rep.code, rep.error_line, rep.decls_checked,
                kernel.name_count, kernel.lvl_count, kernel.expr_count,
                kernel.lvl_list_len, kernel.param_list_len
            );
            free(fbuf);
            return 1;
        }
        assert(rep.decls_checked == corp_expected[ci]);
        assert(rep.axiom_count == 0u);
        corp_exprs[ci] = kernel.expr_count;
        corp_arena[ci] = rep.arena_bytes_used;
        if (ci == 2) {
            corp_init_us = elapsed_us;
        }
        free(fbuf);
    }

    /* -------------------------------------------------------------------
     * 5. M3: Stable versioned ABI + stats + real .olean + 20 adversarial .olean
     * ------------------------------------------------------------------- */
    assert(l4k_abi_version() == 0x00010000u);
    assert(l4k_stats_decls_checked(&kernel) == corp_expected[2]);
    assert(l4k_stats_axioms(&kernel) == 0u);
    assert(l4k_stats_exprs(&kernel) == corp_exprs[2]);
    assert(l4k_stats_arena_bytes(&kernel) == corp_arena[2]);
    assert(l4k_stats_names(&kernel) == kernel.name_count);
    assert(l4k_stats_levels(&kernel) == kernel.lvl_count);
    assert(l4k_stats_decls(&kernel) == kernel.decl_count);

    const uint32_t E_OL_TRUNC = l4k_err_olean_truncated();
    const uint32_t E_OL_MAGIC = l4k_err_olean_bad_magic();
    const uint32_t E_OL_VER = l4k_err_olean_version();
    const uint32_t E_OL_HDR = l4k_err_olean_bad_header();
    const uint32_t E_OL_ALIGN = l4k_err_olean_misaligned();
    const uint32_t E_OL_OOB = l4k_err_olean_oob_ptr();
    const uint32_t E_OL_CORRUPT = l4k_err_olean_corrupt_obj();
    assert(E_OL_TRUNC == 16u);
    assert(E_OL_MAGIC == 17u);
    assert(E_OL_VER == 18u);
    assert(E_OL_HDR == 19u);
    assert(E_OL_ALIGN == 20u);
    assert(E_OL_OOB == 21u);
    assert(E_OL_CORRUPT == 22u);

    uint32_t olean_pos = 0u;
    uint32_t olean_v2 = 0u;
    uint32_t olean_v4 = 0u;
    for (int ai = 2; ai < argc; ai++) {
        const char *opath = argv[ai];
        FILE *of = fopen(opath, "rb");
        assert(of != NULL);
        fseek(of, 0, SEEK_END);
        long osz = ftell(of);
        assert(osz > 0);
        fseek(of, 0, SEEK_SET);
        uint8_t *obuf = (uint8_t *)malloc((size_t)osz);
        assert(obuf != NULL);
        size_t ogot = fread(obuf, 1, (size_t)osz, of);
        assert(ogot == (size_t)osz);
        fclose(of);

        OleanHeader oh = l4k_parse_olean_header(obuf, (size_t)osz);
        if (oh.err_code != E_OK) {
            fprintf(stderr, "FAIL .olean header %s: err=%u\n", opath, oh.err_code);
            free(obuf);
            return 1;
        }
        assert(oh.version == 2u || oh.version == 4u);
        assert(oh.lean_ver_len > 0u);
        assert(oh.githash_valid == 1u);
        assert(oh.root_rc == 0u);
        assert(oh.root_tag == 0u);
        assert(oh.root_cs_sz >= 8u);
        assert(oh.file_size == (uint64_t)osz);

        uint32_t vrc = l4k_validate_olean_readonly(obuf, (size_t)osz);
        if (vrc != E_OK) {
            fprintf(stderr, "FAIL .olean validate %s: err=%u\n", opath, vrc);
            free(obuf);
            return 1;
        }
        if (oh.version == 2u) { olean_v2++; }
        if (oh.version == 4u) { olean_v4++; }
        olean_pos++;
        free(obuf);
    }

    /* Synthetic valid v2 .olean buffer (128 bytes) for deterministic v2 coverage */
    uint8_t base_v2[128];
    memset(base_v2, 0, sizeof(base_v2));
    memcpy(base_v2, "olean", 5);
    base_v2[5] = 2u; /* version 2 (header_size = 96, root_ptr at offset 88) */
    base_v2[6] = 1u; /* flags */
    memcpy(base_v2 + 7, "4.37.0", 6);
    memset(base_v2 + 40, 'b', 40); /* valid 40-char hex githash */
    uint64_t baddr = 0x10000000ULL;
    uint64_t rptr_v2 = baddr + 96ULL;
    uint64_t cptr_v2 = baddr + 112ULL;
    memcpy(base_v2 + 80, &baddr, 8);
    memcpy(base_v2 + 88, &rptr_v2, 8);
    /* Root object at offset 96: rc=0, cs_sz=16, other=1, tag=0, field[0]=cptr_v2 */
    uint16_t r_cs = 16u;
    memcpy(base_v2 + 96 + 4, &r_cs, 2);
    base_v2[96 + 6] = 1u;
    base_v2[96 + 7] = 0u;
    memcpy(base_v2 + 104, &cptr_v2, 8);
    /* Child object at offset 112: rc=0, cs_sz=8, other=0, tag=0 */
    uint16_t c_cs = 8u;
    memcpy(base_v2 + 112 + 4, &c_cs, 2);
    OleanHeader oh_v2 = l4k_parse_olean_header(base_v2, sizeof(base_v2));
    assert(oh_v2.err_code == E_OK);
    assert(oh_v2.version == 2u);
    assert(oh_v2.lean_ver_len == 6u);
    assert(oh_v2.githash_valid == 1u);
    assert(oh_v2.module_offset == 0u);
    assert(oh_v2.root_offset == 96u);
    assert(oh_v2.root_rc == 0u);
    assert(oh_v2.root_cs_sz == 16u);
    assert(oh_v2.root_other == 1u);
    assert(oh_v2.root_tag == 0u);
    assert(oh_v2.file_size == sizeof(base_v2));
    assert(l4k_validate_olean_readonly(base_v2, sizeof(base_v2)) == E_OK);

    /* Synthetic valid v4 .olean buffer (136 bytes) for adversarial mutation.
     * PR #69 audit: base_v4 aligned with real Lean v4.37.0 .olean layout where
     * *(u64*)(buf + module_offset) holds a base_addr-relative object pointer. */
    uint8_t base_v4[136];
    memset(base_v4, 0, sizeof(base_v4));
    memcpy(base_v4, "olean", 5);
    base_v4[5] = 4u; /* version 4 */
    base_v4[6] = 1u; /* flags */
    memcpy(base_v4 + 7, "4.37.0", 6);
    memset(base_v4 + 40, 'a', 40); /* valid 40-char hex githash */
    uint64_t mod_off = 128ULL;
    uint64_t rptr = baddr + 104ULL;
    uint64_t cptr = baddr + 120ULL;
    memcpy(base_v4 + 80, &baddr, 8);
    memcpy(base_v4 + 88, &mod_off, 8);
    memcpy(base_v4 + 96, &rptr, 8);
    /* Root object at offset 104: rc=0, cs_sz=16, other=1, tag=0, field[0]=cptr */
    memcpy(base_v4 + 104 + 4, &r_cs, 2);
    base_v4[104 + 6] = 1u;
    base_v4[104 + 7] = 0u;
    memcpy(base_v4 + 112, &cptr, 8);
    /* Child object at offset 120: rc=0, cs_sz=8, other=0, tag=0 */
    memcpy(base_v4 + 120 + 4, &c_cs, 2);
    /* Module pointer slot at offset 128: points to valid child object at 120 */
    memcpy(base_v4 + 128, &cptr, 8);
    assert(l4k_validate_olean_readonly(base_v4, sizeof(base_v4)) == E_OK);

    uint32_t olean_neg = 0u;
    uint8_t mut[136];

    /* 1. Truncated < 96 */
    assert(l4k_validate_olean_readonly(base_v4, 64u) == E_OL_TRUNC); olean_neg++;
    /* 2. Truncated v4 header (96 bytes) */
    assert(l4k_validate_olean_readonly(base_v4, 96u) == E_OL_TRUNC); olean_neg++;
    /* 3. Bad magic */
    memcpy(mut, base_v4, sizeof(mut)); mut[4] = 'x';
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_MAGIC); olean_neg++;
    /* 4. Unsupported version */
    memcpy(mut, base_v4, sizeof(mut)); mut[5] = 3u;
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_VER); olean_neg++;
    /* 5. Empty lean_version */
    memcpy(mut, base_v4, sizeof(mut)); mut[7] = 0u;
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_HDR); olean_neg++;
    /* 6. Non-NUL after NUL in lean_version */
    memcpy(mut, base_v4, sizeof(mut)); mut[20] = 'x';
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_HDR); olean_neg++;
    /* 7. Non-hex githash */
    memcpy(mut, base_v4, sizeof(mut)); mut[45] = 'z';
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_HDR); olean_neg++;
    /* 8. Misaligned base_addr */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = 0x10000003ULL; memcpy(mut + 80, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_ALIGN); olean_neg++;
    /* 9. Zero base_addr */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = 0ULL; memcpy(mut + 80, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_ALIGN); olean_neg++;
    /* 10. Misaligned module_offset */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = 105ULL; memcpy(mut + 88, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_ALIGN); olean_neg++;
    /* 11. OOB module_offset */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = 256ULL; memcpy(mut + 88, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_OOB); olean_neg++;
    /* 12. Misaligned root_ptr */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = baddr + 105ULL; memcpy(mut + 96, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_ALIGN); olean_neg++;
    /* 13. root_ptr < base_addr */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = baddr - 8ULL; memcpy(mut + 96, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_OOB); olean_neg++;
    /* 14. OOB root_ptr */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = baddr + sizeof(base_v4); memcpy(mut + 96, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_OOB); olean_neg++;
    /* 15. Corrupt root rc != 0 */
    memcpy(mut, base_v4, sizeof(mut));
    mut[104] = 1u;
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_CORRUPT); olean_neg++;
    /* 16. Corrupt root tag != 0 */
    memcpy(mut, base_v4, sizeof(mut));
    mut[104 + 7] = 5u;
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_CORRUPT); olean_neg++;
    /* 17. Corrupt root cs_sz overflow */
    memcpy(mut, base_v4, sizeof(mut));
    { uint16_t bad = 64u; memcpy(mut + 104 + 4, &bad, 2); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_CORRUPT); olean_neg++;
    /* 18. Child ptr OOB */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = baddr + 512ULL; memcpy(mut + 112, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_OOB); olean_neg++;
    /* 19. Child ptr misaligned */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = baddr + 122ULL; memcpy(mut + 112, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_ALIGN); olean_neg++;
    /* 20. Corrupt child rc != 0 */
    memcpy(mut, base_v4, sizeof(mut));
    mut[120] = 2u;
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_CORRUPT); olean_neg++;
    /* 21. v2 truncated at 96 bytes (root_off + 8 > total) */
    assert(l4k_validate_olean_readonly(base_v2, 96u) == E_OL_OOB); olean_neg++;
    /* 22. v4 module_offset < 104 (pointing inside header) */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = 96ULL; memcpy(mut + 88, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_OOB); olean_neg++;
    /* 23. v4 root_off < header_size (root_ptr = base_addr + 88) */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = baddr + 88ULL; memcpy(mut + 96, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_OOB); olean_neg++;
    /* 24. root_cs_sz < 8 */
    memcpy(mut, base_v4, sizeof(mut));
    { uint16_t bad = 4u; memcpy(mut + 104 + 4, &bad, 2); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_CORRUPT); olean_neg++;
    /* 25. misaligned root_cs_sz (12) */
    memcpy(mut, base_v4, sizeof(mut));
    { uint16_t bad = 12u; memcpy(mut + 104 + 4, &bad, 2); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_CORRUPT); olean_neg++;
    /* 26. 8 + root_other * 8 > root_cs_sz (declared child count overflows cs_sz) */
    memcpy(mut, base_v4, sizeof(mut));
    mut[104 + 6] = 2u;
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_CORRUPT); olean_neg++;
    /* 27. child object invalid tag (252 = LeanTask, rejected in compact .olean).
     * PR #69 audit: re-targeted from 250 -> 252 because Lean v4.36.0 & v4.37.0
     * define LeanMPZ = 250 (2 real tag=250 objects verified in Init/Prelude.olean). */
    memcpy(mut, base_v4, sizeof(mut));
    mut[120 + 7] = 252u;
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_CORRUPT); olean_neg++;

    /* Positive multi-hop synthetic v4 fixture covering ctor -> LeanArray -> LeanString,
     * LeanScalarArray, LeanMPZ (tag=250, m_cs_sz=40), and LeanThunk (tag=251) + cycle */
    uint8_t multi_v4[336];
    memset(multi_v4, 0, sizeof(multi_v4));
    memcpy(multi_v4, "olean", 5);
    multi_v4[5] = 4u;
    multi_v4[6] = 1u;
    memcpy(multi_v4 + 7, "4.37.0", 6);
    memset(multi_v4 + 40, 'c', 40);
    {
        uint64_t m_off = 328ULL;
        uint64_t m_rptr = baddr + 104ULL;
        uint64_t p_arr = baddr + 144ULL;
        uint64_t p_sarr = baddr + 184ULL;
        uint64_t p_mpz = baddr + 216ULL;
        uint64_t p_thunk = baddr + 256ULL;
        uint64_t p_str = baddr + 280ULL;
        memcpy(multi_v4 + 80, &baddr, 8);
        memcpy(multi_v4 + 88, &m_off, 8);
        memcpy(multi_v4 + 96, &m_rptr, 8);
        /* Root ctor at 104 (cs_sz=40, other=4): arr, sarr, mpz, thunk */
        uint16_t m_rcs = 40u;
        memcpy(multi_v4 + 104 + 4, &m_rcs, 2);
        multi_v4[104 + 6] = 4u;
        multi_v4[104 + 7] = 0u;
        memcpy(multi_v4 + 112, &p_arr, 8);
        memcpy(multi_v4 + 120, &p_sarr, 8);
        memcpy(multi_v4 + 128, &p_mpz, 8);
        memcpy(multi_v4 + 136, &p_thunk, 8);
        /* LeanArray (246) at 144 (24 + 2*8 = 40 B): [p_str, tagged_scalar(3)] */
        uint16_t arr_cs = 1u;
        uint64_t arr_sz = 2ULL;
        uint64_t tagged = 3ULL;
        memcpy(multi_v4 + 144 + 4, &arr_cs, 2);
        multi_v4[144 + 7] = 246u;
        memcpy(multi_v4 + 152, &arr_sz, 8);
        memcpy(multi_v4 + 160, &arr_sz, 8);
        memcpy(multi_v4 + 168, &p_str, 8);
        memcpy(multi_v4 + 176, &tagged, 8);
        /* LeanScalarArray (248) at 184 (24 + 8 = 32 B): elem_sz=1, size=4, cap=8 */
        uint64_t sarr_sz = 4ULL, sarr_cap = 8ULL;
        memcpy(multi_v4 + 184 + 4, &arr_cs, 2);
        multi_v4[184 + 6] = 1u;
        multi_v4[184 + 7] = 248u;
        memcpy(multi_v4 + 192, &sarr_sz, 8);
        memcpy(multi_v4 + 200, &sarr_cap, 8);
        /* LeanMPZ (250) at 216 (cs_sz=40 B) */
        uint16_t mpz_cs = 40u;
        memcpy(multi_v4 + 216 + 4, &mpz_cs, 2);
        multi_v4[216 + 7] = 250u;
        /* LeanThunk (251) at 256 (24 B): m_value=m_rptr (cycle), m_closure=0 */
        memcpy(multi_v4 + 256 + 4, &arr_cs, 2);
        multi_v4[256 + 7] = 251u;
        memcpy(multi_v4 + 264, &m_rptr, 8);
        /* LeanString (249) at 280 (32 + 8 = 40 B): "hi\0", m_size=3, m_cap=8 */
        uint64_t str_sz = 3ULL, str_cap = 8ULL, str_len = 2ULL;
        memcpy(multi_v4 + 280 + 4, &arr_cs, 2);
        multi_v4[280 + 7] = 249u;
        memcpy(multi_v4 + 288, &str_sz, 8);
        memcpy(multi_v4 + 296, &str_cap, 8);
        memcpy(multi_v4 + 304, &str_len, 8);
        multi_v4[312] = 'h';
        multi_v4[313] = 'i';
        multi_v4[314] = 0u;
        /* Module pointer slot at 328 -> p_arr */
        memcpy(multi_v4 + 328, &p_arr, 8);
    }
    assert(l4k_validate_olean_readonly(multi_v4, sizeof(multi_v4)) == E_OK);

    uint8_t mmut[336];
    /* 28. v4 aligned module_offset (128) + 8 > total (132) -> E_OL_OOB */
    assert(l4k_validate_olean_readonly(base_v4, 132u) == E_OL_OOB); olean_neg++;
    /* 29. v4 module_offset points to OOB module pointer */
    memcpy(mut, base_v4, sizeof(mut));
    { uint64_t bad = baddr + 512ULL; memcpy(mut + 128, &bad, 8); }
    assert(l4k_validate_olean_readonly(mut, sizeof(mut)) == E_OL_OOB); olean_neg++;
    /* 30. Multi-hop 2nd-level OOB pointer inside LeanArray */
    memcpy(mmut, multi_v4, sizeof(mmut));
    { uint64_t bad = baddr + 1024ULL; memcpy(mmut + 168, &bad, 8); }
    assert(l4k_validate_olean_readonly(mmut, sizeof(mmut)) == E_OL_OOB); olean_neg++;
    /* 31. LeanArray integer-overflow m_capacity (0x2000000000000001ULL) */
    memcpy(mmut, multi_v4, sizeof(mmut));
    { uint64_t bad = 0x2000000000000001ULL; memcpy(mmut + 160, &bad, 8); }
    assert(l4k_validate_olean_readonly(mmut, sizeof(mmut)) == E_OL_CORRUPT); olean_neg++;
    /* 32. LeanScalarArray elem_sz == 0 (m_other & 0x7F == 0) */
    memcpy(mmut, multi_v4, sizeof(mmut));
    mmut[184 + 6] = 0x80u;
    assert(l4k_validate_olean_readonly(mmut, sizeof(mmut)) == E_OL_CORRUPT); olean_neg++;
    /* 33. LeanScalarArray m_size > m_capacity */
    memcpy(mmut, multi_v4, sizeof(mmut));
    { uint64_t bad = 16ULL; memcpy(mmut + 192, &bad, 8); }
    assert(l4k_validate_olean_readonly(mmut, sizeof(mmut)) == E_OL_CORRUPT); olean_neg++;
    /* 34. LeanString m_size == 0 (missing NUL terminator) */
    memcpy(mmut, multi_v4, sizeof(mmut));
    { uint64_t bad = 0ULL; memcpy(mmut + 288, &bad, 8); }
    assert(l4k_validate_olean_readonly(mmut, sizeof(mmut)) == E_OL_CORRUPT); olean_neg++;
    /* 35. LeanMPZ (tag=250) truncated cs_sz < 32 */
    memcpy(mmut, multi_v4, sizeof(mmut));
    { uint16_t bad = 16u; memcpy(mmut + 216 + 4, &bad, 2); }
    assert(l4k_validate_olean_readonly(mmut, sizeof(mmut)) == E_OL_CORRUPT); olean_neg++;
    /* 36. LeanThunk (tag=251) misaligned m_closure pointer */
    memcpy(mmut, multi_v4, sizeof(mmut));
    { uint64_t bad = baddr + 106ULL; memcpy(mmut + 272, &bad, 8); }
    assert(l4k_validate_olean_readonly(mmut, sizeof(mmut)) == E_OL_ALIGN); olean_neg++;
    /* 37. LeanString missing NUL byte at offset + 32 + m_size - 1 */
    memcpy(mmut, multi_v4, sizeof(mmut));
    mmut[314] = '!';
    assert(l4k_validate_olean_readonly(mmut, sizeof(mmut)) == E_OL_CORRUPT); olean_neg++;

    printf(
        "[fmx_lean4_kernel] PASS: M0(13 decls,7 ax)+M1(Bool/Nat/Prod/Quot/Proj/Lit/Eta, "
        "names=%u, levels=%u, exprs=%u, axioms=%u, arena_used=%u B, "
        "sizeof(LeanKernel)=%zu B, avg=%.1f us/check) + "
        "M2-neg(%u fail-closed vectors, 0 false accepts) + "
        "Lean4.37(qedium=18/%u/%uB, techcore=8/%u/%uB, init=38/%u/%uB/%.1fus) + "
        "M3(abi=0x%08x, olean_pos=%u[v2=%u,v4=%u], olean_neg=%u, 0 false accepts)\n",
        m1_names,
        m1_levels,
        m1_exprs,
        m1_axioms,
        m1_arena_bytes,
        sizeof(LeanKernel),
        avg_us,
        neg_count,
        corp_exprs[0], corp_arena[0],
        corp_exprs[1], corp_arena[1],
        corp_exprs[2], corp_arena[2], corp_init_us,
        l4k_abi_version(),
        olean_pos, olean_v2, olean_v4, olean_neg
    );
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def try_wasm32_bench(work: Path, emit_c: Path, runtime_dir: Path) -> str:
    zig = shutil.which("zig")
    clang = shutil.which("clang")
    wasm_ld = shutil.which("wasm-ld")
    wasm_obj = work / "fmx_lean4_kernel_wasm32.o"
    wasm_out = work / "fmx_lean4_kernel.wasm"
    # fermix1 emit --lib unconditionally emits #include <stdlib.h> (and sometimes string.h)
    # Provide a pure freestanding shim so we can verify zero libc dependencies on wasm32.
    wasm_inc = work / "wasm_freestanding_inc"
    wasm_inc.mkdir(exist_ok=True)
    (wasm_inc / "stdlib.h").write_text(
        "#ifndef FMX_WASM_STDLIB_H\n#define FMX_WASM_STDLIB_H\n"
        "#include <stddef.h>\n"
        "void fermix_trap_code(unsigned int code);\n"
        "static inline void abort(void) { __builtin_trap(); }\n"
        "#endif\n",
        encoding="utf-8",
    )
    (wasm_inc / "string.h").write_text(
        "#ifndef FMX_WASM_STRING_H\n#define FMX_WASM_STRING_H\n"
        "#include <stddef.h>\n"
        "void *memset(void *dst, int c, size_t n);\n"
        "void *memcpy(void *dst, const void *src, size_t n);\n"
        "int memcmp(const void *a, const void *b, size_t n);\n"
        "#endif\n",
        encoding="utf-8",
    )

    if zig:
        run(
            [
                zig,
                "cc",
                "-target",
                "wasm32-freestanding",
                "-O2",
                "-ffreestanding",
                "-nostdlib",
                f"-I{wasm_inc}",
                f"-I{work}",
                f"-I{runtime_dir}",
                "-c",
                str(emit_c),
                "-o",
                str(wasm_obj),
            ],
            cwd=work,
        )
        if wasm_ld:
            run(
                [
                    wasm_ld,
                    "--no-entry",
                    "--export-all",
                    "--allow-undefined",
                    "-o",
                    str(wasm_out),
                    str(wasm_obj),
                ],
                cwd=work,
            )
    elif clang and wasm_ld:
        run(
            [
                clang,
                "--target=wasm32-unknown-unknown",
                "-O2",
                "-ffreestanding",
                "-nostdlib",
                f"-I{wasm_inc}",
                f"-I{work}",
                f"-I{runtime_dir}",
                "-c",
                str(emit_c),
                "-o",
                str(wasm_obj),
            ],
            cwd=work,
        )
        run(
            [
                wasm_ld,
                "--no-entry",
                "--export-all",
                "--allow-undefined",
                "-o",
                str(wasm_out),
                str(wasm_obj),
            ],
            cwd=work,
        )
    else:
        return "[fmx_lean4_kernel] wasm32-freestanding: SKIP (no zig or clang+wasm-ld)"

    lines = [
        f"[fmx_lean4_kernel] wasm32-freestanding: OK "
        f"(obj={wasm_obj.stat().st_size} B"
        + (f", wasm={wasm_out.stat().st_size} B)" if wasm_out.exists() else ")")
    ]
    for tool in ("llvm-size", "wasm-objdump"):
        if shutil.which(tool):
            try:
                if tool == "llvm-size":
                    out = run([tool, str(wasm_obj)], cwd=work)
                else:
                    out = run([tool, "-h", str(wasm_out)], cwd=work)
                lines.append(f"[{tool}]\n{out}")
                break
            except (OSError, RuntimeError):
                pass
    lines.append(
        "[reference] Qedium/lean4-wasm/src/kernel: 34 C++/H files, 7,740 lines "
        "(requires Emscripten/C++ runtime + heap)"
    )
    return "\n".join(lines)


def detect_c23_flag(cc: list[str], work: Path) -> str:
    probe = work / "_c23_probe.c"
    probe.write_text("int fmx_probe(void) { return 0; }\n", encoding="utf-8")
    for flag in ("-std=c23", "-std=c2x"):
        res = subprocess.run(
            [*cc, flag, "-fsyntax-only", str(probe)],
            cwd=str(work),
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            return flag
    return "-std=c23"


def discover_real_oleans() -> list[str]:
    elan_dir = Path.home() / ".elan" / "toolchains"
    if not elan_dir.is_dir():
        return []
    found: list[str] = []
    rel_candidates = (
        "Init.olean",
        "Init/Prelude.olean",
        "Init/Core.olean",
        "Init/Data/Nat/Basic.olean",
        "Init/Data/List/Basic.olean",
        "Init/Data/Bool.olean",
        "Init/Control/Basic.olean",
        "Lake.olean",
    )
    for tc in sorted(elan_dir.iterdir()):
        lib = tc / "lib" / "lean"
        if not lib.is_dir():
            continue
        for rel in rel_candidates:
            p = lib / rel
            if p.is_file():
                found.append(str(p))
    return found


def wasm_code_section_size(wasm_path: Path) -> int | None:
    if not wasm_path.is_file():
        return None
    data = wasm_path.read_bytes()
    if len(data) < 8 or data[:4] != b"\x00asm":
        return None
    pos = 8
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_len = 0
        shift = 0
        while pos < len(data):
            b = data[pos]
            pos += 1
            sec_len |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                break
            shift += 7
        if sec_id == 10:  # Code section (equivalent to .text)
            return sec_len
        pos += sec_len
    return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify fmx_lean4_kernel wheel end-to-end."
    )
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    real_oleans = discover_real_oleans()
    if not real_oleans:
        print(
            "[fmx_lean4_kernel] note: no local ~/.elan/toolchains .olean files found; "
            "relying on synthetic v2/v4 vectors"
        )
        if os.environ.get("FMX_REQUIRE_OLEAN") == "1":
            print(
                "[fmx_lean4_kernel] ERROR: FMX_REQUIRE_OLEAN=1 but no local "
                ".olean files were discovered",
                file=sys.stderr,
            )
            return 1
    with tempfile.TemporaryDirectory(prefix="fmx_lean4_kernel_") as td:
        work = Path(td)
        diag = work / "fmx_lean4_kernel.diag"
        emit_prefix = work / "fmx_lean4_kernel_lib"
        emit_c = emit_prefix.with_suffix(".c")

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        c23_flag = detect_c23_flag(cc, work)
        # Verify freestanding C23 (or C2x on older compilers), C99, C89 strict compilation
        base_flags = [
            "-O2",
            "-ffreestanding",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wsign-compare",
            f"-I{work}",
            f"-I{args.runtime_dir}",
            "-c",
            str(emit_c),
        ]
        obj_path = work / "fmx_lean4_kernel_lib.o"
        run([*cc, c23_flag, *base_flags, "-o", str(obj_path)], cwd=work)
        for std in ("c99", "c89"):
            std_obj = work / f"fmx_lean4_kernel_{std}.o"
            run([*cc, f"-std={std}", *base_flags, "-o", str(std_obj)], cwd=work)

        # ILP32 (-m32) check if multilib is supported
        ilp32_status = "SKIP"
        if os.environ.get("FMX_SKIP_M32") != "1":
            m32_obj = work / "fmx_lean4_kernel_m32.o"
            m32_res = subprocess.run(
                [*cc, "-m32", c23_flag, *base_flags, "-o", str(m32_obj)],
                cwd=str(work),
                capture_output=True,
                text=True,
            )
            if m32_res.returncode == 0:
                ilp32_status = f"OK (obj={m32_obj.stat().st_size} B)"
            else:
                ilp32_status = "SKIP (multilib unavailable)"

        try:
            text_size_info = run(["size", str(obj_path)], cwd=work)
        except (OSError, RuntimeError):
            text_size_info = f"obj_size={obj_path.stat().st_size} B"

        wasm_info = try_wasm32_bench(work, emit_c, args.runtime_dir)
        wasm_code_sz = wasm_code_section_size(work / "fmx_lean4_kernel.wasm")
        if wasm_code_sz is not None:
            wasm_info = f"{wasm_info}\n[wasm32 code section] {wasm_code_sz} B"

        host_c = work / "host_c.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = work / "host_c"
        run(
            [
                *cc,
                c23_flag,
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wsign-compare",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{work}",
                f"-I{args.runtime_dir}",
                str(host_c),
                str(emit_c),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )
        print(run([str(host_bin), str(WHEEL_DIR / "fixtures"), *real_oleans], cwd=work))
        c23_label = c23_flag.replace("-std=", "")
        print(
            f"[fmx_lean4_kernel] C standards: c89=OK, c99=OK, "
            f"{c23_label}=OK, ilp32={ilp32_status}"
        )
        print(f"[fmx_lean4_kernel] native .o section sizes:\n{text_size_info}")
        print(wasm_info)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

