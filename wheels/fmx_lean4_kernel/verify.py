#!/usr/bin/env python3
"""End-to-end freestanding + C23 ASan+UBSan verifier for fmx_lean4_kernel (M0)."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_lean4_kernel.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_lean4_kernel_lib.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "unexpected fermix_trap_code(%u)\n", code);
    abort();
}

static LeanKernel kernel;

static KernelReport check_str(const char *s) {
    return l4k_check_export(&kernel, (const uint8_t *)s, strlen(s));
}

int main(void) {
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
        /* Axiom P : Prop, p1 : P, p2 : P, thmId : P -> P := fun h => h */
        "40 #EC 14\n"
        "41 #EC 15\n"
        "42 #EC 16\n"
        "43 #EP #BD 6 40 40\n"
        "44 #EL #BD 6 40 4\n"
        "#AX 14 0\n"
        "#AX 15 40\n"
        "#AX 16 40\n"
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

    KernelReport rep = check_str(pos_bundle);
    assert(rep.code == E_OK);
    assert(rep.decls_checked == 11);
    assert(rep.arena_bytes_used > 0);
    assert(rep.error_line == 0);

    /* Prop proof irrelevance */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[41], kernel.exp_exprs[42]));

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
        /* Prod.{u, v} : (A : Sort u) -> (B : Sort v) -> Type (max u v)
         *   mk : (A : Sort u) -> (B : Sort v) -> A -> B -> Prod.{u, v} A B */
        "13 #ES 4\n"             /* Sort (max u v) */
        "14 #EP #BD 4 3 13\n"    /* (B : Sort v) -> Sort (max u v) */
        "15 #EP #BD 3 2 14\n"    /* (A : Sort u) -> (B : Sort v) -> Sort (max u v) */
        "16 #EC 15 2 3\n"        /* Prod.{u, v} */
        "17 #EA 16 7\n"          /* Prod #3 */
        "18 #EA 17 6\n"          /* Prod #3 #2 (under A, B, x, y) */
        "19 #EP #BD 6 5 18\n"    /* (_ : B) -> Prod A B */
        "20 #EP #BD 5 5 19\n"    /* (_ : A) -> (_ : B) -> Prod A B */
        "21 #EP #BD 4 3 20\n"    /* (B : Sort v) -> ... */
        "22 #EP #BD 3 2 21\n"    /* (A : Sort u) -> ... */
        "#IND 2 15 15 1 16 22 1 2\n"
        /* String : Type 0, Eq.{u} : (A : Sort u) -> A -> A -> Prop */
        "23 #EP #BD 5 5 0\n"     /* (_ : A) -> Prop */
        "24 #EP #BD 5 4 23\n"    /* (_ : A) -> (_ : A) -> Prop */
        "25 #EP #BD 3 2 24\n"    /* (A : Sort u) -> A -> A -> Prop */
        "#AX 17 1\n"
        "#AX 18 25 1\n"
        /* Register Quotient (#QUOT) */
        "#QUOT\n"
        /* Test axioms: TyA, TyB : Type 0; a0 : TyA; b0 : TyB; fnF : TyA -> TyB */
        "30 #EC 22\n"            /* TyA */
        "31 #EC 23\n"            /* TyB */
        "32 #EC 24\n"            /* a0 */
        "33 #EC 25\n"            /* b0 */
        "34 #EP #BD 5 30 31\n"   /* TyA -> TyB */
        "35 #EC 26\n"            /* fnF */
        "36 #EP #BD 6 30 0\n"    /* TyA -> Prop */
        "37 #EP #BD 5 30 36\n"   /* TyA -> TyA -> Prop */
        "38 #EC 27\n"            /* relR */
        /* hEq : (a b : TyA) -> relR a b -> Eq.{1} TyA (fnF a) (fnF b) [using TyB] */
        "39 #EC 18 1\n"          /* Eq.{1} */
        "40 #EA 39 31\n"         /* Eq.{1} TyB */
        "41 #EA 35 5\n"          /* fnF a (#1) */
        "42 #EA 35 4\n"          /* fnF b (#0) */
        "43 #EA 35 6\n"          /* fnF a (#2 under h) */
        "44 #EA 35 5\n"          /* fnF b (#1 under h) */
        "45 #EA 40 43\n"         /* Eq.{1} TyB (fnF a) */
        "46 #EA 45 44\n"         /* Eq.{1} TyB (fnF a) (fnF b) */
        "47 #EA 38 5\n"          /* relR a */
        "48 #EA 47 4\n"          /* relR a b */
        "49 #EP #BD 5 48 46\n"   /* relR a b -> Eq TyB (fnF a) (fnF b) */
        "50 #EP #BD 6 30 49\n"   /* (b : TyA) -> ... */
        "51 #EP #BD 5 30 50\n"   /* (a : TyA) -> ... */
        "52 #EC 28\n"            /* hEq */
        "#AX 22 1\n"
        "#AX 23 1\n"
        "#AX 24 30\n"
        "#AX 25 31\n"
        "#AX 26 34\n"
        "#AX 27 37\n"
        "#AX 28 51\n"
        /* Quot.lift.{1, 1} TyA relR TyB fnF hEq (Quot.mk.{1} TyA relR a0) : TyB */
        "60 #EC 20 1\n"          /* Quot.mk.{1} */
        "61 #EA 60 30\n"
        "62 #EA 61 38\n"
        "63 #EA 62 32\n"         /* Quot.mk.{1} TyA relR a0 */
        "64 #EC 21 1 1\n"        /* Quot.lift.{1, 1} */
        "65 #EA 64 30\n"
        "66 #EA 65 38\n"
        "67 #EA 66 31\n"
        "68 #EA 67 35\n"
        "69 #EA 68 52\n"
        "70 #EA 69 63\n"         /* Quot.lift ... (Quot.mk ... a0) */
        "#DEF 30 31 70\n"
        /* Prod.{1, 1} TyA TyB, pairX : Prod TyA TyB, mkPair = Prod.mk TyA TyB a0 b0 */
        "80 #EC 15 1 1\n"        /* Prod.{1, 1} */
        "81 #EA 80 30\n"
        "82 #EA 81 31\n"         /* Prod.{1, 1} TyA TyB */
        "83 #EC 16 1 1\n"        /* Prod.mk.{1, 1} */
        "84 #EA 83 30\n"
        "85 #EA 84 31\n"
        "86 #EA 85 32\n"
        "87 #EA 86 33\n"         /* Prod.mk TyA TyB a0 b0 */
        "88 #EJ 15 0 87\n"       /* Proj(Prod, 0, mkPair) */
        "89 #EJ 15 1 87\n"       /* Proj(Prod, 1, mkPair) */
        "#AX 29 82\n"
        "#DEF 40 82 87\n"
        "#DEF 31 30 88\n"
        "#DEF 32 31 89\n"
        /* Struct eta: Prod.mk TyA TyB (Proj 0 pairX) (Proj 1 pairX) */
        "90 #EC 29\n"            /* pairX */
        "91 #EJ 15 0 90\n"       /* Proj(Prod, 0, pairX) */
        "92 #EJ 15 1 90\n"       /* Proj(Prod, 1, pairX) */
        "93 #EA 85 91\n"
        "94 #EA 93 92\n"         /* Prod.mk TyA TyB pairX.0 pairX.1 */
        "#DEF 39 82 94\n"
        /* Function eta: fun (x : TyA) => fnF x */
        "95 #EA 35 4\n"
        "96 #EL #BD 5 30 95\n"
        "#DEF 38 34 96\n"
        /* LitNat & LitStr typing */
        "100 #ELN 2\n"           /* 2 : Nat */
        "101 #ELS hello\n"       /* "hello" : String */
        "102 #EC 12\n"           /* Nat.zero */
        "103 #EC 13\n"           /* Nat.succ */
        "104 #EA 103 102\n"      /* Nat.succ Nat.zero */
        "105 #EA 103 104\n"      /* Nat.succ (Nat.succ Nat.zero) */
        "106 #EC 17\n"           /* String */
        "#DEF 33 11 100\n"
        "#DEF 34 106 101\n"
        "#DEF 35 11 105\n"
        /* Nat.rec iota: Nat.rec.{1} (fun _ => Nat) zero (fun n ih => succ ih) (LitNat 2) */
        "110 #EC 14 1\n"         /* Nat.rec.{1} */
        "111 #EL #BD 5 11 11\n"  /* fun _ : Nat => Nat */
        "112 #EA 103 4\n"        /* succ ih */
        "113 #EL #BD 6 11 112\n" /* fun ih : Nat => succ ih */
        "114 #EL #BD 5 11 113\n" /* fun n : Nat => fun ih : Nat => succ ih */
        "115 #EA 110 111\n"
        "116 #EA 115 102\n"
        "117 #EA 116 114\n"
        "118 #EA 117 100\n"      /* Nat.rec ... 2 */
        "#DEF 37 11 118\n"
        "119 #EA 117 102\n"      /* Nat.rec ... Nat.zero */
        "#DEF 36 11 119\n"
        /* Bool.rec iota */
        "120 #EC 9\n"            /* Bool.false */
        "121 #EC 10\n"           /* Bool.true */
        "122 #EC 41 1\n"         /* Bool.rec.{1} */
        "123 #EL #BD 5 10 11\n"  /* fun _ : Bool => Nat */
        "124 #EA 122 123\n"
        "125 #EA 124 102\n"      /* false -> 0 */
        "126 #EA 125 104\n"      /* true -> 1 */
        "127 #EA 126 121\n"      /* Bool.rec ... true */
        "128 #EA 126 120\n"      /* Bool.rec ... false */
        "#DEF 42 11 127\n"
        "#DEF 43 11 128\n";

    rep = check_str(m1_pos);
    assert(rep.code == E_OK);
    assert(rep.arena_bytes_used > 0);
    const uint32_t m1_arena_bytes = rep.arena_bytes_used;
    const uint32_t m1_exprs = rep.exprs_used;
    const uint32_t m1_names = rep.names_used;
    const uint32_t m1_levels = rep.levels_used;

    /* Verify Quot.lift f h (Quot.mk r a0) == fnF a0 */
    ExprId fnF_a0 = l4k_whnf(&kernel, kernel.exp_exprs[70]);
    assert(fnF_a0 != 0xFFFFFFFFu);
    assert(kernel.expr_kind[fnF_a0] == 3 /* EK_APP */);
    assert(kernel.expr_f0[fnF_a0] == kernel.exp_exprs[35] /* fnF */);
    assert(kernel.expr_f1[fnF_a0] == kernel.exp_exprs[32] /* a0 */);
    /* Verify Proj reduction: Proj(Prod, 0, Prod.mk TyA TyB a0 b0) == a0 */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[88], kernel.exp_exprs[32]));
    /* Verify Proj reduction: Proj(Prod, 1, Prod.mk TyA TyB a0 b0) == b0 */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[89], kernel.exp_exprs[33]));
    /* Verify LitNat 2 == Nat.succ (Nat.succ Nat.zero) */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[100], kernel.exp_exprs[105]));
    /* Verify Nat.rec iota on LitNat 2 == 2, and on Nat.zero == Nat.zero */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[118], kernel.exp_exprs[100]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[119], kernel.exp_exprs[102]));
    /* Verify Bool.rec iota: true -> 1, false -> 0 */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[127], kernel.exp_exprs[104]));
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[128], kernel.exp_exprs[102]));
    /* Verify function eta: (fun x => fnF x) == fnF */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[96], kernel.exp_exprs[35]));
    /* Verify structure eta: Prod.mk TyA TyB (Proj 0 pairX) (Proj 1 pairX) == pairX */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[94], kernel.exp_exprs[90]));

    /* -------------------------------------------------------------------
     * 3. Adversarial negative soundness cases (strict fail-closed)
     * ------------------------------------------------------------------- */
    /* 3a. Type mismatch */
    const char *neg_type_mismatch =
        "1 #NS 0 P\n"
        "2 #NS 0 Q\n"
        "3 #NS 0 q\n"
        "4 #NS 0 bad\n"
        "0 #ES 0\n"
        "1 #EC 1\n"
        "2 #EC 2\n"
        "3 #EC 3\n"
        "#AX 1 0\n"
        "#AX 2 0\n"
        "#AX 3 2\n"
        "#DEF 4 1 3\n";
    rep = check_str(neg_type_mismatch);
    assert(rep.code == E_TY);

    /* 3b. Unbound BVar */
    rep = check_str("1 #NS 0 bad\n0 #ES 0\n1 #EV 0\n#DEF 1 0 1\n");
    assert(rep.code == E_BVAR);

    /* 3c. Unknown constant */
    rep = check_str("1 #NS 0 ghost\n2 #NS 0 bad\n0 #ES 0\n1 #EC 1\n#DEF 2 0 1\n");
    assert(rep.code == E_UNK);

    /* 3d. Malformed lean4export */
    rep = check_str("1 #BOGUS 0 0\n");
    assert(rep.code == E_PARSE);
    assert(rep.error_line == 1);

    /* 3e. Non-function application */
    const char *neg_not_fn =
        "1 #NS 0 P\n"
        "2 #NS 0 p\n"
        "3 #NS 0 bad\n"
        "0 #ES 0\n"
        "1 #EC 1\n"
        "2 #EC 2\n"
        "3 #EA 2 2\n"
        "#AX 1 0\n"
        "#AX 2 1\n"
        "#DEF 3 1 3\n";
    rep = check_str(neg_not_fn);
    assert(rep.code == E_FN);

    /* 3f. Non-Sort domain */
    const char *neg_not_sort =
        "1 #NS 0 P\n"
        "2 #NS 0 p\n"
        "3 #NS 0 bad\n"
        "0 #ES 0\n"
        "1 #EC 1\n"
        "2 #EC 2\n"
        "#AX 1 0\n"
        "#AX 2 1\n"
        "#AX 3 2\n";
    rep = check_str(neg_not_sort);
    assert(rep.code == E_SORT);

    /* 3g. Universe level arity mismatch */
    const char *neg_lvl_arity =
        "1 #NS 0 u\n"
        "2 #NS 0 A\n"
        "3 #NS 0 bad\n"
        "1 #UP 1\n"
        "0 #ES 0\n"
        "1 #ES 1\n"
        "2 #EC 2\n"
        "#AX 2 1 1\n"
        "#AX 3 2\n";
    rep = check_str(neg_lvl_arity);
    assert(rep.code == E_LVL);

    /* 3h. Non-Prop theorem fails closed */
    const char *neg_thm_sort =
        "1 #NS 0 badThm\n"
        "1 #US 0\n"
        "0 #ES 0\n"
        "1 #ES 1\n"
        "#THM 1 1 0\n";
    rep = check_str(neg_thm_sort);
    assert(rep.code == E_LVL);

    /* 3i. Non-strictly-positive inductive: (Bad -> Prop) -> Bad */
    const char *neg_nsp =
        "1 #NS 0 Bad\n"
        "2 #NS 1 mk\n"
        "3 #NS 0 x\n"
        "1 #US 0\n"
        "0 #ES 0\n"
        "1 #ES 1\n"
        "2 #EC 1\n"
        "3 #EP #BD 3 2 0\n"     /* Bad -> Prop */
        "4 #EP #BD 3 3 2\n"     /* (Bad -> Prop) -> Bad */
        "#IND 0 1 1 1 2 4\n";
    rep = check_str(neg_nsp);
    assert(rep.code == E_NSP);

    /* 3j. Out-of-bounds Proj field index rejected */
    const char *neg_proj_oob =
        "1 #NS 0 Pair\n"
        "2 #NS 1 mk\n"
        "3 #NS 0 T\n"
        "4 #NS 0 p\n"
        "5 #NS 0 bad\n"
        "1 #US 0\n"
        "1 #ES 1\n"
        "#AX 3 1\n"
        "2 #EC 1\n"
        "3 #EC 3\n"
        "4 #EP #BD 3 3 2\n"
        "5 #EP #BD 3 3 4\n"
        "#IND 0 1 1 1 2 5\n"
        "#AX 4 2\n"
        "6 #EC 4\n"
        "7 #EJ 1 2 6\n"         /* field 2 out of bounds for 2-field Pair */
        "#DEF 5 3 7\n";
    rep = check_str(neg_proj_oob);
    assert(rep.code == E_PROJ);

    /* 3k. #QUOT without Eq in env rejected */
    rep = check_str("#QUOT\n");
    assert(rep.code == E_UNK);

    /* 3l. LitNat without Nat in env rejected */
    rep = check_str("1 #NS 0 bad\n0 #ES 0\n1 #ELN 42\n#DEF 1 0 1\n");
    assert(rep.code == E_UNK);

    /* 3m. LitStr without String in env rejected */
    rep = check_str("1 #NS 0 bad\n0 #ES 0\n1 #ELS abc\n#DEF 1 0 1\n");
    assert(rep.code == E_UNK);

    /* 3n. Malformed #IND rejected */
    rep = check_str("#IND 1 2 3\n");
    assert(rep.code == E_PARSE);

    printf(
        "[fmx_lean4_kernel] PASS: M0(11 decls)+M1(Bool/Nat/Prod/Quot/Proj/Lit/Eta, "
        "names=%u, levels=%u, exprs=%u, arena_used=%u B, sizeof(LeanKernel)=%zu B) + "
        "neg(14 fail-closed vectors incl. ERR_NON_STRICTLY_POSITIVE)\n",
        m1_names,
        m1_levels,
        m1_exprs,
        m1_arena_bytes,
        sizeof(LeanKernel)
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


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify fmx_lean4_kernel wheel end-to-end."
    )
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_lean4_kernel_") as td:
        work = Path(td)
        diag = work / "fmx_lean4_kernel.diag"
        emit_prefix = work / "fmx_lean4_kernel_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        # Verify emitted C compiles as freestanding object with strict warnings
        # and report .text size
        obj_path = work / "fmx_lean4_kernel_lib.o"
        run(
            [
                *cc,
                "-std=c23",
                "-O2",
                "-ffreestanding",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wsign-compare",
                f"-I{work}",
                f"-I{args.runtime_dir}",
                "-c",
                str(emit_prefix.with_suffix(".c")),
                "-o",
                str(obj_path),
            ],
            cwd=work,
        )
        text_size_info = ""
        try:
            text_size_info = run(["size", str(obj_path)], cwd=work)
        except (OSError, RuntimeError):
            text_size_info = f"obj_size={obj_path.stat().st_size} B"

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
                "-Wsign-compare",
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
        print(run([str(host_bin)], cwd=work))
        print(f"[fmx_lean4_kernel] .o section sizes:\n{text_size_info}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
