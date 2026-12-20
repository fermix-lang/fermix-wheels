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
    const uint32_t E_UNSUP = l4k_err_unsupported();

    assert(E_OK == 0);
    assert(E_PARSE == 1);
    assert(E_UNK == 3);
    assert(E_BVAR == 4);
    assert(E_TY == 5);
    assert(E_SORT == 6);
    assert(E_FN == 7);
    assert(E_LVL == 8);
    assert(E_UNSUP == 9);

    /* -------------------------------------------------------------------
     * 1. Positive: polymorphic id, const, compose, let/zeta, beta/delta,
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
        "20 #EP #BD 7 5 7\n"     /* (_ : B) -> A  (under A, B, x: B is #1, A is #2 -> #3) */
        "21 #EP #BD 6 5 20\n"    /* (_ : A) -> (_ : B) -> A */
        "22 #EP #BD 4 2 21\n"    /* (B : Sort v) -> A -> B -> A */
        "23 #EP #BD 3 1 22\n"    /* (A : Sort u) -> (B : Sort v) -> A -> B -> A */
        "24 #EL #BD 7 5 5\n"     /* fun (y : B) => x (#1) */
        "25 #EL #BD 6 5 24\n"    /* fun (x : A) (y : B) => x */
        "26 #EL #BD 4 2 25\n"    /* fun (B : Sort v) ... */
        "27 #EL #BD 3 1 26\n"    /* fun (A : Sort u) ... */
        "#DEF 11 23 27 1 2\n"
        /* letId.{u} : (A : Sort u) -> (x : A) -> A :=
         *   fun (A : Sort u) (x : A) => let y : A := x in y */
        "30 #EZ 7 5 4 4\n"       /* let y : A (#1) := x (#0) in y (#0) */
        "31 #EL #BD 6 4 30\n"    /* fun (x : A) => let y : A := x in y */
        "32 #EL #BD 3 1 31\n"    /* fun (A : Sort u) ... */
        "#DEF 13 11 32 1\n"
        /* Axiom P : Prop, p1 : P, p2 : P, thmId : P -> P := fun h => h */
        "40 #EC 14\n"            /* P */
        "41 #EC 15\n"            /* p1 */
        "42 #EC 16\n"            /* p2 */
        "43 #EP #BD 6 40 40\n"   /* P -> P */
        "44 #EL #BD 6 40 4\n"    /* fun (x : P) => x */
        "#AX 14 0\n"
        "#AX 15 40\n"
        "#AX 16 40\n"
        "#THM 17 43 44\n"
        /* Beta + delta reduction: id.{1} TyA a0 : TyA */
        "50 #EC 21\n"            /* TyA */
        "51 #EC 22\n"            /* a0 */
        "52 #EC 10 3\n"          /* id.{1} */
        "53 #EA 52 50\n"         /* id.{1} TyA */
        "54 #EA 53 51\n"         /* id.{1} TyA a0 */
        "55 #EA 12 4\n"          /* dummy unused */
        "#AX 21 3\n"             /* TyA : Type 0 */
        "#AX 22 50\n"            /* a0 : TyA */
        "#DEF 18 50 54\n"        /* betaApp : TyA := id.{1} TyA a0 */
        /* Zeta reduction in direct def: idUse : TyA := (let y : TyA := a0 in y) */
        "60 #EZ 7 50 51 4\n"
        "#DEF 20 50 60\n";

    KernelReport rep = check_str(pos_bundle);
    assert(rep.code == E_OK);
    assert(rep.decls_checked == 11);
    assert(rep.names_used > 0);
    assert(rep.levels_used > 0);
    assert(rep.exprs_used > 0);
    assert(rep.arena_bytes_used > 0);
    assert(rep.error_line == 0);

    const uint32_t pos_arena_bytes = rep.arena_bytes_used;
    const uint32_t pos_exprs = rep.exprs_used;
    const uint32_t pos_names = rep.names_used;
    const uint32_t pos_levels = rep.levels_used;

    /* -------------------------------------------------------------------
     * 2. Unit tests: universe max/imax normalization & Prop proof irrelevance
     * ------------------------------------------------------------------- */
    /* On the already-checked positive env, test Prop proof irrelevance:
     * p1 and p2 are distinct axioms of type P : Prop, so is_def_eq(p1, p2) == true! */
    assert(l4k_is_def_eq(&kernel, kernel.exp_exprs[41], kernel.exp_exprs[42]));

    /* Universe normalization tests */
    LevelId l0 = 0;
    LevelId l_u = kernel.exp_lvls[1];
    LevelId l_v = kernel.exp_lvls[2];
    LevelId l_1 = l4k_mk_level_succ(&kernel, l0);
    LevelId l_2 = l4k_mk_level_succ(&kernel, l_1);
    LevelId l_u1 = l4k_mk_level_succ(&kernel, l_u);
    LevelId l_u2 = l4k_mk_level_succ(&kernel, l_u1);

    /* max(u, u) == u */
    LevelId m_uu = l4k_mk_level_max(&kernel, l_u, l_u);
    assert(l4k_level_normalize(&kernel, m_uu) == l_u);
    assert(l4k_level_is_eq(&kernel, m_uu, l_u));

    /* imax(u, 0) == 0 */
    LevelId im_u0 = l4k_mk_level_imax(&kernel, l_u, l0);
    assert(l4k_level_normalize(&kernel, im_u0) == l0);

    /* imax(0, u) == u */
    LevelId im_0u = l4k_mk_level_imax(&kernel, l0, l_u);
    assert(l4k_level_normalize(&kernel, im_0u) == l_u);

    /* imax(1, u) == u */
    LevelId im_1u = l4k_mk_level_imax(&kernel, l_1, l_u);
    assert(l4k_level_normalize(&kernel, im_1u) == l_u);

    /* imax(u, v+1) == max(u, v+1) */
    LevelId l_v1 = l4k_mk_level_succ(&kernel, l_v);
    LevelId im_uv1 = l4k_mk_level_imax(&kernel, l_u, l_v1);
    LevelId m_uv1 = l4k_mk_level_max(&kernel, l_u, l_v1);
    assert(l4k_level_is_eq(&kernel, im_uv1, m_uv1));

    /* max(u+1, u+2) == u+2 */
    LevelId m_u1u2 = l4k_mk_level_max(&kernel, l_u1, l_u2);
    assert(l4k_level_normalize(&kernel, m_u1u2) == l_u2);

    /* Ordering: 2 >= 1 >= 0, u+1 >= u, max(u, v) >= u, u >= u */
    assert(l4k_level_is_geq(&kernel, l_2, l_1));
    assert(l4k_level_is_geq(&kernel, l_1, l0));
    assert(!l4k_level_is_geq(&kernel, l_1, l_2));
    assert(l4k_level_is_geq(&kernel, l_u1, l_u));
    assert(!l4k_level_is_geq(&kernel, l_u, l_u1));
    assert(l4k_level_is_geq(&kernel, m_uv1, l_u));

    /* Unsupported IR constructs fail closed in infer_type */
    ExprId lit = l4k_mk_lit_nat(&kernel, 7);
    assert(l4k_infer_type(&kernel, lit) == 0xFFFFFFFFu);
    assert(l4k_last_err(&kernel) == E_UNSUP);

    /* -------------------------------------------------------------------
     * 3. Polymorphic compose combinator (positive)
     * ------------------------------------------------------------------- */
    const char *compose_exact =
        "1 #NS 0 u\n"
        "2 #NS 0 A\n"
        "3 #NS 0 B\n"
        "4 #NS 0 C\n"
        "5 #NS 0 g\n"
        "6 #NS 0 f\n"
        "7 #NS 0 x\n"
        "8 #NS 0 compose\n"
        "1 #UP 1\n"
        "1 #ES 1\n"          /* Sort u */
        "2 #EV 0\n"          /* #0 */
        "3 #EV 1\n"          /* #1 */
        "4 #EV 2\n"          /* #2 */
        "5 #EV 3\n"          /* #3 */
        "6 #EV 4\n"          /* #4 */
        "7 #EV 5\n"          /* #5 */
        /* Types under binders:
         * Inside A(#0), B(#1->A), C(#2->A,#1->B,#0->C):
         *   g_ty = (_ : B(#1)) -> C(#1)   [under g's arg: B is #1, C is #1]
         *   f_ty = (_ : A(#3)) -> B(#3)   [after g bound: A is #3, B is #2, C is #1]
         *   x_ty = A(#4) -> C(#3)         [after g,f bound: A is #4, B is #3, C is #2; under x: C is #3]
         */
        "10 #EP #BD 7 3 3\n"      /* (_ : #1) -> #1  = B -> C */
        "11 #EP #BD 7 5 5\n"      /* (_ : #3) -> #3  = A -> B */
        "12 #EP #BD 7 6 5\n"      /* (_ : #4) -> #3  = A -> C */
        "13 #EP #BD 6 11 12\n"    /* (f : A->B) -> A -> C */
        "14 #EP #BD 5 10 13\n"    /* (g : B->C) -> (f : A->B) -> A -> C */
        "15 #EP #BD 4 1 14\n"     /* (C : Sort u) -> ... */
        "16 #EP #BD 3 1 15\n"     /* (B : Sort u) -> ... */
        "17 #EP #BD 2 1 16\n"     /* (A : Sort u) -> ... */
        /* Body: under A,B,C,g(#2),f(#1),x(#0): g (f x) */
        "20 #EA 3 2\n"            /* f x */
        "21 #EA 4 20\n"           /* g (f x) */
        "22 #EL #BD 7 6 21\n"     /* fun (x : A(#4)) => g (f x) */
        "23 #EL #BD 6 11 22\n"    /* fun (f : A->B) => ... */
        "24 #EL #BD 5 10 23\n"    /* fun (g : B->C) => ... */
        "25 #EL #BD 4 1 24\n"     /* fun (C : Sort u) => ... */
        "26 #EL #BD 3 1 25\n"     /* fun (B : Sort u) => ... */
        "27 #EL #BD 2 1 26\n"     /* fun (A : Sort u) => ... */
        "#DEF 8 17 27 1\n";

    rep = check_str(compose_exact);
    assert(rep.code == E_OK);
    assert(rep.decls_checked == 1);

    /* -------------------------------------------------------------------
     * 4. Adversarial negative soundness cases (strict fail-closed)
     * ------------------------------------------------------------------- */
    /* 4a. Type mismatch: bad : P := q (where q : Q, P != Q) */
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

    /* 4b. Unbound BVar */
    const char *neg_unbound =
        "1 #NS 0 bad\n"
        "0 #ES 0\n"
        "1 #EV 0\n"
        "#DEF 1 0 1\n";
    rep = check_str(neg_unbound);
    assert(rep.code == E_BVAR);

    /* 4c. Unknown constant */
    const char *neg_unknown =
        "1 #NS 0 ghost\n"
        "2 #NS 0 bad\n"
        "0 #ES 0\n"
        "1 #EC 1\n"
        "#DEF 2 0 1\n";
    rep = check_str(neg_unknown);
    assert(rep.code == E_UNK);

    /* 4d. Malformed lean4export / unknown tag */
    const char *neg_parse = "1 #BOGUS 0 0\n";
    rep = check_str(neg_parse);
    assert(rep.code == E_PARSE);
    assert(rep.error_line == 1);

    /* 4e. Non-function application: p p where p : P */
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

    /* 4f. Non-Sort domain: axiom bad : p (where p : P, P : Prop, so p is NOT a Sort) */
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

    /* 4g. Universe level arity mismatch */
    const char *neg_lvl_arity =
        "1 #NS 0 u\n"
        "2 #NS 0 A\n"
        "3 #NS 0 bad\n"
        "1 #UP 1\n"
        "0 #ES 0\n"
        "1 #ES 1\n"
        "2 #EC 2\n"          /* missing level arg for A.{u} */
        "#AX 2 1 1\n"
        "#AX 3 2\n";
    rep = check_str(neg_lvl_arity);
    assert(rep.code == E_LVL);

    /* 4h. Non-Prop theorem fails closed */
    const char *neg_thm_sort =
        "1 #NS 0 badThm\n"
        "1 #US 0\n"
        "0 #ES 0\n"          /* Prop = Sort 0 */
        "1 #ES 1\n"          /* Type 0 = Sort 1 */
        "#THM 1 1 0\n";      /* Prop : Type 0 is valid, but Type 0 is NOT Prop! */
    rep = check_str(neg_thm_sort);
    assert(rep.code == E_LVL);

    /* 4i. Unsupported construct tags fail closed */
    rep = check_str("#IND 1 2 3\n");
    assert(rep.code == E_UNSUP);
    rep = check_str("1 #ELN 123\n");
    assert(rep.code == E_UNSUP);
    rep = check_str("1 #EJ 0 0 0\n");
    assert(rep.code == E_UNSUP);

    printf(
        "[fmx_lean4_kernel] PASS: pos(decls=11+compose, names=%u, levels=%u, "
        "exprs=%u, arena_used=%u B, sizeof(LeanKernel)=%zu B) + "
        "neg(9 fail-closed vectors) + level/Prop-irr invariants\n",
        pos_names,
        pos_levels,
        pos_exprs,
        pos_arena_bytes,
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
