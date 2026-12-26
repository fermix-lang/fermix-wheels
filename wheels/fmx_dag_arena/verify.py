#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_dag_arena."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_dag_arena.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_dag_arena_lib.h"

_Static_assert(sizeof(DagArena) == 425992, "DagArena layout must stay 425,992 bytes");

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "unexpected fermix_trap_code(%u)\n", code);
    abort();
}

#define OK_NODE(expr, dst) do { \
    __fmx_res_NodeId_DagErr _r = (expr); \
    assert(_r.is_ok); \
    (dst) = _r.u.ok; \
} while (0)

#define OK_U8(expr, dst) do { \
    __fmx_res_u8_DagErr _r = (expr); \
    assert(_r.is_ok); \
    (dst) = _r.u.ok; \
} while (0)

#define OK_U32(expr, dst) do { \
    __fmx_res_u32_DagErr _r = (expr); \
    assert(_r.is_ok); \
    (dst) = _r.u.ok; \
} while (0)

#define OK_U64(expr, dst) do { \
    __fmx_res_u64_DagErr _r = (expr); \
    assert(_r.is_ok); \
    (dst) = _r.u.ok; \
} while (0)

#define EXPECT_ERR_NODE(expr, expected) do { \
    __fmx_res_NodeId_DagErr _r = (expr); \
    assert(!_r.is_ok && _r.u.err == (expected)); \
} while (0)

#define EXPECT_ERR_U8(expr, expected) do { \
    __fmx_res_u8_DagErr _r = (expr); \
    assert(!_r.is_ok && _r.u.err == (expected)); \
} while (0)

#define EXPECT_ERR_U32(expr, expected) do { \
    __fmx_res_u32_DagErr _r = (expr); \
    assert(!_r.is_ok && _r.u.err == (expected)); \
} while (0)

#define EXPECT_ERR_U64(expr, expected) do { \
    __fmx_res_u64_DagErr _r = (expr); \
    assert(!_r.is_ok && _r.u.err == (expected)); \
} while (0)

#define EXPECT_ERR_PAIR(expr, expected) do { \
    __fmx_res_PairLookup_DagErr _r = (expr); \
    assert(!_r.is_ok && _r.u.err == (expected)); \
} while (0)

static DagArena arena;
static WorkStack stack;
static PairCache cache;
static DagArena bad_arena;
static WorkStack bad_stack;
static PairCache bad_cache;
static uint32_t out_ids[17000];
static uint8_t visited[16384];
static uint32_t pos_of[16384];
static int32_t seen_bucket[32768];

int main(void) {
    const uint8_t K_ATOM = dag_kind_atom();
    const uint8_t K_APP = dag_kind_app();
    const uint8_t K_BIND = dag_kind_bind();
    assert(K_ATOM == 0 && K_APP == 1 && K_BIND == 2);

    const uint32_t ARENA_CAP = dag_capacity();
    const uint32_t WS_CAP = workstack_capacity();
    const uint32_t PAIR_CAP = pair_cache_capacity();
    assert(ARENA_CAP == 16384);
    assert(WS_CAP == 32768);
    assert(PAIR_CAP == 4096);

    /* 1. Init + fail-closed invalid-handle gates on empty arena */
    dag_init(&arena);
    assert(dag_len(&arena) == 0);
    assert(dag_null_node() == 0);
    assert(!dag_is_valid(&arena, 0));
    assert(!dag_is_valid(&arena, 1));
    EXPECT_ERR_U8(dag_node_kind(&arena, 0), DagErr_InvalidHandle);
    EXPECT_ERR_U8(dag_node_kind(&arena, 1), DagErr_InvalidHandle);
    EXPECT_ERR_U32(dag_node_left(&arena, 0), DagErr_InvalidHandle);
    EXPECT_ERR_U32(dag_node_right(&arena, 1), DagErr_InvalidHandle);
    EXPECT_ERR_U64(dag_node_hash(&arena, 0), DagErr_InvalidHandle);
    EXPECT_ERR_U8(dag_node_eq(&arena, 0, 0), DagErr_InvalidHandle);
    EXPECT_ERR_U32(dag_child_count(&arena, 0), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_child_at(&arena, 0, 0), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_intern(&arena, 3, 0, 0), DagErr_InvalidKind);
    EXPECT_ERR_NODE(dag_intern(&arena, K_APP, 0, 0), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_intern(&arena, K_BIND, 0, 0), DagErr_InvalidHandle);
    workstack_init(&stack);
    uint32_t out_len = 0;
    EXPECT_ERR_U32(
        dag_postorder(&arena, 0, &stack, out_ids, 17000, &out_len),
        DagErr_InvalidHandle
    );
    assert(dag_len(&arena) == 0);

    /* 2. Hash-consing deduplication, O(1) handle equality, node accessors */
    NodeId id1 = 0;
    NodeId id2 = 0;
    NodeId id3 = 0;
    uint32_t n = 0;
    uint64_t h = 0;
    uint8_t k = 0;
    OK_NODE(dag_intern(&arena, K_ATOM, 7, 9), id1);
    assert(id1 == 1 && dag_len(&arena) == 1 && dag_is_valid(&arena, id1));
    OK_NODE(dag_intern(&arena, K_ATOM, 7, 9), id2);
    assert(id2 == id1 && dag_len(&arena) == 1);
    OK_NODE(dag_intern(&arena, K_ATOM, 9, 7), id3);
    assert(id3 != id1 && dag_len(&arena) == 2);
    OK_U8(dag_node_kind(&arena, id1), k);
    assert(k == K_ATOM);
    OK_U32(dag_node_left(&arena, id1), n);
    assert(n == 7);
    OK_U32(dag_node_right(&arena, id1), n);
    assert(n == 9);
    OK_U64(dag_node_hash(&arena, id1), h);
    assert(h == dag_hash_parts(K_ATOM, 7, 9));
    OK_U8(dag_node_eq(&arena, id1, id2), k);
    assert(k == 1);
    OK_U8(dag_node_eq(&arena, id1, id3), k);
    assert(k == 0);
    EXPECT_ERR_U8(dag_node_eq(&arena, id1, 999), DagErr_InvalidHandle);

    NodeId app1 = 0;
    NodeId app1b = 0;
    NodeId app2 = 0;
    NodeId bind1 = 0;
    NodeId child = 0;
    OK_NODE(dag_intern(&arena, K_APP, id1, id3), app1);
    OK_NODE(dag_intern(&arena, K_APP, id1, id3), app1b);
    assert(app1 == app1b);
    OK_NODE(dag_intern(&arena, K_APP, id3, id1), app2);
    assert(app1 != app2);
    OK_NODE(dag_intern(&arena, K_BIND, id1, 42), bind1);
    assert(dag_len(&arena) == 5);
    OK_U32(dag_child_count(&arena, id1), n);
    assert(n == 0);
    OK_U32(dag_child_count(&arena, app1), n);
    assert(n == 2);
    OK_U32(dag_child_count(&arena, bind1), n);
    assert(n == 1);
    OK_NODE(dag_child_at(&arena, app1, 0), child);
    assert(child == id1);
    OK_NODE(dag_child_at(&arena, app1, 1), child);
    assert(child == id3);
    OK_NODE(dag_child_at(&arena, bind1, 0), child);
    assert(child == id1);
    EXPECT_ERR_NODE(dag_child_at(&arena, app1, 2), DagErr_InvalidIndex);
    EXPECT_ERR_NODE(dag_child_at(&arena, bind1, 1), DagErr_InvalidIndex);
    EXPECT_ERR_NODE(dag_child_at(&arena, id1, 0), DagErr_InvalidIndex);
    EXPECT_ERR_NODE(dag_intern(&arena, K_APP, id1, 9999), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_intern(&arena, K_APP, 0, id1), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_intern(&arena, K_BIND, 9999, 0), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_intern(&arena, 255, 1, 1), DagErr_InvalidKind);

    /* 3. Forced hash-bucket collisions still deduplicate and preserve entries */
    const uint32_t bc = dag_bucket_capacity();
    assert(bc == 32768 && (bc & (bc - 1)) == 0);
    const uint64_t bmask = (uint64_t)(bc - 1);
    memset(seen_bucket, 0, sizeof(seen_bucket));
    uint32_t col_a = 0;
    uint32_t col_b = 0;
    for (uint32_t x = 1; x < 200000 && col_b == 0; ++x) {
        uint64_t hh = dag_hash_parts(K_ATOM, x, 0);
        uint32_t b = (uint32_t)(hh & bmask);
        if (seen_bucket[b] != 0) {
            col_a = (uint32_t)seen_bucket[b];
            col_b = x;
        } else {
            seen_bucket[b] = (int32_t)x;
        }
    }
    assert(col_a > 0 && col_b > 0 && col_a != col_b);
    const uint32_t target_bucket =
        (uint32_t)(dag_hash_parts(K_ATOM, col_a, 0) & bmask);
    assert(target_bucket == (uint32_t)(dag_hash_parts(K_ATOM, col_b, 0) & bmask));

    uint32_t cols[4];
    cols[0] = col_a;
    cols[1] = col_b;
    uint32_t ncols = 2;
    for (uint32_t x = col_b + 1; x < 2000000 && ncols < 4; ++x) {
        uint64_t hh = dag_hash_parts(K_ATOM, x, 0);
        if ((uint32_t)(hh & bmask) == target_bucket) {
            cols[ncols] = x;
            ncols++;
        }
    }
    assert(ncols == 4);

    const uint32_t before_collision = dag_len(&arena);
    NodeId col_ids[4] = {0, 0, 0, 0};
    for (uint32_t i = 0; i < 4; ++i) {
        OK_NODE(dag_intern(&arena, K_ATOM, cols[i], 0), col_ids[i]);
        assert(dag_is_valid(&arena, col_ids[i]));
        assert(dag_len(&arena) == before_collision + i + 1);
        OK_U32(dag_node_left(&arena, col_ids[i]), n);
        assert(n == cols[i]);
        NodeId again = 0;
        OK_NODE(dag_intern(&arena, K_ATOM, cols[i], 0), again);
        assert(again == col_ids[i]);
        assert(dag_len(&arena) == before_collision + i + 1);
        OK_U64(dag_node_hash(&arena, col_ids[i]), h);
        assert((uint32_t)(h & bmask) == target_bucket);
    }
    for (uint32_t i = 0; i < 4; ++i) {
        for (uint32_t j = i + 1; j < 4; ++j) {
            assert(col_ids[i] != col_ids[j]);
        }
    }

    /* 4. Explicit WorkStack LIFO, typed errors, and capacity exhaustion */
    workstack_init(&stack);
    assert(workstack_len(&stack) == 0);
    assert(workstack_max_depth(&stack) == 0);
    assert(workstack_push_count(&stack) == 0);
    assert(workstack_pop_count(&stack) == 0);
    EXPECT_ERR_U32(workstack_push(&stack, 0, 0), DagErr_InvalidHandle);
    EXPECT_ERR_U32(workstack_push(&stack, 1, 2), DagErr_InvalidValue);
    assert(workstack_len(&stack) == 0);
    uint32_t wl = 0;
    OK_U32(workstack_push(&stack, 10, 0), wl);
    assert(wl == 1);
    OK_U32(workstack_push(&stack, 20, 1), wl);
    assert(wl == 2);
    assert(workstack_len(&stack) == 2 && workstack_max_depth(&stack) == 2);
    assert(workstack_push_count(&stack) == 2 && workstack_pop_count(&stack) == 0);
    NodeId popped_node = 0;
    uint8_t popped_state = 0;
    OK_U32(workstack_pop(&stack, &popped_node, &popped_state), wl);
    assert(wl == 1 && popped_node == 20 && popped_state == 1);
    OK_U32(workstack_pop(&stack, &popped_node, &popped_state), wl);
    assert(wl == 0 && popped_node == 10 && popped_state == 0);
    EXPECT_ERR_U32(
        workstack_pop(&stack, &popped_node, &popped_state),
        DagErr_StackEmpty
    );
    assert(workstack_pop_count(&stack) == 2 && workstack_max_depth(&stack) == 2);

    workstack_init(&stack);
    for (uint32_t i = 0; i < WS_CAP; ++i) {
        OK_U32(workstack_push(&stack, 1 + (i % 64), 0), wl);
        assert(wl == i + 1);
    }
    assert(workstack_len(&stack) == WS_CAP);
    assert(workstack_max_depth(&stack) == WS_CAP);
    assert(workstack_push_count(&stack) == (uint64_t)WS_CAP);
    EXPECT_ERR_U32(workstack_push(&stack, 1, 0), DagErr_CapacityExhausted);
    assert(workstack_len(&stack) == WS_CAP);

    /* 5. Deep >= 10,000 chain iterative post-order (zero recursion) */
    dag_reset(&arena);
    assert(dag_len(&arena) == 0);
    NodeId leaf = 0;
    OK_NODE(dag_intern(&arena, K_ATOM, 123, 456), leaf);
    assert(leaf == 1);
    const uint32_t DEPTH = 12000;
    NodeId root = leaf;
    for (uint32_t d = 0; d < DEPTH; ++d) {
        NodeId next = 0;
        OK_NODE(dag_intern(&arena, K_APP, root, leaf), next);
        root = next;
    }
    assert(dag_len(&arena) == DEPTH + 1);
    assert(dag_is_valid(&arena, root));

    workstack_init(&stack);
    out_len = 0;
    uint32_t ret = 0;
    OK_U32(dag_postorder(&arena, root, &stack, out_ids, 17000, &out_len), ret);
    assert(ret == DEPTH + 1 && out_len == DEPTH + 1);
    assert(workstack_len(&stack) == 0);
    assert(workstack_max_depth(&stack) > 0);
    assert(workstack_max_depth(&stack) <= WS_CAP);
    assert(workstack_push_count(&stack) > 0 && workstack_pop_count(&stack) > 0);

    memset(visited, 0, sizeof(visited));
    memset(pos_of, 0, sizeof(pos_of));
    for (uint32_t i = 0; i < out_len; ++i) {
        NodeId nid = out_ids[i];
        assert(nid >= 1 && nid <= dag_len(&arena));
        assert(visited[nid - 1] == 0);
        visited[nid - 1] = 1;
        pos_of[nid - 1] = i;
    }
    assert(out_ids[0] == leaf && out_ids[out_len - 1] == root);
    for (NodeId nid = 1; nid <= dag_len(&arena); ++nid) {
        uint8_t nd_kind = 0;
        OK_U8(dag_node_kind(&arena, nid), nd_kind);
        if (nd_kind == K_APP) {
            uint32_t lch = 0;
            uint32_t rch = 0;
            OK_U32(dag_node_left(&arena, nid), lch);
            OK_U32(dag_node_right(&arena, nid), rch);
            assert(pos_of[lch - 1] < pos_of[nid - 1]);
            assert(pos_of[rch - 1] < pos_of[nid - 1]);
        } else if (nd_kind == K_BIND) {
            uint32_t ch = 0;
            OK_U32(dag_node_left(&arena, nid), ch);
            assert(pos_of[ch - 1] < pos_of[nid - 1]);
        }
    }

    /* Shared DAG is emitted once per reachable node, not exponentially */
    dag_reset(&arena);
    leaf = 0;
    OK_NODE(dag_intern(&arena, K_ATOM, 5, 5), leaf);
    NodeId sa = 0;
    NodeId sb = 0;
    NodeId sroot = 0;
    OK_NODE(dag_intern(&arena, K_APP, leaf, leaf), sa);
    OK_NODE(dag_intern(&arena, K_APP, sa, sa), sb);
    OK_NODE(dag_intern(&arena, K_APP, sb, sb), sroot);
    assert(dag_len(&arena) == 4);
    workstack_init(&stack);
    OK_U32(dag_postorder(&arena, sroot, &stack, out_ids, 17000, &out_len), ret);
    assert(ret == 4 && out_len == 4);
    assert(out_ids[0] == leaf && out_ids[1] == sa);
    assert(out_ids[2] == sb && out_ids[3] == sroot);
    EXPECT_ERR_U32(
        dag_postorder(&arena, sroot, &stack, out_ids, 2, &out_len),
        DagErr_CapacityExhausted
    );

    /* 6. Arena capacity exhaustion + dedup-before-capacity + out-of-range handle */
    dag_reset(&arena);
    for (uint32_t i = 0; i < ARENA_CAP; ++i) {
        NodeId nid = 0;
        OK_NODE(dag_intern(&arena, K_ATOM, i, 0), nid);
        assert(nid == i + 1);
    }
    assert(dag_len(&arena) == ARENA_CAP);
    assert(dag_is_valid(&arena, 1) && dag_is_valid(&arena, ARENA_CAP));
    assert(!dag_is_valid(&arena, ARENA_CAP + 1));
    NodeId dup = 0;
    OK_NODE(dag_intern(&arena, K_ATOM, 0, 0), dup);
    assert(dup == 1);
    OK_NODE(dag_intern(&arena, K_ATOM, ARENA_CAP - 1, 0), dup);
    assert(dup == ARENA_CAP);
    EXPECT_ERR_NODE(
        dag_intern(&arena, K_ATOM, ARENA_CAP, 0),
        DagErr_CapacityExhausted
    );
    assert(dag_len(&arena) == ARENA_CAP);
    EXPECT_ERR_U8(dag_node_kind(&arena, ARENA_CAP + 1), DagErr_InvalidHandle);

    /* 7. PairCache bidirectional canonicalization + hit/miss + capacity gates */
    dag_reset(&arena);
    for (uint32_t i = 0; i < 100; ++i) {
        NodeId nid = 0;
        OK_NODE(dag_intern(&arena, K_ATOM, 1000 + i, 7), nid);
        assert(nid == i + 1);
    }
    assert(dag_len(&arena) == 100);

    pair_cache_init(&cache);
    assert(pair_cache_len(&cache) == 0);
    assert(pair_cache_hits(&cache) == 0 && pair_cache_misses(&cache) == 0);
    EXPECT_ERR_PAIR(pair_cache_get(&cache, &arena, 0, 1), DagErr_InvalidHandle);
    EXPECT_ERR_PAIR(pair_cache_get(&cache, &arena, 1, 101), DagErr_InvalidHandle);
    EXPECT_ERR_U32(pair_cache_put(&cache, &arena, 0, 1, true), DagErr_InvalidHandle);
    EXPECT_ERR_U32(pair_cache_put(&cache, &arena, 1, 101, false), DagErr_InvalidHandle);
    assert(pair_cache_len(&cache) == 0);
    assert(pair_cache_hits(&cache) == 0 && pair_cache_misses(&cache) == 0);

    __fmx_res_PairLookup_DagErr lr = pair_cache_get(&cache, &arena, 1, 2);
    assert(lr.is_ok && !lr.u.ok.hit && !lr.u.ok.value);
    assert(pair_cache_misses(&cache) == 1);
    uint32_t cnt = 0;
    OK_U32(pair_cache_put(&cache, &arena, 1, 2, true), cnt);
    assert(cnt == 1 && pair_cache_len(&cache) == 1);
    lr = pair_cache_get(&cache, &arena, 1, 2);
    assert(lr.is_ok && lr.u.ok.hit && lr.u.ok.value);
    lr = pair_cache_get(&cache, &arena, 2, 1);
    assert(lr.is_ok && lr.u.ok.hit && lr.u.ok.value);
    assert(pair_cache_hits(&cache) == 2 && pair_cache_misses(&cache) == 1);
    OK_U32(pair_cache_put(&cache, &arena, 2, 1, false), cnt);
    assert(cnt == 1 && pair_cache_len(&cache) == 1);
    lr = pair_cache_get(&cache, &arena, 1, 2);
    assert(lr.is_ok && lr.u.ok.hit && !lr.u.ok.value);
    assert(pair_cache_hits(&cache) == 3);
    OK_U32(pair_cache_put(&cache, &arena, 3, 3, true), cnt);
    assert(cnt == 2 && pair_cache_len(&cache) == 2);
    lr = pair_cache_get(&cache, &arena, 3, 3);
    assert(lr.is_ok && lr.u.ok.hit && lr.u.ok.value);
    assert(pair_cache_hits(&cache) == 4);

    for (uint32_t a = 1; a <= 100 && pair_cache_len(&cache) < PAIR_CAP; ++a) {
        for (uint32_t b = a; b <= 100 && pair_cache_len(&cache) < PAIR_CAP; ++b) {
            if ((a == 1 && b == 2) || (a == 3 && b == 3)) {
                continue;
            }
            OK_U32(pair_cache_put(&cache, &arena, a, b, true), cnt);
        }
    }
    assert(pair_cache_len(&cache) == PAIR_CAP);
    lr = pair_cache_get(&cache, &arena, 100, 100);
    assert(lr.is_ok && !lr.u.ok.hit && !lr.u.ok.value);
    assert(pair_cache_misses(&cache) == 2);
    EXPECT_ERR_U32(
        pair_cache_put(&cache, &arena, 100, 100, true),
        DagErr_CapacityExhausted
    );
    assert(pair_cache_len(&cache) == PAIR_CAP);
    OK_U32(pair_cache_put(&cache, &arena, 2, 1, true), cnt);
    assert(cnt == PAIR_CAP);
    lr = pair_cache_get(&cache, &arena, 1, 2);
    assert(lr.is_ok && lr.u.ok.hit && lr.u.ok.value);
    assert(pair_cache_hits(&cache) == 5);
    EXPECT_ERR_U32(pair_cache_put(&cache, &arena, 101, 1, true), DagErr_InvalidHandle);

    pair_cache_clear(&cache);
    assert(pair_cache_len(&cache) == 0);
    assert(pair_cache_hits(&cache) == 0 && pair_cache_misses(&cache) == 0);

    /* 8. Tampered C-ABI structs must fail closed without traps, wrap, or UB */
    dag_reset(&arena);
    NodeId ta = 0;
    NodeId tb = 0;
    NodeId tapp = 0;
    NodeId tbind = 0;
    uint32_t tc = 0;
    OK_NODE(dag_intern(&arena, K_ATOM, 3, 4), ta);
    OK_NODE(dag_intern(&arena, K_ATOM, 5, 6), tb);
    OK_NODE(dag_intern(&arena, K_APP, ta, tb), tapp);
    OK_NODE(dag_intern(&arena, K_BIND, ta, 42), tbind);
    assert(dag_len(&arena) == 4);

    /* 8a. Corrupted arena.count beyond capacity: handles fail closed, len clamps */
    memcpy(&bad_arena, &arena, sizeof(bad_arena));
    bad_arena.count = ARENA_CAP + 1;
    assert(dag_len(&bad_arena) == ARENA_CAP);
    assert(!dag_is_valid(&bad_arena, 1));
    assert(!dag_is_valid(&bad_arena, ARENA_CAP));
    EXPECT_ERR_U8(dag_node_kind(&bad_arena, 1), DagErr_InvalidHandle);
    EXPECT_ERR_U32(dag_node_left(&bad_arena, 1), DagErr_InvalidHandle);
    EXPECT_ERR_U32(dag_node_right(&bad_arena, 1), DagErr_InvalidHandle);
    EXPECT_ERR_U64(dag_node_hash(&bad_arena, 1), DagErr_InvalidHandle);
    EXPECT_ERR_U8(dag_node_eq(&bad_arena, 1, 2), DagErr_InvalidHandle);
    EXPECT_ERR_U32(dag_child_count(&bad_arena, 1), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_child_at(&bad_arena, 1, 0), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_intern(&bad_arena, K_ATOM, 9, 9), DagErr_CapacityExhausted);
    EXPECT_ERR_NODE(dag_intern(&bad_arena, K_APP, 1, 2), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_intern(&bad_arena, K_BIND, 1, 2), DagErr_InvalidHandle);
    workstack_init(&stack);
    EXPECT_ERR_U32(
        dag_postorder(&bad_arena, 1, &stack, out_ids, 17000, &out_len),
        DagErr_InvalidHandle
    );
    pair_cache_init(&cache);
    EXPECT_ERR_PAIR(pair_cache_get(&cache, &bad_arena, 1, 2), DagErr_InvalidHandle);
    EXPECT_ERR_U32(pair_cache_put(&cache, &bad_arena, 1, 2, true), DagErr_InvalidHandle);

    bad_arena.count = UINT32_MAX;
    assert(dag_len(&bad_arena) == ARENA_CAP);
    assert(!dag_is_valid(&bad_arena, 1));
    assert(!dag_is_valid(&bad_arena, ARENA_CAP));
    EXPECT_ERR_U8(dag_node_kind(&bad_arena, 1), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_intern(&bad_arena, K_ATOM, 1, 2), DagErr_CapacityExhausted);
    EXPECT_ERR_NODE(dag_intern(&bad_arena, K_APP, 1, 2), DagErr_InvalidHandle);

    /* 8b. Tampered hash buckets pointing out of range never index or trap */
    memcpy(&bad_arena, &arena, sizeof(bad_arena));
    for (uint32_t bi = 0; bi < bc; ++bi) {
        bad_arena.buckets[bi] = UINT32_MAX;
    }
    EXPECT_ERR_NODE(dag_intern(&bad_arena, K_ATOM, 11, 22), DagErr_CapacityExhausted);

    /* 8c. Tampered node kind / child handles fail closed in every entry point */
    memcpy(&bad_arena, &arena, sizeof(bad_arena));
    bad_arena.kinds[tapp - 1] = 255;
    EXPECT_ERR_U8(dag_node_kind(&bad_arena, tapp), DagErr_InvalidKind);
    EXPECT_ERR_U32(dag_node_left(&bad_arena, tapp), DagErr_InvalidKind);
    EXPECT_ERR_U32(dag_node_right(&bad_arena, tapp), DagErr_InvalidKind);
    EXPECT_ERR_U32(dag_child_count(&bad_arena, tapp), DagErr_InvalidKind);
    EXPECT_ERR_NODE(dag_child_at(&bad_arena, tapp, 0), DagErr_InvalidKind);
    workstack_init(&stack);
    EXPECT_ERR_U32(
        dag_postorder(&bad_arena, tapp, &stack, out_ids, 17000, &out_len),
        DagErr_InvalidKind
    );

    memcpy(&bad_arena, &arena, sizeof(bad_arena));
    bad_arena.left[tapp - 1] = UINT32_MAX;
    EXPECT_ERR_U32(dag_node_left(&bad_arena, tapp), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_child_at(&bad_arena, tapp, 0), DagErr_InvalidHandle);
    workstack_init(&stack);
    EXPECT_ERR_U32(
        dag_postorder(&bad_arena, tapp, &stack, out_ids, 17000, &out_len),
        DagErr_InvalidHandle
    );
    bad_arena.left[tapp - 1] = 0;
    EXPECT_ERR_U32(dag_node_left(&bad_arena, tapp), DagErr_InvalidHandle);
    workstack_init(&stack);
    EXPECT_ERR_U32(
        dag_postorder(&bad_arena, tapp, &stack, out_ids, 17000, &out_len),
        DagErr_InvalidHandle
    );

    memcpy(&bad_arena, &arena, sizeof(bad_arena));
    bad_arena.right[tapp - 1] = ARENA_CAP + 5;
    EXPECT_ERR_U32(dag_node_right(&bad_arena, tapp), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_child_at(&bad_arena, tapp, 1), DagErr_InvalidHandle);
    workstack_init(&stack);
    EXPECT_ERR_U32(
        dag_postorder(&bad_arena, tapp, &stack, out_ids, 17000, &out_len),
        DagErr_InvalidHandle
    );

    memcpy(&bad_arena, &arena, sizeof(bad_arena));
    bad_arena.left[tbind - 1] = 0;
    EXPECT_ERR_U32(dag_node_left(&bad_arena, tbind), DagErr_InvalidHandle);
    EXPECT_ERR_NODE(dag_child_at(&bad_arena, tbind, 0), DagErr_InvalidHandle);
    uint32_t bind_right = 0;
    OK_U32(dag_node_right(&bad_arena, tbind), bind_right);
    assert(bind_right == 42);

    /* 8d. Tampered self-cycle is still rejected deterministically */
    memcpy(&bad_arena, &arena, sizeof(bad_arena));
    bad_arena.left[tapp - 1] = tapp;
    workstack_init(&stack);
    EXPECT_ERR_U32(
        dag_postorder(&bad_arena, tapp, &stack, out_ids, 17000, &out_len),
        DagErr_CycleDetected
    );

    /* 8e. Tampered WorkStack len/max_depth/counters clamp or saturate */
    workstack_init(&stack);
    OK_U32(workstack_push(&stack, 7, 0), tc);
    memcpy(&bad_stack, &stack, sizeof(bad_stack));
    bad_stack.len = UINT32_MAX;
    assert(workstack_len(&bad_stack) == WS_CAP);
    EXPECT_ERR_U32(workstack_push(&bad_stack, 8, 0), DagErr_CapacityExhausted);
    NodeId pn = 0;
    uint8_t ps = 0;
    EXPECT_ERR_U32(workstack_pop(&bad_stack, &pn, &ps), DagErr_InvalidValue);
    assert(bad_stack.len == UINT32_MAX);
    bad_stack.len = WS_CAP + 1;
    assert(workstack_len(&bad_stack) == WS_CAP);
    EXPECT_ERR_U32(workstack_pop(&bad_stack, &pn, &ps), DagErr_InvalidValue);
    EXPECT_ERR_U32(workstack_push(&bad_stack, 8, 0), DagErr_CapacityExhausted);
    bad_stack.len = 1;
    bad_stack.max_depth = UINT32_MAX;
    assert(workstack_max_depth(&bad_stack) == WS_CAP);
    bad_stack.len = 0;
    bad_stack.max_depth = 0;
    bad_stack.pushes = UINT64_MAX;
    bad_stack.pops = UINT64_MAX;
    OK_U32(workstack_push(&bad_stack, 9, 0), tc);
    assert(tc == 1);
    assert(workstack_push_count(&bad_stack) == UINT64_MAX);
    OK_U32(workstack_pop(&bad_stack, &pn, &ps), tc);
    assert(tc == 0 && pn == 9 && ps == 0);
    assert(workstack_pop_count(&bad_stack) == UINT64_MAX);

    /* dag_postorder sanitizes a tampered stack len/max_depth before reuse */
    memcpy(&bad_stack, &stack, sizeof(bad_stack));
    bad_stack.len = UINT32_MAX;
    bad_stack.max_depth = UINT32_MAX;
    memcpy(&bad_arena, &arena, sizeof(bad_arena));
    OK_U32(dag_postorder(&bad_arena, tapp, &bad_stack, out_ids, 17000, &out_len), tc);
    assert(tc == 3 && out_len == 3);

    /* 8f. Tampered PairCache count/states/counters fail closed or saturate */
    pair_cache_init(&cache);
    OK_U32(pair_cache_put(&cache, &arena, ta, tb, true), tc);
    assert(tc == 1);
    memcpy(&bad_cache, &cache, sizeof(bad_cache));
    bad_cache.count = UINT32_MAX;
    assert(pair_cache_len(&bad_cache) == PAIR_CAP);
    EXPECT_ERR_PAIR(pair_cache_get(&bad_cache, &arena, ta, tb), DagErr_InvalidValue);
    EXPECT_ERR_U32(pair_cache_put(&bad_cache, &arena, ta, tb, false), DagErr_InvalidValue);
    bad_cache.count = PAIR_CAP + 1;
    assert(pair_cache_len(&bad_cache) == PAIR_CAP);
    EXPECT_ERR_PAIR(pair_cache_get(&bad_cache, &arena, ta, tb), DagErr_InvalidValue);
    EXPECT_ERR_U32(pair_cache_put(&bad_cache, &arena, ta, tb, false), DagErr_InvalidValue);

    memcpy(&bad_cache, &cache, sizeof(bad_cache));
    bad_cache.count = PAIR_CAP;
    EXPECT_ERR_U32(pair_cache_put(&bad_cache, &arena, ta, ta, true), DagErr_CapacityExhausted);

    memcpy(&bad_cache, &cache, sizeof(bad_cache));
    memset(bad_cache.states, 1, sizeof(bad_cache.states));
    memset(bad_cache.keys_a, 0, sizeof(bad_cache.keys_a));
    memset(bad_cache.keys_b, 0, sizeof(bad_cache.keys_b));
    bad_cache.count = 0;
    EXPECT_ERR_PAIR(pair_cache_get(&bad_cache, &arena, ta, tb), DagErr_CapacityExhausted);
    EXPECT_ERR_U32(pair_cache_put(&bad_cache, &arena, ta, tb, true), DagErr_CapacityExhausted);

    memcpy(&bad_cache, &cache, sizeof(bad_cache));
    bad_cache.hits = UINT64_MAX;
    bad_cache.misses = UINT64_MAX;
    lr = pair_cache_get(&bad_cache, &arena, ta, tb);
    assert(lr.is_ok && lr.u.ok.hit && lr.u.ok.value);
    assert(pair_cache_hits(&bad_cache) == UINT64_MAX);
    lr = pair_cache_get(&bad_cache, &arena, ta, ta);
    assert(lr.is_ok && !lr.u.ok.hit && !lr.u.ok.value);
    assert(pair_cache_misses(&bad_cache) == UINT64_MAX);

    printf(
        "[fmx_dag_arena] PASS: hash-consing dedup + collision probing + "
        "%u-deep iterative postorder + PairCache invariants\n",
        (unsigned)DEPTH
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
    parser = argparse.ArgumentParser(description="Verify fmx_dag_arena wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_dag_arena_") as td:
        work = Path(td)
        diag = work / "fmx_dag_arena.diag"
        emit_prefix = work / "fmx_dag_arena_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        source_text = FMX_SRC.read_text(encoding="utf-8")
        if "fn dag_handle_valid(in a: DagArena, id: NodeId) -> bool" not in source_text:
            raise RuntimeError("dag_handle_valid must take DagArena by `in` borrow")
        if "fn dag_handle_valid(a: DagArena" in source_text:
            raise RuntimeError("dag_handle_valid still passes DagArena by value")
        emissive = emit_prefix.with_suffix(".c").read_text(encoding="utf-8")
        if "dag_handle_valid(const DagArena *" not in emissive:
            raise RuntimeError(
                "emitted C must pass DagArena by const pointer (no 416 KiB by-value copy)"
            )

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
        print(run([str(host_bin)], cwd=work))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
