"""FIPS 205 SLH-DSA FORS (Forest of Random Subsets) routines."""

from __future__ import annotations

import hashlib

from smartscript_depot.verification._pqc_slh_dsa_hash import _Adrs, _TweakableHash
from smartscript_depot.verification._pqc_slh_dsa_params import (
    _ADRS_FORS_PRF,
    _ADRS_FORS_ROOTS,
    _ADRS_LEN,
    _PACK_U32,
    _ZERO_12,
    SlhDsaParams,
)
from smartscript_depot.verification._pqc_slh_dsa_wots_xmss import _base_2b


def _fors_sk_gen(
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    idx: int,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 14: fors_skGen."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_FORS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sk_adrs.set_tree_index(idx)
    return th.prf(pk_seed, sk_seed, sk_adrs)


def _fors_tree_sign_and_root_shake(
    base_leaf: int,
    target_idx: int,
    a: int,
    n: int,
    prf_buf: bytearray,
    f_buf: bytearray,
    h_buf: bytearray,
) -> tuple[bytes, list[bytes], bytes]:
    """Single-pass iterative FORS tree traversal for SHAKE256 parameter sets."""
    tree_leaves = 1 << a
    idx_off = n + 28
    ht_off = n + 24
    msg_off = n + _ADRS_LEN
    msg_end = msg_off + n
    h_right_off = msg_off + n
    h_end = h_right_off + n
    shake = hashlib.shake_256

    sk_target = b""
    auth: list[bytes] = [b""] * a
    stack: list[tuple[int, bytes]] = []

    for leaf in range(tree_leaves):
        g_idx = base_leaf + leaf
        _PACK_U32(prf_buf, idx_off, g_idx)
        sk = shake(prf_buf).digest(n)
        if leaf == target_idx:
            sk_target = sk

        _PACK_U32(f_buf, idx_off, g_idx)
        f_buf[msg_off:msg_end] = sk
        node = shake(f_buf).digest(n)
        if leaf == (target_idx ^ 1):
            auth[0] = node

        height = 0
        while stack and stack[-1][0] == height:
            _prev_h, lnode = stack.pop()
            height += 1
            _PACK_U32(h_buf, ht_off, height)
            _PACK_U32(h_buf, idx_off, g_idx >> height)
            h_buf[msg_off:h_right_off] = lnode
            h_buf[h_right_off:h_end] = node
            node = shake(h_buf).digest(n)
            if height < a and (leaf >> height) == ((target_idx >> height) ^ 1):
                auth[height] = node
        stack.append((height, node))

    return sk_target, auth, stack[0][1]


def _fors_node(
    sk_seed: bytes,
    i: int,
    z: int,
    pk_seed: bytes,
    adrs: _Adrs,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 15: fors_node (iterative bottom-up Merkle traversal)."""
    n = th._n
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_FORS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    work_adrs = adrs.copy()
    start_leaf = i << z
    count = 1 << z
    stack: list[tuple[int, bytes]] = []
    pair_buf = bytearray(2 * n)

    for offset in range(count):
        leaf = start_leaf + offset
        sk_adrs.set_tree_index(leaf)
        sk = th.prf(pk_seed, sk_seed, sk_adrs)
        work_adrs.set_tree_height(0)
        work_adrs.set_tree_index(leaf)
        node = th.f(pk_seed, work_adrs, sk)
        height = 0
        while stack and stack[-1][0] == height:
            _prev_h, lnode = stack.pop()
            height += 1
            work_adrs.set_tree_height(height)
            work_adrs.set_tree_index(leaf >> height)
            pair_buf[:n] = lnode
            pair_buf[n:] = node
            node = th.h(pk_seed, work_adrs, pair_buf)
        stack.append((height, node))
    return stack[0][1]


def _fors_sign_and_pk(
    md: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> tuple[bytes, bytes]:
    """Compute both FORS signature and FORS public key in a single pass."""
    a = params.a
    n = params.n
    indices = _base_2b(md, a, params.k)
    sig_fors = bytearray()
    roots = bytearray(params.k * n)
    tree_leaves = 1 << a

    if th._is_shake:
        kp = adrs.get_key_pair_address()
        prf_buf = bytearray(n + _ADRS_LEN + n)
        prf_buf[:n] = pk_seed
        prf_buf[n : n + _ADRS_LEN] = adrs._buf
        _PACK_U32(prf_buf, n + 16, _ADRS_FORS_PRF)
        prf_buf[n + 20 : n + 32] = _ZERO_12
        _PACK_U32(prf_buf, n + 20, kp)
        prf_buf[n + _ADRS_LEN :] = sk_seed

        f_buf = bytearray(n + _ADRS_LEN + n)
        f_buf[:n] = pk_seed
        f_buf[n : n + _ADRS_LEN] = adrs._buf
        _PACK_U32(f_buf, n + 24, 0)

        h_buf = bytearray(n + _ADRS_LEN + 2 * n)
        h_buf[:n] = pk_seed
        h_buf[n : n + _ADRS_LEN] = adrs._buf

        for i, idx in enumerate(indices):
            sk_target, auth, root_i = _fors_tree_sign_and_root_shake(
                i * tree_leaves,
                idx,
                a,
                n,
                prf_buf,
                f_buf,
                h_buf,
            )
            sig_fors.extend(sk_target)
            for auth_node in auth:
                sig_fors.extend(auth_node)
            roots[i * n : (i + 1) * n] = root_i
    else:
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(_ADRS_FORS_PRF)
        sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
        work_adrs = adrs.copy()
        pair_buf = bytearray(2 * n)
        for i, idx in enumerate(indices):
            base_leaf = i * tree_leaves
            sk_target = b""
            auth = [b""] * a
            stack: list[tuple[int, bytes]] = []
            for leaf in range(tree_leaves):
                g_idx = base_leaf + leaf
                sk_adrs.set_tree_index(g_idx)
                sk = th.prf(pk_seed, sk_seed, sk_adrs)
                if leaf == idx:
                    sk_target = sk
                work_adrs.set_tree_height(0)
                work_adrs.set_tree_index(g_idx)
                node = th.f(pk_seed, work_adrs, sk)
                if leaf == (idx ^ 1):
                    auth[0] = node
                height = 0
                while stack and stack[-1][0] == height:
                    _prev_h, lnode = stack.pop()
                    height += 1
                    work_adrs.set_tree_height(height)
                    work_adrs.set_tree_index(g_idx >> height)
                    pair_buf[:n] = lnode
                    pair_buf[n:] = node
                    node = th.h(pk_seed, work_adrs, pair_buf)
                    if height < a and (leaf >> height) == ((idx >> height) ^ 1):
                        auth[height] = node
                stack.append((height, node))
            sig_fors.extend(sk_target)
            for auth_node in auth:
                sig_fors.extend(auth_node)
            roots[i * n : (i + 1) * n] = stack[0][1]

    fors_pk_adrs = adrs.copy()
    fors_pk_adrs.set_type_and_clear(_ADRS_FORS_ROOTS)
    fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return bytes(sig_fors), th.t_l(pk_seed, fors_pk_adrs, bytes(roots))


def _fors_sign(
    md: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 16: fors_sign."""
    sig_fors, _pk = _fors_sign_and_pk(md, sk_seed, pk_seed, adrs, params, th)
    return sig_fors


def _fors_pk_from_sig(
    sig_fors: bytes,
    md: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 17: fors_pkFromSig."""
    indices = _base_2b(md, params.a, params.k)
    n = params.n
    a = params.a
    tree_leaves = 1 << a
    roots = bytearray(params.k * n)
    pair_buf = bytearray(2 * n)
    offset = 0
    work_adrs = adrs.copy()
    for i, idx in enumerate(indices):
        sk = sig_fors[offset : offset + n]
        offset += n
        tree_idx = i * tree_leaves + idx
        work_adrs.set_tree_height(0)
        work_adrs.set_tree_index(tree_idx)
        node = th.f(pk_seed, work_adrs, sk)
        for j in range(a):
            auth_j = sig_fors[offset : offset + n]
            offset += n
            work_adrs.set_tree_height(j + 1)
            if ((idx >> j) & 1) == 0:
                tree_idx >>= 1
                work_adrs.set_tree_index(tree_idx)
                pair_buf[:n] = node
                pair_buf[n:] = auth_j
            else:
                tree_idx = (tree_idx - 1) >> 1
                work_adrs.set_tree_index(tree_idx)
                pair_buf[:n] = auth_j
                pair_buf[n:] = node
            node = th.h(pk_seed, work_adrs, pair_buf)
        roots[i * n : (i + 1) * n] = node
    fors_pk_adrs = adrs.copy()
    fors_pk_adrs.set_type_and_clear(_ADRS_FORS_ROOTS)
    fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return th.t_l(pk_seed, fors_pk_adrs, bytes(roots))
