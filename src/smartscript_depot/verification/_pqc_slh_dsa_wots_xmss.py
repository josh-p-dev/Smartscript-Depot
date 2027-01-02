"""FIPS 205 SLH-DSA WOTS+, XMSS, and Hypertree routines."""

from __future__ import annotations

import hashlib
import hmac

from smartscript_depot.verification._pqc_slh_dsa_hash import _Adrs, _TweakableHash
from smartscript_depot.verification._pqc_slh_dsa_params import (
    _ADRS_LEN,
    _ADRS_TREE,
    _ADRS_WOTS_HASH,
    _ADRS_WOTS_PK,
    _ADRS_WOTS_PRF,
    _PACK_U32,
    _ZERO_12,
    SlhDsaParams,
)


def _base_2b(data: bytes, b: int, out_len: int) -> list[int]:
    """FIPS 205 Algorithm 4: base_2b(X, b, out_len)."""
    in_idx = 0
    bits = 0
    total = 0
    mask = (1 << b) - 1
    out: list[int] = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + data[in_idx]
            in_idx += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def _wots_msg_and_csum(msg: bytes, params: SlhDsaParams) -> list[int]:
    """Compute base-w message digits plus WOTS+ checksum digits."""
    digits = _base_2b(msg, params.lg_w, params.len1)
    csum = sum(params.w - 1 - d for d in digits)
    shift = (8 - ((params.len2 * params.lg_w) % 8)) % 8
    csum <<= shift
    csum_byte_len = (params.len2 * params.lg_w + 7) // 8
    csum_bytes = csum.to_bytes(csum_byte_len, "big")
    digits.extend(_base_2b(csum_bytes, params.lg_w, params.len2))
    return digits


def _init_wots_buffers(
    pk_seed: bytes,
    sk_seed: bytes,
    adrs_buf: bytearray,
    keypair: int,
    n: int,
) -> tuple[bytearray, bytearray]:
    """Build contiguous SHAKE256 PRF and F buffers for a WOTS+ leaf."""
    prf_buf = bytearray(n + _ADRS_LEN + n)
    prf_buf[:n] = pk_seed
    prf_buf[n : n + _ADRS_LEN] = adrs_buf
    _PACK_U32(prf_buf, n + 16, _ADRS_WOTS_PRF)
    prf_buf[n + 20 : n + 32] = _ZERO_12
    _PACK_U32(prf_buf, n + 20, keypair)
    prf_buf[n + _ADRS_LEN :] = sk_seed

    f_buf = bytearray(n + _ADRS_LEN + n)
    f_buf[:n] = pk_seed
    f_buf[n : n + _ADRS_LEN] = adrs_buf
    _PACK_U32(f_buf, n + 16, _ADRS_WOTS_HASH)
    f_buf[n + 20 : n + 32] = _ZERO_12
    _PACK_U32(f_buf, n + 20, keypair)
    return prf_buf, f_buf


def _chain(
    x: bytes,
    start: int,
    steps: int,
    pk_seed: bytes,
    adrs: _Adrs,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 5: WOTS+ chaining function."""
    if steps == 0:
        return x
    n = th._n
    adrs_buf = adrs._buf
    if th._is_shake:
        buf = th._shake_f_buf
        buf[:n] = pk_seed
        buf[n : n + _ADRS_LEN] = adrs_buf
        hash_off = n + 28
        msg_off = n + _ADRS_LEN
        msg_end = msg_off + n
        shake = hashlib.shake_256
        tmp = x
        for j in range(start, start + steps):
            _PACK_U32(buf, hash_off, j)
            buf[msg_off:msg_end] = tmp
            tmp = shake(buf).digest(n)
        _PACK_U32(adrs_buf, 28, start + steps - 1)
        return tmp
    tmp = x
    for j in range(start, start + steps):
        _PACK_U32(adrs_buf, 28, j)
        tmp = th.f(pk_seed, adrs, tmp)
    return tmp


def _wots_pk_gen(
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 6: wots_pkGen."""
    n = params.n
    steps = params.w - 1
    len_wots = params.len_wots
    keypair = adrs.get_key_pair_address()
    tmp = bytearray(len_wots * n)

    if th._is_shake:
        prf_buf, f_buf = _init_wots_buffers(pk_seed, sk_seed, adrs._buf, keypair, n)
        chain_off = n + 24
        hash_off = n + 28
        msg_off = n + _ADRS_LEN
        msg_end = msg_off + n
        shake = hashlib.shake_256
        for i in range(len_wots):
            _PACK_U32(prf_buf, chain_off, i)
            node = shake(prf_buf).digest(n)
            _PACK_U32(f_buf, chain_off, i)
            for j in range(steps):
                _PACK_U32(f_buf, hash_off, j)
                f_buf[msg_off:msg_end] = node
                node = shake(f_buf).digest(n)
            tmp[i * n : (i + 1) * n] = node
    else:
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(_ADRS_WOTS_PRF)
        sk_adrs.set_key_pair_address(keypair)
        work_adrs = adrs.copy()
        for i in range(len_wots):
            sk_adrs.set_chain_address(i)
            sk = th.prf(pk_seed, sk_seed, sk_adrs)
            work_adrs.set_chain_address(i)
            tmp[i * n : (i + 1) * n] = _chain(sk, 0, steps, pk_seed, work_adrs, th)

    wots_pk_adrs = adrs.copy()
    wots_pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    wots_pk_adrs.set_key_pair_address(keypair)
    return th.t_l(pk_seed, wots_pk_adrs, bytes(tmp))


def _wots_sign_and_pk(
    msg: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> tuple[bytes, bytes]:
    """Compute both WOTS+ signature and WOTS+ public key in a single chain pass."""
    digits = _wots_msg_and_csum(msg, params)
    n = params.n
    steps = params.w - 1
    len_wots = params.len_wots
    keypair = adrs.get_key_pair_address()
    sig = bytearray(len_wots * n)
    pk_tmp = bytearray(len_wots * n)

    if th._is_shake:
        prf_buf, f_buf = _init_wots_buffers(pk_seed, sk_seed, adrs._buf, keypair, n)
        chain_off = n + 24
        hash_off = n + 28
        msg_off = n + _ADRS_LEN
        msg_end = msg_off + n
        shake = hashlib.shake_256
        for i, step_count in enumerate(digits):
            _PACK_U32(prf_buf, chain_off, i)
            node = shake(prf_buf).digest(n)
            _PACK_U32(f_buf, chain_off, i)
            for j in range(step_count):
                _PACK_U32(f_buf, hash_off, j)
                f_buf[msg_off:msg_end] = node
                node = shake(f_buf).digest(n)
            sig[i * n : (i + 1) * n] = node
            for j in range(step_count, steps):
                _PACK_U32(f_buf, hash_off, j)
                f_buf[msg_off:msg_end] = node
                node = shake(f_buf).digest(n)
            pk_tmp[i * n : (i + 1) * n] = node
    else:
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(_ADRS_WOTS_PRF)
        sk_adrs.set_key_pair_address(keypair)
        work_adrs = adrs.copy()
        for i, step_count in enumerate(digits):
            sk_adrs.set_chain_address(i)
            sk = th.prf(pk_seed, sk_seed, sk_adrs)
            work_adrs.set_chain_address(i)
            sig_i = _chain(sk, 0, step_count, pk_seed, work_adrs, th)
            sig[i * n : (i + 1) * n] = sig_i
            pk_i = _chain(sig_i, step_count, steps - step_count, pk_seed, work_adrs, th)
            pk_tmp[i * n : (i + 1) * n] = pk_i

    wots_pk_adrs = adrs.copy()
    wots_pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    wots_pk_adrs.set_key_pair_address(keypair)
    return bytes(sig), th.t_l(pk_seed, wots_pk_adrs, bytes(pk_tmp))


def _wots_sign(
    msg: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 7: wots_sign."""
    sig, _pk = _wots_sign_and_pk(msg, sk_seed, pk_seed, adrs, params, th)
    return sig


def _wots_pk_from_sig(
    sig: bytes,
    msg: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 8: wots_pkFromSig."""
    digits = _wots_msg_and_csum(msg, params)
    work_adrs = adrs.copy()
    n = params.n
    w_minus_1 = params.w - 1
    tmp = bytearray(params.len_wots * n)
    for i, d_val in enumerate(digits):
        work_adrs.set_chain_address(i)
        sig_i = sig[i * n : (i + 1) * n]
        tmp[i * n : (i + 1) * n] = _chain(sig_i, d_val, w_minus_1 - d_val, pk_seed, work_adrs, th)
    wots_pk_adrs = adrs.copy()
    wots_pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    wots_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return th.t_l(pk_seed, wots_pk_adrs, bytes(tmp))


def _xmss_node(
    sk_seed: bytes,
    i: int,
    z: int,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 9: xmss_node (iterative bottom-up Merkle traversal)."""
    n = params.n
    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    if z == 0:
        wots_adrs.set_key_pair_address(i)
        return _wots_pk_gen(sk_seed, pk_seed, wots_adrs, params, th)

    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(_ADRS_TREE)
    start_leaf = i << z
    count = 1 << z
    stack: list[tuple[int, bytes]] = []
    pair_buf = bytearray(2 * n)

    for offset in range(count):
        leaf = start_leaf + offset
        wots_adrs.set_key_pair_address(leaf)
        node = _wots_pk_gen(sk_seed, pk_seed, wots_adrs, params, th)
        height = 0
        while stack and stack[-1][0] == height:
            _prev_h, lnode = stack.pop()
            height += 1
            tree_adrs.set_tree_height(height)
            tree_adrs.set_tree_index(leaf >> height)
            pair_buf[:n] = lnode
            pair_buf[n:] = node
            node = th.h(pk_seed, tree_adrs, pair_buf)
        stack.append((height, node))
    return stack[0][1]


def _xmss_sign_and_root(
    msg: bytes,
    sk_seed: bytes,
    idx: int,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> tuple[bytes, bytes]:
    """Single-pass iterative XMSS signature, auth path, and root computation."""
    n = params.n
    hp = params.hp
    count = 1 << hp
    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(_ADRS_TREE)

    auth: list[bytes] = [b""] * hp
    wots_sig = b""
    stack: list[tuple[int, bytes]] = []
    pair_buf = bytearray(2 * n)

    for leaf in range(count):
        wots_adrs.set_key_pair_address(leaf)
        if leaf == idx:
            wots_sig, node = _wots_sign_and_pk(msg, sk_seed, pk_seed, wots_adrs, params, th)
        else:
            node = _wots_pk_gen(sk_seed, pk_seed, wots_adrs, params, th)

        if leaf == (idx ^ 1):
            auth[0] = node

        height = 0
        while stack and stack[-1][0] == height:
            _prev_h, lnode = stack.pop()
            height += 1
            tree_idx = leaf >> height
            tree_adrs.set_tree_height(height)
            tree_adrs.set_tree_index(tree_idx)
            pair_buf[:n] = lnode
            pair_buf[n:] = node
            node = th.h(pk_seed, tree_adrs, pair_buf)
            if height < hp and tree_idx == ((idx >> height) ^ 1):
                auth[height] = node
        stack.append((height, node))

    return wots_sig + b"".join(auth), stack[0][1]


def _xmss_sign(
    msg: bytes,
    sk_seed: bytes,
    idx: int,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 10: xmss_sign."""
    sig, _root = _xmss_sign_and_root(msg, sk_seed, idx, pk_seed, adrs, params, th)
    return sig


def _xmss_pk_from_sig(
    idx: int,
    sig_xmss: bytes,
    msg: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 11: xmss_pkFromSig."""
    n = params.n
    wots_sig_len = params.len_wots * n
    wots_sig = sig_xmss[:wots_sig_len]
    auth = sig_xmss[wots_sig_len:]

    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    wots_adrs.set_key_pair_address(idx)
    node = _wots_pk_from_sig(wots_sig, msg, pk_seed, wots_adrs, params, th)

    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(_ADRS_TREE)
    pair_buf = bytearray(2 * n)
    tree_idx = idx
    for k in range(params.hp):
        tree_adrs.set_tree_height(k + 1)
        auth_k = auth[k * n : (k + 1) * n]
        if ((idx >> k) & 1) == 0:
            tree_idx >>= 1
            tree_adrs.set_tree_index(tree_idx)
            pair_buf[:n] = node
            pair_buf[n:] = auth_k
        else:
            tree_idx = (tree_idx - 1) >> 1
            tree_adrs.set_tree_index(tree_idx)
            pair_buf[:n] = auth_k
            pair_buf[n:] = node
        node = th.h(pk_seed, tree_adrs, pair_buf)
    return node


def _ht_sign(
    msg: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 12: ht_sign."""
    adrs = _Adrs()
    adrs.set_tree_address(idx_tree)
    sig_tmp, root = _xmss_sign_and_root(msg, sk_seed, idx_leaf, pk_seed, adrs, params, th)
    sig_ht = bytearray(sig_tmp)

    hp_mask = (1 << params.hp) - 1
    for j in range(1, params.d):
        idx_leaf = idx_tree & hp_mask
        idx_tree >>= params.hp
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp, root = _xmss_sign_and_root(root, sk_seed, idx_leaf, pk_seed, adrs, params, th)
        sig_ht.extend(sig_tmp)
    return bytes(sig_ht)


def _ht_verify(
    msg: bytes,
    sig_ht: bytes,
    pk_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    pk_root: bytes,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bool:
    """FIPS 205 Algorithm 13: ht_verify."""
    xmss_sig_len = (params.hp + params.len_wots) * params.n
    adrs = _Adrs()
    adrs.set_tree_address(idx_tree)
    sig_tmp = sig_ht[:xmss_sig_len]
    node = _xmss_pk_from_sig(idx_leaf, sig_tmp, msg, pk_seed, adrs, params, th)

    hp_mask = (1 << params.hp) - 1
    for j in range(1, params.d):
        idx_leaf = idx_tree & hp_mask
        idx_tree >>= params.hp
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp = sig_ht[j * xmss_sig_len : (j + 1) * xmss_sig_len]
        node = _xmss_pk_from_sig(idx_leaf, sig_tmp, node, pk_seed, adrs, params, th)
    return hmac.compare_digest(node, pk_root)
