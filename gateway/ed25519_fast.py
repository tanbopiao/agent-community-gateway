#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Ed25519 签名模块 (RFC 8032)。

优先使用 ``cryptography`` 库加速；不可用时回退纯标准库实现（零第三方依赖口径不破）。
两种实现对同一确定性输入产出相同公钥与签名（见 ``tests/test_ed25519_statestore.py``
中强制回退路径的交叉一致用例）。

对外接口:
    public_from_seed(seed: bytes) -> bytes   # 32 字节种子 -> 32 字节公钥
    sign(seed: bytes, msg: bytes) -> bytes   # 64 字节签名
    verify(pub: bytes, msg: bytes, sig: bytes) -> bool
"""

import hashlib
from typing import Optional, Tuple

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.exceptions import InvalidSignature

    _HAVE_CRYPTO = True
except ImportError:  # 纯标准库回退
    _HAVE_CRYPTO = False

# ---------- 曲线参数 (RFC 8032 / Ed25519) ----------
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = 4 * pow(5, _P - 2, _P) % _P

Point = Tuple[int, int]


def _xrecover(y: int) -> int:
    """由 y 坐标恢复 x 坐标（Ed25519 曲线）。"""
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x & 1:
        x = _P - x
    return x


_B: Point = (_xrecover(_BY), _BY)


def _add(p: Point, q: Point) -> Point:
    """仿射坐标 Edwards 曲线点加。"""
    x1, y1 = p
    x2, y2 = q
    denom_x = (1 + _D * x1 * x2 * y1 * y2) % _P
    denom_y = (1 - _D * x1 * x2 * y1 * y2) % _P
    x3 = (x1 * y2 + x2 * y1) * pow(denom_x, _P - 2, _P) % _P
    y3 = (y1 * y2 + x1 * x2) * pow(denom_y, _P - 2, _P) % _P
    return x3, y3


def _scalarmult(p: Point, s: int) -> Point:
    """标量乘法（双进制倍点加法）。"""
    q: Point = (0, 1)
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _encode(p: Point) -> bytes:
    x, y = p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decode(s: bytes) -> Optional[Point]:
    """解压 32 字节编码为曲线点；不在曲线上返回 None。"""
    y = int.from_bytes(s, "little")
    sign_bit = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y)
    if x & 1 != sign_bit:
        x = _P - x
    if (y * y - x * x - 1 - _D * x * x * y * y) % _P != 0:
        return None
    return x, y


def _clamp(b: bytes) -> int:
    """私钥标量截断与置位（RFC 8032）。"""
    a = int.from_bytes(b, "little")
    a &= (1 << 255) - 8
    a &= ~(1 << 255)
    a |= 1 << 254
    return a


# ---------- 纯标准库实现 ----------
def _pure_public_from_seed(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    return _encode(_scalarmult(_B, _clamp(h[:32])))


def _pure_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = _clamp(h[:32])
    a_pub = _encode(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    r_enc = _encode(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + a_pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def _pure_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(sig) != 64 or len(pub) != 32:
        return False
    a = _decode(pub)
    r = _decode(sig[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    return _scalarmult(_B, s) == _add(r, _scalarmult(a, k))


# ---------- 对外接口 ----------
def public_from_seed(seed: bytes) -> bytes:
    if _HAVE_CRYPTO:
        return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return _pure_public_from_seed(seed)


def sign(seed: bytes, msg: bytes) -> bytes:
    if _HAVE_CRYPTO:
        return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    return _pure_sign(seed, msg)


def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if _HAVE_CRYPTO:
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except (InvalidSignature, Exception):
            return False
    return _pure_verify(pub, msg, sig)
