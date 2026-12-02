#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Ed25519 签名模块 (RFC 8032) · 评审硬伤①修复 (2026-12-02)
优先使用 cryptography 库加速; 不可用时回退纯标准库实现 (零第三方依赖口径不破)。
两种实现签名结果一致 (Ed25519 确定性签名), 交叉验证见 tests/test_ed25519_statestore.py。
接口:
    public_from_seed(seed: bytes) -> bytes   # 32 字节种子 -> 32 字节公钥
    sign(seed: bytes, msg: bytes) -> bytes   # 64 字节签名
    verify(pub: bytes, msg: bytes, sig: bytes) -> bool
"""
import hashlib

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    from cryptography.exceptions import InvalidSignature
    _HAVE_CRYPTO = True
except ImportError:  # 纯标准库回退
    _HAVE_CRYPTO = False

# ---------- 纯标准库实现 (RFC 8032 参考口径) ----------
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x):
    return pow(x, _P - 2, _P)


def _xrecover(y):
    xx = (y * y - 1) * _inv(y * y * _D + 1)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_By = 4 * _inv(5) % _P
_Bx = _xrecover(_By)
_B = [_Bx % _P, _By % _P, 1, (_Bx * _By) % _P]
_IDENT = [0, 1, 0, 0]


def _edwards_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * y2 % _P
    b = (y1 + x1) * x2 % _P
    c = t1 * 2 * _D * t2 % _P
    dd = z1 * 2 * z2 % _P
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return [e * h % _P, f * g % _P, g * h % _P, e * f % _P]


def _scalarmult(p, s):
    q = _IDENT
    while s > 0:
        if s & 1:
            q = _edwards_add(q, p)
        p = _edwards_add(p, p)
        s >>= 1
    return q


def _compress(p):
    x, y, z, _t = p
    zi = _inv(z)
    x = x * zi % _P
    y = y * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    y = int.from_bytes(s, "little")
    sign_bit = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y)
    if x & 1 != sign_bit:
        x = _P - x
    p = [x, y, 1, x * y % _P]
    x_, y_, z_, t_ = p
    if (y_ * y_ - x_ * x_ - z_ * z_ - _D * t_ * t_) % _P != 0:
        return None
    return p


def _clamp(b):
    return int.from_bytes(b, "little") & 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF8 | 0x400


def _pure_public_from_seed(seed):
    h = hashlib.sha512(seed).digest()
    return _compress(_scalarmult(_B, _clamp(h[:32])))


def _pure_sign(seed, msg):
    h = hashlib.sha512(seed).digest()
    a = _clamp(h[:32])
    a_pub = _compress(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    r_enc = _compress(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + a_pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def _pure_verify(pub, msg, sig):
    if len(sig) != 64 or len(pub) != 32:
        return False
    a = _decompress(pub)
    r = _decompress(sig[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    left = _scalarmult(_B, s)
    right = _edwards_add(r, _scalarmult(a, k))
    return _compress(left) == _compress(right)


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
