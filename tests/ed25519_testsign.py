"""Test-only Ed25519 SIGNER (RFC 8032) so the tests can play the threat-feed service with a throwaway key.
Never imported by the app: CyberShield itself only verifies, and the real signing key exists only as a Cloudflare secret."""
import hashlib, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cybershield import ed25519 as E  # noqa: E402


def _encode(pt):
    x, y, z, _t = pt
    zi = pow(z, E._P - 2, E._P)
    x, y = x * zi % E._P, y * zi % E._P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


def keypair(seed=None):
    seed = seed or os.urandom(32)
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8
    a |= 1 << 254
    return {'seed': seed, 'a': a, 'prefix': h[32:], 'public': _encode(E._mul(a, E._G))}


def sign(kp, msg):
    r = int.from_bytes(hashlib.sha512(kp['prefix'] + msg).digest(), 'little') % E._L
    R = _encode(E._mul(r, E._G))
    k = int.from_bytes(hashlib.sha512(R + kp['public'] + msg).digest(), 'little') % E._L
    return R + ((r + k * kp['a']) % E._L).to_bytes(32, 'little')
