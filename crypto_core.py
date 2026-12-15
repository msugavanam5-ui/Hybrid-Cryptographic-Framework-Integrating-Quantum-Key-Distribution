"""BB84 (simulated) + ECDH P-256 + HKDF + AES-128-EAX. Research prototype, not for production."""
import random, hashlib
from Crypto.Cipher import AES
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

rng = random.SystemRandom()
QBER_LIMIT = 0.11

def h2(q):
    from math import log2
    return 0 if q <= 0 or q >= 1 else -q*log2(q) - (1-q)*log2(1-q)

def reconcile(a, b, qber):
    """Cascade error correction. Returns (corrected Bob bits, parity bits leaked)."""
    b, leak, n, blocks = b[:], 0, len(a), []
    size = max(8, int(0.73 / max(qber, 0.01)))
    odd = lambda blk: sum(a[i] ^ b[i] for i in blk) % 2
    for p in range(6):
        order = list(range(n))
        if p: rng.shuffle(order)
        new = [order[s:s+size] for s in range(0, n, size)]
        blocks += new
        leak += len(new)
        bad = [x for x in blocks if odd(x)]
        while bad:                                   # backtrack through earlier passes
            blk = min(bad, key=len)
            while len(blk) > 1:                      # binary search for one error
                half = blk[:len(blk)//2]
                leak += 1
                blk = half if odd(half) else blk[len(half):]
            b[blk[0]] ^= 1
            bad = [x for x in blocks if odd(x)]
        size = min(size*2, n//2)
    return b, leak

def toeplitz(bits, out=256):
    """Privacy amplification with a random Toeplitz matrix (seed may be public)."""
    n = len(bits)
    seed = rng.getrandbits(n + out - 1)
    key = int("".join(map(str, bits)), 2)
    res = 0
    for i in range(out):
        res = (res << 1) | (bin((seed >> i) & key).count("1") & 1)
    return res.to_bytes(out//8, "big")

def bb84(n=6000, noise=0.01, eve=False):
    alice, bob = [], []
    for _ in range(n):
        bit, basis = rng.getrandbits(1), rng.getrandbits(1)
        sent, sent_basis = bit, basis
        if eve:                                      # intercept and resend
            eb = rng.getrandbits(1)
            if eb != sent_basis: sent = rng.getrandbits(1)
            sent_basis = eb
        bob_basis = rng.getrandbits(1)
        got = sent if bob_basis == sent_basis else rng.getrandbits(1)
        if rng.random() < noise: got ^= 1
        if bob_basis == basis:                       # sifting
            alice.append(bit); bob.append(got)
    idx = set(rng.sample(range(len(alice)), len(alice)//4))   # sample is then discarded
    qber = sum(alice[i] != bob[i] for i in idx) / len(idx)
    stats = {"qubits": n, "sifted": len(alice), "qber": round(qber, 4)}
    if qber > QBER_LIMIT:
        raise ValueError(f"Aborted: QBER {qber:.1%} exceeds 11%. Possible eavesdropper.")
    a = [v for i, v in enumerate(alice) if i not in idx]
    b = [v for i, v in enumerate(bob) if i not in idx]
    b, leak = reconcile(a, b, qber)
    if hashlib.sha256(bytes(a)).digest() != hashlib.sha256(bytes(b)).digest():
        raise ValueError("Aborted: reconciliation failed. Run again.")
    leak += 64                                       # confirmation hash, truncated to 64 bits
    secure = int(len(a) * (1 - h2(qber + 0.02))) - leak - 100   # simplified bound
    if secure < 256:
        raise ValueError("Aborted: too few secure bits. Use more qubits or less noise.")
    stats.update(corrected_bits=len(a), leaked=leak)
    return toeplitz(a), stats

def _pub(k):
    return k.public_key().public_bytes(serialization.Encoding.X962,
                                       serialization.PublicFormat.UncompressedPoint)

def establish(noise=0.01, eve=False):
    qkd_key, stats = bb84(noise=noise, eve=eve)
    ids = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]   # identity keys, assumed pre-shared
    eph = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    transcript = _pub(eph[0]) + _pub(eph[1])
    for k in ids:                                    # sign, then the peer verifies
        sig = k.sign(transcript, ec.ECDSA(hashes.SHA256()))
        k.public_key().verify(sig, transcript, ec.ECDSA(hashes.SHA256()))
    z_a = eph[0].exchange(ec.ECDH(), eph[1].public_key())
    z_b = eph[1].exchange(ec.ECDH(), eph[0].public_key())
    derive = lambda z: HKDF(hashes.SHA256(), 16, None, b"hybrid-v1" + transcript).derive(qkd_key + z)
    return derive(z_a), derive(z_b), stats

def encrypt(key, seq, data):
    header = seq.to_bytes(8, "big")
    c = AES.new(key, AES.MODE_EAX)
    c.update(header)
    ct, tag = c.encrypt_and_digest(data)
    return header + c.nonce + tag + ct

class Receiver:
    def __init__(self, key):
        self.key, self.last = key, 0
    def open(self, pkt):
        header, nonce, tag, ct = pkt[:8], pkt[8:24], pkt[24:40], pkt[40:]
        c = AES.new(self.key, AES.MODE_EAX, nonce=nonce)
        c.update(header)
        data = c.decrypt_and_verify(ct, tag)         # raises if tampered
        seq = int.from_bytes(header, "big")
        if seq <= self.last: raise ValueError("Replay rejected: packet already received.")
        self.last = seq
        return data
