import hashlib
import secrets
from dataclasses import dataclass
from typing import List, Optional, Tuple

# ==============================================================================
# 1. secp256k1 Domain Parameters
# ==============================================================================
# Field prime: p = 2^256 - 2^32 - 977
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
# Curve order: n
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# Curve equation: y^2 = x^3 + A*x + B (mod P)
A = 0
B = 7
# Generator point G
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

Point = Optional[Tuple[int, int]]  # None represents the point at infinity (O)
G: Point = (GX, GY)


# 2. Elliptic Curve Math & Serialization
def is_on_curve(pt: Point) -> bool:
    if pt is None:
        return True
    x, y = pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2 and (y1 + y2) % P == 0:
        return None  # Point at infinity

    if p1 == p2:
        # Point doubling slope: (3*x1^2 + A) / (2*y1) mod P
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        # Point addition slope: (y2 - y1) / (x2 - x1) mod P
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P

    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k: int, pt: Point) -> Point:
    k = k % N
    if k == 0 or pt is None:
        return None

    result: Point = None
    addend: Point = pt

    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1

    return result


def point_to_bytes(pt: Point) -> bytes:
    """Compressed SEC1 encoding (33 bytes)."""
    if pt is None:
        raise ValueError("Cannot serialize point at infinity")
    x, y = pt
    prefix = b"\x02" if (y % 2 == 0) else b"\x03"
    return prefix + x.to_bytes(32, "big")


def bytes_to_point(data: bytes) -> Point:
    """Decompress 33-byte SEC1 public key / curve point."""
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("Invalid compressed point format")
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        raise ValueError("Point x-coordinate out of field range")

    y_sq = (pow(x, 3, P) + B) % P
    # Since P % 4 == 3 for secp256k1, modular square root is y_sq^((P + 1) // 4) mod P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("Point is not on secp256k1 curve")

    is_odd = bool(y & 1)
    want_odd = data[0] == 3
    if is_odd != want_odd:
        y = P - y

    pt = (x, y)
    if not is_on_curve(pt):
        raise ValueError("Decompressed point failed curve validation")
    return pt


def hash_to_point(domain_data: bytes) -> Point:
    """
    Deterministic hash-to-curve using try-and-increment on secp256k1.
    Produces a generator H_p whose discrete log relative to G is unknown.
    """
    counter = 0
    while True:
        digest = hashlib.sha256(
            b"ZK_HASH_TO_POINT_V1|" + domain_data + counter.to_bytes(4, "big")
        ).digest()
        x = int.from_bytes(digest, "big")
        if x < P:
            y_sq = (pow(x, 3, P) + B) % P
            y = pow(y_sq, (P + 1) // 4, P)
            if (y * y) % P == y_sq:
                # Choose even y deterministically
                if y & 1:
                    y = P - y
                pt = (x, y)
                if is_on_curve(pt):
                    return pt
        counter += 1



# 3. Key Management & Linkable 1-of-N Ring Signature (ZK Proof)
@dataclass
class KeyPair:
    private_key: int
    public_key: Point

    @property
    def public_key_hex(self) -> str:
        return point_to_bytes(self.public_key).hex()


@dataclass
class RingProof:
    nullifier_hex: str      # Domain-specific key image I = x * H_p(scope)
    c_list: List[int]       # Challenge scalars [c_0, ..., c_{n-1}]
    s_list: List[int]       # Response scalars  [s_0, ..., s_{n-1}]


def generate_keypair() -> KeyPair:
    priv = secrets.randbelow(N - 1) + 1
    pub = scalar_mult(priv, G)
    return KeyPair(private_key=priv, public_key=pub)


def compute_nullifier(private_key: int, scope_id: str) -> Point:
    """Computes deterministic key image I = x * H_p(scope_id)."""
    hp = hash_to_point(scope_id.encode("utf-8"))
    return scalar_mult(private_key, hp)


def _fiat_shamir_challenge(
    ring: List[Point],
    nullifier: Point,
    scope_id: str,
    message: bytes,
    a_list: List[Point],
    b_list: List[Point],
) -> int:
    hasher = hashlib.sha256(b"ZK_RING_SIG_V1|")
    hasher.update(scope_id.encode("utf-8") + b"|")
    hasher.update(len(message).to_bytes(4, "big") + message)
    hasher.update(point_to_bytes(nullifier))

    for pub in ring:
        hasher.update(point_to_bytes(pub))
    for a_pt in a_list:
        hasher.update(point_to_bytes(a_pt))
    for b_pt in b_list:
        hasher.update(point_to_bytes(b_pt))

    return int.from_bytes(hasher.digest(), "big") % N


def prove_ring_membership(
    private_key: int,
    signer_index: int,
    ring_hex: List[str],
    scope_id: str,
    message: bytes,
) -> RingProof:
    """
    Generates a non-interactive 1-of-N zero-knowledge proof that the prover knows
    the private key for `ring_hex[signer_index]`, bound to `scope_id` and `message`.
    """
    n_members = len(ring_hex)
    if n_members < 2:
        raise ValueError("Ring must contain at least 2 public keys for anonymity")
    if not (0 <= signer_index < n_members):
        raise IndexError("signer_index out of range")

    ring = [bytes_to_point(bytes.fromhex(h)) for h in ring_hex]
    expected_pub = scalar_mult(private_key, G)
    if ring[signer_index] != expected_pub:
        raise ValueError("Private key does not match ring[signer_index]")

    hp = hash_to_point(scope_id.encode("utf-8"))
    nullifier = scalar_mult(private_key, hp)

    c_list: List[int] = [0] * n_members
    s_list: List[int] = [0] * n_members
    a_list: List[Point] = [None] * n_members
    b_list: List[Point] = [None] * n_members

    # 1. Simulate commitments for all non-signer indices (i != signer_index)
    for i in range(n_members):
        if i == signer_index:
            continue
        c_i = secrets.randbelow(N - 1) + 1
        s_i = secrets.randbelow(N - 1) + 1
        c_list[i] = c_i
        s_list[i] = s_i

        # A_i = s_i * G - c_i * P_i
        neg_c_p = scalar_mult((N - c_i) % N, ring[i])
        a_list[i] = point_add(scalar_mult(s_i, G), neg_c_p)

        # B_i = s_i * H_p - c_i * I
        neg_c_i = scalar_mult((N - c_i) % N, nullifier)
        b_list[i] = point_add(scalar_mult(s_i, hp), neg_c_i)

    # 2. Real commitment for signer_index
    r = secrets.randbelow(N - 1) + 1
    a_list[signer_index] = scalar_mult(r, G)
    b_list[signer_index] = scalar_mult(r, hp)

    # 3. Compute Fiat-Shamir master challenge
    c_total = _fiat_shamir_challenge(ring, nullifier, scope_id, message, a_list, b_list)

    # 4. Close the challenge loop at signer_index
    other_c_sum = sum(c_list[i] for i in range(n_members) if i != signer_index) % N
    c_k = (c_total - other_c_sum) % N
    s_k = (r + c_k * private_key) % N

    c_list[signer_index] = c_k
    s_list[signer_index] = s_k

    return RingProof(
        nullifier_hex=point_to_bytes(nullifier).hex(),
        c_list=c_list,
        s_list=s_list,
    )


def verify_ring_membership(
    ring_hex: List[str],
    scope_id: str,
    message: bytes,
    proof: RingProof,
) -> bool:
    """
    Verifies a 1-of-N zero-knowledge proof without learning which member signed.
    """
    n_members = len(ring_hex)
    if n_members < 2:
        return False
    if len(proof.c_list) != n_members or len(proof.s_list) != n_members:
        return False

    try:
        ring = [bytes_to_point(bytes.fromhex(h)) for h in ring_hex]
        nullifier = bytes_to_point(bytes.fromhex(proof.nullifier_hex))
    except ValueError:
        return False

    # Reject identity/infinity nullifiers
    if nullifier is None:
        return False

    hp = hash_to_point(scope_id.encode("utf-8"))
    a_list: List[Point] = []
    b_list: List[Point] = []

    for i in range(n_members):
        c_i = proof.c_list[i]
        s_i = proof.s_list[i]
        if not (0 <= c_i < N and 0 <= s_i < N):
            return False

        # Reconstruct A_i = s_i * G - c_i * P_i
        neg_c_p = scalar_mult((N - c_i) % N, ring[i])
        a_i = point_add(scalar_mult(s_i, G), neg_c_p)

        # Reconstruct B_i = s_i * H_p - c_i * I
        neg_c_i = scalar_mult((N - c_i) % N, nullifier)
        b_i = point_add(scalar_mult(s_i, hp), neg_c_i)

        if a_i is None or b_i is None:
            return False

        a_list.append(a_i)
        b_list.append(b_i)

    expected_c = _fiat_shamir_challenge(ring, nullifier, scope_id, message, a_list, b_list)
    actual_c_sum = sum(proof.c_list) % N

    return secrets.compare_digest(
        expected_c.to_bytes(32, "big"),
        actual_c_sum.to_bytes(32, "big"),
    )


# if __name__ == "__main__":
#     # Create 5 eligible voters
