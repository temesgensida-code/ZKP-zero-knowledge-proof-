from crypto_zkp import (
    generate_keypair,
    prove_ring_membership,
    verify_ring_membership,
)

# --- 1. SETUP: 4 team members register their public keys ---
alice = generate_keypair()
bob = generate_keypair()
charlie = generate_keypair()
dave = generate_keypair()

# The server stores ONLY public keys (never private keys)
allowlist_ring = [
    alice.public_key_hex,
    bob.public_key_hex,
    charlie.public_key_hex,
    dave.public_key_hex,
]

# Simulated database tables
used_nullifiers = set()
tally = {"YES": 0, "NO": 0}
POLL_ID = "sprint_retro_vote_1"


def submit_vote_endpoint(choice: str, proof) -> str:
    """Simulates your POST /vote FastAPI route."""
    # Step A: Check the ZK proof (Is this person in the ring? Was the choice altered?)
    is_valid = verify_ring_membership(
        ring_hex=allowlist_ring,
        scope_id=POLL_ID,
        message=choice.encode("utf-8"),
        proof=proof,
    )
    if not is_valid:
        return "401 Unauthorized: Invalid proof or tampered ballot"

    # Step B: Check replay protection (Has this person already voted in this poll?)
    if proof.nullifier_hex in used_nullifiers:
        return "409 Conflict: You already voted!"

    # Step C: Save nullifier & count the vote
    used_nullifiers.add(proof.nullifier_hex)
    tally[choice] += 1
    return "200 OK: Vote counted anonymously"


# --- TEST 1: Bob (index 1) votes YES ---
bob_proof = prove_ring_membership(
    private_key=bob.private_key,
    signer_index=1,
    ring_hex=allowlist_ring,
    scope_id=POLL_ID,
    message=b"YES",
)
print("Test 1 (Bob valid vote):     ", submit_vote_endpoint("YES", bob_proof))

# --- TEST 2: Bob tries to vote NO right after ---
bob_second_proof = prove_ring_membership(
    private_key=bob.private_key,
    signer_index=1,
    ring_hex=allowlist_ring,
    scope_id=POLL_ID,
    message=b"NO",
)
print("Test 2 (Bob double vote):    ", submit_vote_endpoint("NO", bob_second_proof))

# --- TEST 3: Man-in-the-middle changes Bob's vote from YES to NO ---
print("Test 3 (Tampered payload):   ", submit_vote_endpoint("NO", bob_proof))

# --- TEST 4: Outsider (Eve) tries to sneak in ---
eve = generate_keypair()
try:
    eve_proof = prove_ring_membership(
        private_key=eve.private_key,
        signer_index=0,  # Pretending to be Alice
        ring_hex=allowlist_ring,
        scope_id=POLL_ID,
        message=b"YES",
    )
except ValueError as e:
    print("Test 4 (Outsider blocked):   ", e)

# --- TEST 5: Dave (index 3) votes NO ---
dave_proof = prove_ring_membership(
    private_key=dave.private_key,
    signer_index=3,
    ring_hex=allowlist_ring,
    scope_id=POLL_ID,
    message=b"NO",
)
print("Test 5 (Dave valid vote):    ", submit_vote_endpoint("NO", dave_proof))

print("\nFinal Tally:", tally)
