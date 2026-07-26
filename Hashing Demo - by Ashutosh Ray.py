"""
Password Cracking & Hashing Algorithms — Educational Demonstration
--------------------------------------------------------------------
Demonstrates why fast, unsalted hashes (MD5/SHA-family) are unsafe for
passwords, and how salting + slow, purpose-built algorithms (bcrypt/PBKDF2)
defend against cracking. All operations run on locally-generated sample
data only — nothing here targets real accounts or external systems.

Run:
    python hashing_demo.py
"""

import hashlib
import secrets
import time


def unsalted_hash(password: str, algo: str = "md5") -> str:
    """Fast, unsalted hash — vulnerable to rainbow tables and brute force."""
    h = hashlib.new(algo)
    h.update(password.encode())
    return h.hexdigest()


def salted_hash(password: str, salt: bytes = None) -> tuple:
    """Salted SHA-256 — better than unsalted, but still fast (brute-forceable
    at scale). Shown here as a middle ground before introducing PBKDF2."""
    salt = salt or secrets.token_bytes(16)
    h = hashlib.sha256(salt + password.encode()).hexdigest()
    return salt.hex(), h


def pbkdf2_hash(password: str, salt: bytes = None, iterations: int = 200_000) -> tuple:
    """PBKDF2-HMAC-SHA256 — deliberately slow and salted, the kind of
    algorithm real authentication systems should use (or bcrypt/Argon2)."""
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return salt.hex(), dk.hex()


def demo_identical_passwords_same_hash():
    print("=" * 70)
    print("1) Why unsalted hashing is dangerous: identical passwords -> identical hashes")
    print("=" * 70)
    pw = "Password123"
    print(f"User A password: {pw}  -> MD5: {unsalted_hash(pw)}")
    print(f"User B password: {pw}  -> MD5: {unsalted_hash(pw)}")
    print("Same input always produces the same output — a leaked database lets")
    print("an attacker instantly find every user who reused this password, and")
    print("precomputed 'rainbow tables' can reverse common hashes in seconds.\n")


def demo_salting_fixes_that():
    print("=" * 70)
    print("2) Salting: identical passwords now produce different hashes")
    print("=" * 70)
    pw = "Password123"
    salt_a, hash_a = salted_hash(pw)
    salt_b, hash_b = salted_hash(pw)
    print(f"User A -> salt: {salt_a}  hash: {hash_a}")
    print(f"User B -> salt: {salt_b}  hash: {hash_b}")
    print("Even though both users chose the same password, their stored hashes")
    print("are completely different because each has a unique random salt.\n")


def demo_speed_comparison():
    print("=" * 70)
    print("3) Why speed matters: fast hashes vs. deliberately slow hashes")
    print("=" * 70)
    pw = "Password123"

    start = time.time()
    for _ in range(10_000):
        unsalted_hash(pw, "sha256")
    fast_time = time.time() - start
    print(f"10,000x plain SHA-256 hashes:  {fast_time:.3f} seconds")
    print("-> An attacker with a GPU can attempt billions of these per second.")

    start = time.time()
    for _ in range(5):
        pbkdf2_hash(pw, iterations=200_000)
    slow_time = (time.time() - start) / 5
    print(f"Single PBKDF2 hash (200,000 iterations): {slow_time:.3f} seconds")
    print("-> Deliberately slow. An attacker can only try a few hundred guesses")
    print("   per second per core, making large-scale brute force impractical.\n")


def demo_dictionary_attack_on_own_sample():
    """
    Demonstrates a dictionary attack against a small, locally-generated set of
    weak sample passwords/hashes that WE create in this script — never
    against real accounts, external systems, or user-supplied data.
    """
    print("=" * 70)
    print("4) Dictionary attack demo (against locally-generated sample hashes only)")
    print("=" * 70)
    common_passwords = ["123456", "password", "qwerty", "letmein", "admin123"]
    target_password = "letmein"  # our own sample "victim" password
    target_hash = unsalted_hash(target_password, "sha256")
    print(f"Sample target hash (unsalted SHA-256): {target_hash}")

    for guess in common_passwords:
        if unsalted_hash(guess, "sha256") == target_hash:
            print(f"Cracked! Password was: '{guess}'")
            break
    print("This succeeded instantly because the password was common and the")
    print("hash was unsalted — exactly the scenario real attackers exploit with")
    print("large leaked wordlists (e.g., rockyou.txt) and tools like Hashcat or")
    print("John the Ripper.\n")


def main():
    demo_identical_passwords_same_hash()
    demo_salting_fixes_that()
    demo_speed_comparison()
    demo_dictionary_attack_on_own_sample()
    print("=" * 70)
    print("Takeaway: use a salted, deliberately slow algorithm (bcrypt, scrypt,")
    print("Argon2, or PBKDF2 with a high iteration count) for password storage —")
    print("never plain MD5/SHA-1/SHA-256.")
    print("=" * 70)


if __name__ == "__main__":
    main()
