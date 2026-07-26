# Password Cracking & Hashing Algorithms

Educational demonstration of password hashing security — why unsalted, fast
hashes (MD5/SHA-family) are unsafe for passwords, and how salting plus
deliberately slow algorithms (PBKDF2/bcrypt/Argon2) defend against cracking.

All operations run against locally-generated sample data only — this does
not target real accounts, external systems, or third-party data.

## What it demonstrates
1. **Identical passwords → identical hashes** when unsalted — the core flaw
   that makes rainbow tables and cross-account pattern matching possible.
2. **Salting** — how a random per-user salt makes identical passwords
   produce completely different stored hashes.
3. **Speed comparison** — plain SHA-256 vs. PBKDF2 with 200,000 iterations,
   showing why "fast" hashing algorithms are the wrong tool for passwords.
4. **A dictionary attack** against a small, self-generated sample hash,
   showing how quickly a weak, unsalted, common password falls to a basic
   wordlist — the same technique tools like Hashcat and John the Ripper
   perform at massive scale against real leaked databases.

## Run it
```bash
python hashing_demo.py
```
No dependencies beyond Python's standard library (`hashlib`, `secrets`).

## Key takeaway
Never store passwords with plain MD5/SHA-1/SHA-256. Use a salted,
deliberately slow algorithm: **bcrypt**, **scrypt**, **Argon2**, or PBKDF2
with a high iteration count (as used in `secure_app.py` from the companion
Secure Coding Review project, via Werkzeug's `generate_password_hash`).

## Tools referenced (for further learning)
- **Hashcat**, **John the Ripper** — industry-standard password auditing
  tools referenced conceptually here; always use these only against
  systems/data you own or are explicitly authorized to test.

## Author
Ashutosh Kumar Ray
