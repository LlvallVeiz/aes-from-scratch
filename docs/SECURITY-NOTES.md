# Security notes — read before reusing any of this

This is an **educational** implementation. It is correct (FIPS 197 /
SP 800-38A known-answer tests pass) but correctness is not the same as
safety. Do not encrypt real data with it.

## Why not production-safe

1. **Not constant-time.** S-box lookups are indexed by secret-dependent
   bytes and GF multiplication branches on secret bits. Cache-timing and
   timing attacks against exactly this style of implementation are
   published (Bernstein, "Cache-timing attacks on AES," 2005). Production
   AES uses hardware instructions (AES-NI) or bitsliced constant-time code.
2. **No authentication.** ECB, CBC, and CTR as implemented provide
   confidentiality only. Ciphertexts can be tampered with undetectably;
   CBC additionally exposes a padding oracle if decryption errors are
   observable, and CTR keystream reuse (same key + IV/counter) reveals the
   XOR of two plaintexts.
3. **ECB leaks structure.** Identical plaintext blocks produce identical
   ciphertext blocks (the test suite demonstrates this on purpose).
4. **Key/IV handling is the caller's problem.** The CLI takes hex keys on
   the command line (visible in shell history / process lists) because it is
   a teaching tool. Real systems need proper key generation, storage, and
   unique IVs/nonces.
5. **No memory hygiene.** Keys and intermediate states are ordinary Java
   arrays; nothing is zeroized, and the GC may copy them.

## What to use instead

- Java: `Cipher.getInstance("AES/GCM/NoPadding")` with a random 96-bit
  nonce per message, or a vetted library (e.g. Google Tink).
- Any platform: an AEAD construction (AES-GCM, ChaCha20-Poly1305) from the
  platform's standard, maintained crypto library — never a hand-rolled one,
  including this one.
