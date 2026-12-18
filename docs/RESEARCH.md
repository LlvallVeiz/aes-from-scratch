# Research notes

## Why AES, why from scratch

AES is the most widely deployed symmetric cipher in the world (TLS, disk
encryption, Wi-Fi, file formats). Calling `Cipher.getInstance("AES/...")`
takes three lines and teaches nothing about *why* the cipher is strong.
Rebuilding it from the specification forces the actual ideas into the open:
finite-field arithmetic, substitution–permutation networks, key scheduling,
and diffusion. This project follows the primary sources directly rather than
a tutorial, and proves the result against their published test vectors.

## The cipher in brief

AES (Rijndael, Daemen & Rijmen) is a substitution–permutation network on a
128-bit state viewed as a 4×4 byte matrix, filled column by column
(FIPS 197 §3.4). Key sizes 128/192/256 bits use 10/12/14 rounds. Each round
(except the last) applies:

- **SubBytes** — each byte through the S-box: multiplicative inverse in
  GF(2⁸) modulo x⁸+x⁴+x³+x+1, then an affine transform over GF(2)
  (FIPS 197 §5.1.1). This is the only non-linear step; it provides
  *confusion*. In this project the S-box is generated from that construction
  at class-load time, and the tests check FIPS 197 values S(0x00)=0x63 and
  S(0x53)=0xed plus bijectivity over all 256 entries.
- **ShiftRows** — row *r* rotated left by *r* bytes; moves bytes between
  columns so MixColumns can spread them.
- **MixColumns** — each column multiplied by a fixed matrix over GF(2⁸)
  (coefficients 2,3,1,1; inverse 14,11,13,9). This provides *diffusion*
  within a column; its branch number is 5, the maximum for a 4-byte
  transformation, which underpins AES's resistance to differential and
  linear cryptanalysis (Daemen & Rijmen, ch. 3–4).
- **AddRoundKey** — XOR with the round key from the key expansion
  (RotWord/SubWord/Rcon; AES-256 adds an extra SubWord at i ≡ 4 mod 8).

Decryption applies the inverses in reverse order (the straightforward
inverse cipher of FIPS 197 §5.3, not the equivalent inverse cipher).

## Modes of operation (SP 800-38A)

A block cipher encrypts exactly 16 bytes; modes define how longer messages
are handled:

- **ECB** encrypts blocks independently — identical plaintext blocks give
  identical ciphertext blocks (demonstrated in the test suite). Never use
  for structured data.
- **CBC** XORs each plaintext block with the previous ciphertext block
  (IV for the first), chaining blocks together. Needs padding (PKCS#7 here)
  and an unpredictable IV; unauthenticated CBC is vulnerable to
  padding-oracle attacks.
- **CTR** encrypts successive counter blocks and XORs the keystream with
  the plaintext — no padding, parallelizable, but reusing a (key, counter)
  pair catastrophically XORs two plaintexts together.

None of the three authenticates. Modern practice is an AEAD construction
(AES-GCM, ChaCha20-Poly1305) from a vetted library; these modes are
implemented here to understand the building blocks.

## Avalanche effect / diffusion measurement

The strict avalanche criterion asks that flipping one input bit flips each
output bit with probability ½. The experiment in `aes.Avalanche` flips one
plaintext bit (and separately one key bit) over 2,048 deterministic trials
(seed 42) and averages the Hamming distance between ciphertexts:
49.95% (plaintext) and 50.10% (key), i.e. statistically indistinguishable
from ideal at this sample size. Tracing intermediate states shows diffusion
saturating by round 2 (12.72% after round 1, 50.22% after round 2) —
consistent with the wide-trail design strategy: after two rounds every state
byte depends on every input byte. The extra rounds exist for security margin
against cryptanalysis, not for more diffusion.

## Verification strategy

1. **Known-answer tests** from FIPS 197 Appendix B/C and SP 800-38A
   (ECB/CBC/CTR first blocks) — the authoritative vectors.
2. **Oracle cross-check**: `javax.crypto` (test code only) must agree
   byte-for-byte for all three modes under AES-256.
3. **Property checks**: S-box bijectivity, roundtrips across modes/key
   sizes/lengths (including empty and block-aligned inputs), padding and
   argument rejection, CTR counter carry, avalanche within [45%, 55%].

## References

1. National Institute of Standards and Technology, *Advanced Encryption
   Standard (AES)*, FIPS 197, November 2001 (initial public draft update
   2023). https://doi.org/10.6028/NIST.FIPS.197-upd1
2. M. Dworkin, *Recommendation for Block Cipher Modes of Operation —
   Methods and Techniques*, NIST SP 800-38A, December 2001.
   https://doi.org/10.6028/NIST.SP.800-38A
3. J. Daemen and V. Rijmen, *The Design of Rijndael: AES — The Advanced
   Encryption Standard*, Springer, 2002. (See also their AES proposal
   paper, "AES Proposal: Rijndael," 1999.)
4. R. Housley, *Cryptographic Message Syntax (CMS)*, RFC 5652, IETF,
   August 2009, §6.3 (PKCS#7 padding). https://www.rfc-editor.org/rfc/rfc5652
5. D. J. Bernstein, "Cache-timing attacks on AES," 2005 — why table-based
   implementations like this one are not safe for production.
   https://cr.yp.to/antiforgery/cachetiming-20050414.pdf
