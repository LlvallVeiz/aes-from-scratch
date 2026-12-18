# AES From Scratch (Java)

A complete, dependency-free implementation of the **Advanced Encryption
Standard (AES-128/192/256)** in pure Java 21 — built from the FIPS 197
specification, not from a crypto library. The S-box is *generated* from
GF(2⁸) inversion plus the affine transform (no pasted table), all four round
transformations and their inverses are implemented by hand, and the ECB, CBC,
and CTR modes of operation (NIST SP 800-38A) sit on top with PKCS#7 padding.
Correctness is proven against the official FIPS 197 Appendix B/C and
SP 800-38A known-answer tests, cross-checked against `javax.crypto` as a
test-only oracle, and the cipher's diffusion is measured with a reproducible
avalanche experiment (2,048 trials: flipping one plaintext bit changes
**49.95%** of ciphertext bits; flipping one key bit changes **50.10%** —
the ideal is 50%).

![AES avalanche effect: diffusion per round, from the real experiment output](assets/preview.png)

Built by [Muhammad Rivaldy Pratama](https://github.com/LlvallVeiz) (LlvallVeiz).

> **⚠️ Educational implementation — do not use in production.**
> This code exists to show how AES works internally. It is **not
> constant-time** (table lookups and data-dependent branches leak timing/cache
> information), ECB/CBC/CTR provide **no authentication**, and there is no
> protection against padding-oracle or side-channel attacks. For real data,
> use a vetted library with an AEAD mode such as AES-GCM.

## Skills demonstrated

- **Cryptography:** AES (Rijndael) internals, GF(2⁸) finite-field arithmetic,
  S-box construction, key expansion, ECB/CBC/CTR modes, PKCS#7 padding,
  avalanche/diffusion analysis, known-answer testing (KAT)
- **Java 21:** records, switch expressions, zero external dependencies,
  plain `javac`/`java` build (no build tool required)
- **Verification:** FIPS 197 + SP 800-38A test vectors, oracle cross-checks,
  deterministic seeded experiments, CSV → chart pipeline (Python/matplotlib)

## What's inside

| Component | File | Notes |
|---|---|---|
| GF(2⁸) arithmetic | `src/main/java/aes/GaloisField.java` | multiply mod x⁸+x⁴+x³+x+1, inverse via a²⁵⁴ |
| S-box generation | `src/main/java/aes/SBox.java` | inverse + affine transform, generated at load |
| Block cipher | `src/main/java/aes/AesCore.java` | key expansion 128/192/256, SubBytes/ShiftRows/MixColumns/AddRoundKey + inverses, per-round trace |
| Modes | `src/main/java/aes/AesModes.java` | ECB, CBC, CTR (128-bit big-endian counter) |
| Padding | `src/main/java/aes/Pkcs7.java` | PKCS#7 pad/unpad with strict validation |
| Avalanche lab | `src/main/java/aes/Avalanche.java` | 1-bit flip → % output bits changed, per round |
| CLI | `src/main/java/aes/AesCli.java` | hex/text/file encrypt & decrypt, `kat`, `avalanche` |

`javax.crypto` is **never** used by the implementation — it appears only in
`src/test/java/aes/AesTest.java` as an independent oracle.

## Quick start

Requires a JDK 21 (any recent JDK works). No Maven/Gradle needed
(`pom.xml` is included only as an IDE convenience).

```bash
./build.sh        # compile with javac -> out/
./run-tests.sh    # 44 checks: KATs, roundtrips, oracle, padding, avalanche
./run-demo.sh     # KATs + mode demo + avalanche experiment + preview chart
```

## CLI examples (real output)

```bash
$ java -cp out aes.AesCli kat
AES-128 FIPS-197 App.C: 69c4e0d86a7b0430d8cdb78070b4c55a
AES-192 FIPS-197 App.C: dda97ca4864cdfe06eaf70a0ec0d7191
AES-256 FIPS-197 App.C: 8ea2b7ca516745bfeafc49904b496089

$ java -cp out aes.AesCli encrypt --mode CBC \
    --key 000102030405060708090a0b0c0d0e0f \
    --iv  a0a1a2a3a4a5a6a7a8a9aaabacadaeaf --text "hello aes"
2ae63242149c7b7faae2078b7a6dce5b

$ java -cp out aes.AesCli decrypt --mode CBC \
    --key 000102030405060708090a0b0c0d0e0f \
    --iv  a0a1a2a3a4a5a6a7a8a9aaabacadaeaf \
    --hex 2ae63242149c7b7faae2078b7a6dce5b --as-text true
hello aes

# files work too (any mode, any key size):
$ java -cp out aes.AesCli encrypt --mode CTR --key <hex> --iv <hex> \
    --file in.bin --out out.bin
```

## Verified results

**Known-answer tests** (all in `./run-tests.sh`, 44 checks passing):

- FIPS 197 Appendix C: AES-128/192/256 with key `000102…` and plaintext
  `00112233…ff` produce `69c4e0d8…`, `dda97ca4…`, `8ea2b7ca…` respectively.
- FIPS 197 Appendix B worked example and the all-zero vector.
- SP 800-38A first-block vectors for ECB (`3ad77bb4…`), CBC (`7649abac…`),
  and CTR (`874d6191…`) under AES-128.
- Roundtrips for every mode × key size × lengths {0, 1, 15, 16, 17, 63, 100},
  byte-for-byte agreement with the `javax.crypto` oracle, padding-error and
  argument-error rejection, CTR counter carry, ECB pattern leakage.

**Avalanche experiment** (`java -cp out aes.AvalancheDemo 2048 42`,
deterministic seed 42; raw data in `examples/round-diffusion.csv` and
`examples/avalanche-summary.txt`, chart above generated from those files by
`examples/make_preview.py`):

| Measurement | Result |
|---|---|
| 1-bit plaintext flip → ciphertext bits changed | **49.95%** |
| 1-bit key flip → ciphertext bits changed | **50.10%** |
| After round 1 (state bits changed) | 12.72% |
| After round 2 | 50.22% |
| After round 10 (final) | 49.95% |

Diffusion saturates by round 2 — MixColumns spreads one changed byte across
its column in round 1, then ShiftRows + MixColumns spread it across the whole
state in round 2. The remaining rounds provide confusion and key mixing, not
more diffusion. See `docs/RESEARCH.md` for background and `docs/DESIGN.md`
for implementation decisions.

## Project layout

```
src/main/java/aes/   implementation (8 files, no dependencies)
src/test/java/aes/   self-contained test runner (44 checks)
examples/            demos, real outputs (CSV/txt), chart script
docs/                RESEARCH.md, DESIGN.md, SECURITY-NOTES.md
assets/preview.png   avalanche chart from the real run above
build.sh / run-tests.sh / run-demo.sh
```

## References

1. NIST, *FIPS 197: Advanced Encryption Standard (AES)*, 2001 (updated 2023).
2. NIST SP 800-38A, *Recommendation for Block Cipher Modes of Operation*, 2001.
3. J. Daemen & V. Rijmen, *The Design of Rijndael*, Springer, 2002.
4. RFC 5652, *Cryptographic Message Syntax* (PKCS#7 padding, §6.3).

Full citations and notes: [`docs/RESEARCH.md`](docs/RESEARCH.md).

## License

MIT — see [LICENSE](LICENSE).
