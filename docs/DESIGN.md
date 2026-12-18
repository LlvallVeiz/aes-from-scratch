# Design notes

## Goals and non-goals

Goal: a readable, spec-faithful AES that a student can trace line by line
against FIPS 197, with proof of correctness (KATs) and a measured diffusion
experiment. Non-goals: speed, side-channel resistance, authenticated
encryption, streaming APIs. Those belong to vetted libraries; pretending
otherwise would be the one real design error available here.

## Decisions

- **No dependencies, no build tool required.** Plain `javac`/`java` via
  `build.sh` / `run-tests.sh` / `run-demo.sh`. `pom.xml` exists only so IDEs
  import the layout; tests must pass without Maven.
- **S-box generated, not pasted.** `SBox` computes GF(2⁸) inverses
  (a²⁵⁴ via square-and-multiply in `GaloisField`) and applies the affine
  transform. A pasted 256-entry table would be shorter but unverifiable by
  reading; generation makes the FIPS 197 §5.1.1 construction the code.
- **Flat column-major state.** `byte[16]`, index `4*column + row`, matching
  FIPS 197's input mapping so round keys XOR directly and ShiftRows/
  MixColumns index arithmetic stays explicit.
- **Straightforward inverse cipher** (FIPS 197 §5.3) rather than the
  equivalent inverse cipher: clearer correspondence with the spec, at the
  cost of separate inverse transformations — which is the point of the
  exercise.
- **Modes as static functions** over byte arrays (`AesModes`), ECB/CBC with
  PKCS#7, CTR with a full 128-bit big-endian counter (SP 800-38A standard
  incrementing function). Raw unpadded ECB/CBC entry points are exposed
  explicitly for known-answer tests and named `*Raw` so nobody mistakes
  them for the safe default.
- **`javax.crypto` only as a test oracle.** The implementation never touches
  it; the test suite uses it to catch spec misreadings that KATs might miss.
- **Deterministic experiments.** Avalanche trials use a fixed seed, write
  CSV, and the README chart is generated from that CSV by
  `examples/make_preview.py` — every quoted number reproduces exactly.
- **Fail loudly.** Bad key/block/IV lengths and malformed padding throw
  `IllegalArgumentException` with the offending size; no silent truncation.

## Layout

```
src/main/java/aes/GaloisField.java   GF(2^8) mul/inv/xtime
src/main/java/aes/SBox.java          generated S-box + inverse
src/main/java/aes/AesCore.java       key expansion, rounds, trace
src/main/java/aes/AesModes.java      ECB/CBC/CTR
src/main/java/aes/Pkcs7.java         padding
src/main/java/aes/Hex.java           hex codec
src/main/java/aes/Avalanche.java     diffusion experiment
src/main/java/aes/AesCli.java        command-line interface
src/test/java/aes/AesTest.java       44-check runner (KATs, oracle, properties)
examples/                            demos + real outputs + chart script
```

## Known limitations

- Not constant-time: S-box table lookups and GF multiplication branches
  leak through cache/timing (Bernstein 2005). See `SECURITY-NOTES.md`.
- No authentication in any mode; CBC padding-oracle and CTR nonce-reuse
  hazards are documented, not mitigated.
- Whole-message byte arrays only; no streaming for large files.
- Performance is educational (byte-at-a-time GF math), roughly orders of
  magnitude slower than AES-NI-backed library code. That trade is intended.
