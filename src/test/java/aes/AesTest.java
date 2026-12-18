package aes;

import java.util.Arrays;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Self-contained test runner (no JUnit, no build tool needed).
 * javax.crypto is used ONLY here, as an independent oracle to cross-check
 * the from-scratch implementation — never in the implementation itself.
 * Exits non-zero on the first failure summary if any check fails.
 */
public final class AesTest {
    private static int passed = 0, failed = 0;

    private static void check(String name, boolean ok) {
        if (ok) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    private static void checkHex(String name, byte[] actual, String expectedHex) {
        check(name + " -> " + Hex.encode(actual), Hex.encode(actual).equals(expectedHex));
    }

    private static void checkThrows(String name, Runnable r) {
        try { r.run(); check(name + " (expected exception)", false); }
        catch (IllegalArgumentException e) { check(name + " (threw: " + e.getMessage() + ")", true); }
    }

    public static void main(String[] args) throws Exception {
        // ---- GF(2^8) & S-box construction ----
        check("GF mul 0x57*0x83=0xc1 (FIPS197 §4.2)", GaloisField.mul(0x57, 0x83) == 0xc1);
        check("GF mul 0x57*0x13=0xfe (FIPS197 §4.2)", GaloisField.mul(0x57, 0x13) == 0xfe);
        check("GF inv(0x53)*0x53=1", GaloisField.mul(GaloisField.inv(0x53), 0x53) == 1);
        check("GF inv(0)=0 by definition", GaloisField.inv(0) == 0);
        check("S-box S(0x00)=0x63", SBox.sub(0x00) == 0x63);
        check("S-box S(0x53)=0xed (FIPS197 §5.1.1)", SBox.sub(0x53) == 0xed);
        check("S-box S(0xff)=0x16", SBox.sub(0xff) == 0x16);
        boolean sboxBijective = true;
        for (int i = 0; i < 256; i++) if (SBox.invSub(SBox.sub(i)) != i) sboxBijective = false;
        check("S-box is a bijection (inv∘S = identity on all 256)", sboxBijective);

        // ---- FIPS 197 Appendix C known-answer tests ----
        String pt = "00112233445566778899aabbccddeeff";
        checkHex("KAT AES-128", new AesCore(Hex.decode("000102030405060708090a0b0c0d0e0f"))
                .encryptBlock(Hex.decode(pt)), "69c4e0d86a7b0430d8cdb78070b4c55a");
        checkHex("KAT AES-192", new AesCore(Hex.decode("000102030405060708090a0b0c0d0e0f1011121314151617"))
                .encryptBlock(Hex.decode(pt)), "dda97ca4864cdfe06eaf70a0ec0d7191");
        checkHex("KAT AES-256", new AesCore(Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
                .encryptBlock(Hex.decode(pt)), "8ea2b7ca516745bfeafc49904b496089");
        checkHex("KAT AES-128 decrypt inverts", new AesCore(Hex.decode("000102030405060708090a0b0c0d0e0f"))
                .decryptBlock(Hex.decode("69c4e0d86a7b0430d8cdb78070b4c55a")), pt);
        // FIPS 197 Appendix B worked example
        checkHex("KAT App.B AES-128", new AesCore(Hex.decode("2b7e151628aed2a6abf7158809cf4f3c"))
                .encryptBlock(Hex.decode("3243f6a8885a308d313198a2e0370734")), "3925841d02dc09fbdc118597196a0b32");
        // All-zero key/plaintext (well-known vector)
        checkHex("KAT AES-128 zero key/pt", new AesCore(new byte[16]).encryptBlock(new byte[16]),
                "66e94bd4ef8a2c3b884cfa59ca342b2e");

        // ---- SP 800-38A mode vectors (AES-128, first block) ----
        byte[] k38 = Hex.decode("2b7e151628aed2a6abf7158809cf4f3c");
        byte[] pt38 = Hex.decode("6bc1bee22e409f96e93d7e117393172a");
        checkHex("SP800-38A ECB-AES128 block1", AesModes.ecbRaw(k38, pt38, true),
                "3ad77bb40d7a3660a89ecaf32466ef97");
        checkHex("SP800-38A CBC-AES128 block1",
                AesModes.cbcRaw(k38, Hex.decode("000102030405060708090a0b0c0d0e0f"), pt38, true),
                "7649abac8119b246cee98e9b12e9197d");
        checkHex("SP800-38A CTR-AES128 block1",
                AesModes.encrypt(AesModes.Mode.CTR, k38, Hex.decode("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"), pt38),
                "874d6191b620e3261bef6864990db6ce");

        // ---- Roundtrips: every mode × every key size, odd lengths ----
        Random rng = new Random(1234);
        for (int keyLen : new int[]{16, 24, 32}) {
            byte[] key = new byte[keyLen]; rng.nextBytes(key);
            byte[] iv = new byte[16]; rng.nextBytes(iv);
            for (AesModes.Mode mode : AesModes.Mode.values()) {
                for (int len : new int[]{0, 1, 15, 16, 17, 63, 100}) {
                    byte[] data = new byte[len]; rng.nextBytes(data);
                    byte[] back = AesModes.decrypt(mode, key, iv, AesModes.encrypt(mode, key, iv, data));
                    if (!Arrays.equals(data, back))
                        check("roundtrip " + mode + " key" + (keyLen * 8) + " len" + len, false);
                }
                check("roundtrip " + mode + " AES-" + (keyLen * 8) + " (7 lengths incl. 0/16/100)", true);
            }
        }

        // ---- Cross-check against javax.crypto oracle (test-only) ----
        for (String[] spec : new String[][]{
                {"AES/ECB/PKCS5Padding", "ECB"}, {"AES/CBC/PKCS5Padding", "CBC"}, {"AES/CTR/NoPadding", "CTR"}}) {
            byte[] key = new byte[32]; rng.nextBytes(key);
            byte[] iv = new byte[16]; rng.nextBytes(iv);
            byte[] data = "oracle cross-check payload!".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Cipher c = Cipher.getInstance(spec[0]);
            if (spec[1].equals("ECB")) c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            else c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            byte[] oracle = c.doFinal(data);
            byte[] mine = AesModes.encrypt(AesModes.Mode.valueOf(spec[1]), key, iv, data);
            check("matches javax.crypto oracle " + spec[0] + " (AES-256)", Arrays.equals(oracle, mine));
        }

        // ---- Padding & argument errors ----
        check("PKCS7 pad len 0 -> 16", Pkcs7.pad(new byte[0]).length == 16);
        check("PKCS7 pad len 16 -> 32", Pkcs7.pad(new byte[16]).length == 32);
        check("PKCS7 unpad(pad(x)) == x", Arrays.equals(Pkcs7.unpad(Pkcs7.pad(new byte[]{1, 2, 3})),
                new byte[]{1, 2, 3}));
        checkThrows("PKCS7 unpad rejects bad pad byte", () -> {
            byte[] bad = Pkcs7.pad(new byte[]{9, 9}); bad[bad.length - 2] = 7; Pkcs7.unpad(bad);
        });
        checkThrows("PKCS7 unpad rejects pad length 0", () -> {
            byte[] bad = new byte[16]; Pkcs7.unpad(bad);
        });
        checkThrows("bad key length rejected", () -> new AesCore(new byte[15]));
        checkThrows("bad block length rejected", () -> new AesCore(new byte[16]).encryptBlock(new byte[15]));
        checkThrows("CBC without IV rejected",
                () -> AesModes.encrypt(AesModes.Mode.CBC, new byte[16], null, new byte[16]));
        checkThrows("odd-length hex rejected", () -> Hex.decode("abc"));
        check("hex roundtrip", Arrays.equals(Hex.decode(Hex.encode(new byte[]{0, 127, -128, -1})),
                new byte[]{0, 127, -128, -1}));

        // ---- ECB pattern leakage sanity (documented weakness) ----
        byte[] twoSame = new byte[32];
        byte[] ecbCt = AesModes.ecbRaw(new byte[16], twoSame, true);
        check("ECB: identical plaintext blocks -> identical ciphertext blocks",
                Arrays.equals(Arrays.copyOfRange(ecbCt, 0, 16), Arrays.copyOfRange(ecbCt, 16, 32)));

        // ---- CTR counter carry ----
        byte[] counter = Hex.decode("000000000000000000000000000000ff");
        AesModes.incrementCounter(counter);
        checkHex("CTR counter increments big-endian with carry", counter,
                "00000000000000000000000000000100");

        // ---- Avalanche ≈ 50% ----
        Avalanche.Result av = Avalanche.run(512, 42L);
        System.out.printf("avalanche: pt-flip %.2f%%, key-flip %.2f%% (512 trials, seed 42)%n",
                av.plaintextFlipPct(), av.keyFlipPct());
        check("avalanche plaintext flip in [45%,55%]", av.plaintextFlipPct() > 45 && av.plaintextFlipPct() < 55);
        check("avalanche key flip in [45%,55%]", av.keyFlipPct() > 45 && av.keyFlipPct() < 55);
        check("diffusion grows: round1 < round3 < ~50%",
                av.perRoundPct()[1] < av.perRoundPct()[3] && av.perRoundPct()[10] > 45);

        System.out.printf("%n%d passed, %d failed%n", passed, failed);
        if (failed > 0) System.exit(1);
    }
}
