package aes;

import java.util.List;
import java.util.Random;

/**
 * Avalanche-effect experiment: flip exactly one input bit and measure what
 * fraction of the 128 output bits change. An ideal cipher averages 50%
 * (strict avalanche criterion). All trials are deterministic (fixed seed),
 * so the numbers in the README reproduce exactly.
 */
public final class Avalanche {
    private Avalanche() {}

    public record Result(int trials, double plaintextFlipPct, double keyFlipPct,
                         double[] perRoundPct) {}

    public static int hammingDistance(byte[] a, byte[] b) {
        int d = 0;
        for (int i = 0; i < a.length; i++) d += Integer.bitCount((a[i] ^ b[i]) & 0xff);
        return d;
    }

    private static byte[] flipBit(byte[] data, int bit) {
        byte[] out = data.clone();
        out[bit / 8] ^= (byte) (1 << (bit % 8));
        return out;
    }

    /**
     * @param trials number of random (key, plaintext) pairs; each trial flips
     *               one plaintext bit and, separately, one key bit.
     */
    public static Result run(int trials, long seed) {
        Random rng = new Random(seed);
        long ptBits = 0, keyBits = 0;
        int rounds = 10; // AES-128
        double[] perRound = new double[rounds + 1];
        for (int t = 0; t < trials; t++) {
            byte[] key = new byte[16];
            byte[] pt = new byte[16];
            rng.nextBytes(key);
            rng.nextBytes(pt);
            AesCore aes = new AesCore(key);
            byte[] ct = aes.encryptBlock(pt);

            byte[] ptFlipped = flipBit(pt, rng.nextInt(128));
            ptBits += hammingDistance(ct, aes.encryptBlock(ptFlipped));

            byte[] keyFlipped = flipBit(key, rng.nextInt(128));
            keyBits += hammingDistance(ct, new AesCore(keyFlipped).encryptBlock(pt));

            // Diffusion per round for the plaintext flip.
            List<byte[]> traceA = aes.encryptBlockTrace(pt);
            List<byte[]> traceB = aes.encryptBlockTrace(ptFlipped);
            for (int r = 0; r <= rounds; r++)
                perRound[r] += hammingDistance(traceA.get(r), traceB.get(r));
        }
        double denom = trials * 128.0;
        for (int r = 0; r <= rounds; r++) perRound[r] = 100.0 * perRound[r] / denom;
        return new Result(trials, 100.0 * ptBits / denom, 100.0 * keyBits / denom, perRound);
    }
}
