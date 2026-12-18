package aes;

import java.util.Arrays;

/**
 * Modes of operation from NIST SP 800-38A: ECB, CBC (both with PKCS#7
 * padding) and CTR (stream-like, no padding, 128-bit big-endian counter
 * starting at the IV / initial counter block).
 *
 * ECB leaks plaintext patterns and none of these modes authenticate data;
 * they are implemented here to study the constructions. For real systems
 * use an AEAD mode (e.g. AES-GCM) from a vetted library.
 */
public final class AesModes {
    public enum Mode { ECB, CBC, CTR }

    private AesModes() {}

    public static byte[] encrypt(Mode mode, byte[] key, byte[] iv, byte[] plaintext) {
        AesCore aes = new AesCore(key);
        return switch (mode) {
            case ECB -> ecb(aes, Pkcs7.pad(plaintext), true);
            case CBC -> cbcEncrypt(aes, requireIv(iv), Pkcs7.pad(plaintext));
            case CTR -> ctr(aes, requireIv(iv), plaintext);
        };
    }

    public static byte[] decrypt(Mode mode, byte[] key, byte[] iv, byte[] ciphertext) {
        AesCore aes = new AesCore(key);
        return switch (mode) {
            case ECB -> Pkcs7.unpad(ecb(aes, requireBlocks(ciphertext), false));
            case CBC -> Pkcs7.unpad(cbcDecrypt(aes, requireIv(iv), requireBlocks(ciphertext)));
            case CTR -> ctr(aes, requireIv(iv), ciphertext);
        };
    }

    /** Raw (unpadded) ECB — exposed for known-answer tests. */
    public static byte[] ecbRaw(byte[] key, byte[] data, boolean encrypt) {
        return ecb(new AesCore(key), requireBlocks(data), encrypt);
    }

    /** Raw (unpadded) CBC — exposed for SP 800-38A known-answer tests. */
    public static byte[] cbcRaw(byte[] key, byte[] iv, byte[] data, boolean encrypt) {
        AesCore aes = new AesCore(key);
        return encrypt ? cbcEncrypt(aes, requireIv(iv), requireBlocks(data))
                       : cbcDecrypt(aes, requireIv(iv), requireBlocks(data));
    }

    private static byte[] ecb(AesCore aes, byte[] data, boolean encrypt) {
        byte[] out = new byte[data.length];
        for (int off = 0; off < data.length; off += 16) {
            byte[] block = Arrays.copyOfRange(data, off, off + 16);
            System.arraycopy(encrypt ? aes.encryptBlock(block) : aes.decryptBlock(block), 0, out, off, 16);
        }
        return out;
    }

    private static byte[] cbcEncrypt(AesCore aes, byte[] iv, byte[] data) {
        byte[] out = new byte[data.length];
        byte[] prev = iv.clone();
        for (int off = 0; off < data.length; off += 16) {
            byte[] block = new byte[16];
            for (int i = 0; i < 16; i++) block[i] = (byte) (data[off + i] ^ prev[i]);
            prev = aes.encryptBlock(block);
            System.arraycopy(prev, 0, out, off, 16);
        }
        return out;
    }

    private static byte[] cbcDecrypt(AesCore aes, byte[] iv, byte[] data) {
        byte[] out = new byte[data.length];
        byte[] prev = iv.clone();
        for (int off = 0; off < data.length; off += 16) {
            byte[] block = Arrays.copyOfRange(data, off, off + 16);
            byte[] dec = aes.decryptBlock(block);
            for (int i = 0; i < 16; i++) out[off + i] = (byte) (dec[i] ^ prev[i]);
            prev = block;
        }
        return out;
    }

    private static byte[] ctr(AesCore aes, byte[] iv, byte[] data) {
        byte[] out = new byte[data.length];
        byte[] counter = iv.clone();
        for (int off = 0; off < data.length; off += 16) {
            byte[] keystream = aes.encryptBlock(counter);
            int n = Math.min(16, data.length - off);
            for (int i = 0; i < n; i++) out[off + i] = (byte) (data[off + i] ^ keystream[i]);
            incrementCounter(counter);
        }
        return out;
    }

    /** Increment the full 128-bit counter big-endian (SP 800-38A standard incrementing function). */
    static void incrementCounter(byte[] counter) {
        for (int i = 15; i >= 0; i--) {
            counter[i]++;
            if (counter[i] != 0) break;
        }
    }

    private static byte[] requireIv(byte[] iv) {
        if (iv == null || iv.length != 16)
            throw new IllegalArgumentException("IV / initial counter block must be 16 bytes");
        return iv;
    }

    private static byte[] requireBlocks(byte[] data) {
        if (data.length % 16 != 0)
            throw new IllegalArgumentException("data length must be a multiple of 16 bytes, got " + data.length);
        return data;
    }
}
