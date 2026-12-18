package aes;

import java.util.Arrays;

/** PKCS#7 padding for 16-byte blocks (RFC 5652 §6.3). */
public final class Pkcs7 {
    public static final int BLOCK = 16;
    private Pkcs7() {}

    public static byte[] pad(byte[] data) {
        int padLen = BLOCK - (data.length % BLOCK); // 1..16, always adds padding
        byte[] out = Arrays.copyOf(data, data.length + padLen);
        Arrays.fill(out, data.length, out.length, (byte) padLen);
        return out;
    }

    public static byte[] unpad(byte[] data) {
        if (data.length == 0 || data.length % BLOCK != 0)
            throw new IllegalArgumentException("padded data must be a non-empty multiple of 16 bytes");
        int padLen = data[data.length - 1] & 0xff;
        if (padLen < 1 || padLen > BLOCK)
            throw new IllegalArgumentException("invalid PKCS#7 padding length: " + padLen);
        for (int i = data.length - padLen; i < data.length; i++) {
            if ((data[i] & 0xff) != padLen)
                throw new IllegalArgumentException("invalid PKCS#7 padding bytes");
        }
        return Arrays.copyOf(data, data.length - padLen);
    }
}
