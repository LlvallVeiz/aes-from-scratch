package aes;

/** Hex encode/decode helpers (lowercase output, case-insensitive input). */
public final class Hex {
    private Hex() {}

    public static String encode(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    public static byte[] decode(String hex) {
        String h = hex.trim().replace(" ", "");
        if (h.startsWith("0x") || h.startsWith("0X")) h = h.substring(2);
        if ((h.length() & 1) != 0) throw new IllegalArgumentException("hex string must have even length");
        byte[] out = new byte[h.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(h.charAt(2 * i), 16);
            int lo = Character.digit(h.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("invalid hex character at position " + (2 * i));
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
