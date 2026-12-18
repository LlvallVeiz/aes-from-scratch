package aes;

/**
 * The AES S-box and inverse S-box, GENERATED at class-load time from the
 * FIPS 197 §5.1.1 construction — multiplicative inverse in GF(2^8)
 * followed by the affine transformation over GF(2):
 *   s = b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ 0x63
 * No pasted table is used anywhere; the tests verify spot values
 * (S(0x00)=0x63, S(0x53)=0xed, ...) against FIPS 197 Table 4.
 */
public final class SBox {
    public static final int[] S = new int[256];
    public static final int[] INV_S = new int[256];

    static {
        for (int i = 0; i < 256; i++) {
            int b = GaloisField.inv(i);
            int s = b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63;
            S[i] = s & 0xff;
            INV_S[S[i]] = i;
        }
    }

    private SBox() {}

    static int rotl8(int v, int n) {
        return ((v << n) | (v >>> (8 - n))) & 0xff;
    }

    public static int sub(int b) { return S[b & 0xff]; }
    public static int invSub(int b) { return INV_S[b & 0xff]; }
}
