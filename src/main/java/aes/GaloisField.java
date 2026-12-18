package aes;

/**
 * Arithmetic in GF(2^8) with the AES irreducible polynomial
 * x^8 + x^4 + x^3 + x + 1 (0x11b), as defined in FIPS 197 §4.2.
 * Elements are held in the low 8 bits of an int.
 */
public final class GaloisField {
    private GaloisField() {}

    /** Multiply two GF(2^8) elements (Russian-peasant / shift-and-xor). */
    public static int mul(int a, int b) {
        int p = 0;
        int aa = a & 0xff;
        int bb = b & 0xff;
        for (int i = 0; i < 8; i++) {
            if ((bb & 1) != 0) p ^= aa;
            boolean hi = (aa & 0x80) != 0;
            aa = (aa << 1) & 0xff;
            if (hi) aa ^= 0x1b; // reduce modulo 0x11b
            bb >>>= 1;
        }
        return p;
    }

    /** Multiplicative inverse; inv(0) is defined as 0 for the S-box (FIPS 197 §5.1.1). */
    public static int inv(int a) {
        a &= 0xff;
        if (a == 0) return 0;
        // a^254 = a^-1 by Fermat's little theorem for GF(2^8).
        int result = 1;
        int base = a;
        int exp = 254;
        while (exp > 0) {
            if ((exp & 1) != 0) result = mul(result, base);
            base = mul(base, base);
            exp >>>= 1;
        }
        return result;
    }

    /** xtime: multiply by x (i.e. by 2). */
    public static int xtime(int a) {
        return mul(a, 2);
    }
}
