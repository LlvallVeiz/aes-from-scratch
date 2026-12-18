package aes;

import java.util.ArrayList;
import java.util.List;

/**
 * The AES block cipher itself (FIPS 197): key expansion for 128/192/256-bit
 * keys and the SubBytes / ShiftRows / MixColumns / AddRoundKey rounds with
 * their inverses. Implemented from scratch — no javax.crypto anywhere in
 * the core (it appears only in the test suite as an independent oracle).
 *
 * State layout: flat byte[16], index = 4*column + row (column-major,
 * exactly as FIPS 197 maps input bytes into the state).
 *
 * EDUCATIONAL CODE: table/branch behaviour is not constant-time.
 * Do not use for production data.
 */
public final class AesCore {
    private final byte[][] roundKeys; // [Nr+1][16]
    private final int nr;

    public AesCore(byte[] key) {
        if (key.length != 16 && key.length != 24 && key.length != 32)
            throw new IllegalArgumentException("AES key must be 16, 24 or 32 bytes, got " + key.length);
        int nk = key.length / 4;
        this.nr = nk + 6;
        this.roundKeys = expandKey(key, nk, nr);
    }

    public int rounds() { return nr; }

    // ---------- key expansion (FIPS 197 §5.2) ----------
    private static byte[][] expandKey(byte[] key, int nk, int nr) {
        int totalWords = 4 * (nr + 1);
        byte[][] w = new byte[totalWords][4];
        for (int i = 0; i < nk; i++)
            System.arraycopy(key, 4 * i, w[i], 0, 4);
        int rcon = 1;
        for (int i = nk; i < totalWords; i++) {
            byte[] temp = w[i - 1].clone();
            if (i % nk == 0) {
                // RotWord + SubWord + Rcon
                temp = new byte[]{
                    (byte) (SBox.sub(temp[1]) ^ rcon),
                    (byte) SBox.sub(temp[2]),
                    (byte) SBox.sub(temp[3]),
                    (byte) SBox.sub(temp[0])};
                rcon = GaloisField.xtime(rcon);
            } else if (nk > 6 && i % nk == 4) {
                for (int j = 0; j < 4; j++) temp[j] = (byte) SBox.sub(temp[j]);
            }
            for (int j = 0; j < 4; j++) w[i][j] = (byte) (w[i - nk][j] ^ temp[j]);
        }
        byte[][] rk = new byte[nr + 1][16];
        for (int r = 0; r <= nr; r++)
            for (int c = 0; c < 4; c++)
                System.arraycopy(w[4 * r + c], 0, rk[r], 4 * c, 4);
        return rk;
    }

    // ---------- round transformations ----------
    private static void addRoundKey(byte[] s, byte[] rk) {
        for (int i = 0; i < 16; i++) s[i] ^= rk[i];
    }

    private static void subBytes(byte[] s) {
        for (int i = 0; i < 16; i++) s[i] = (byte) SBox.sub(s[i]);
    }

    private static void invSubBytes(byte[] s) {
        for (int i = 0; i < 16; i++) s[i] = (byte) SBox.invSub(s[i]);
    }

    private static void shiftRows(byte[] s) {
        byte[] t = s.clone();
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                s[4 * c + r] = t[4 * ((c + r) % 4) + r];
    }

    private static void invShiftRows(byte[] s) {
        byte[] t = s.clone();
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                s[4 * c + r] = t[4 * ((c - r + 4) % 4) + r];
    }

    private static void mixColumns(byte[] s) {
        for (int c = 0; c < 4; c++) {
            int i = 4 * c;
            int a0 = s[i] & 0xff, a1 = s[i + 1] & 0xff, a2 = s[i + 2] & 0xff, a3 = s[i + 3] & 0xff;
            s[i]     = (byte) (GaloisField.mul(a0, 2) ^ GaloisField.mul(a1, 3) ^ a2 ^ a3);
            s[i + 1] = (byte) (a0 ^ GaloisField.mul(a1, 2) ^ GaloisField.mul(a2, 3) ^ a3);
            s[i + 2] = (byte) (a0 ^ a1 ^ GaloisField.mul(a2, 2) ^ GaloisField.mul(a3, 3));
            s[i + 3] = (byte) (GaloisField.mul(a0, 3) ^ a1 ^ a2 ^ GaloisField.mul(a3, 2));
        }
    }

    private static void invMixColumns(byte[] s) {
        for (int c = 0; c < 4; c++) {
            int i = 4 * c;
            int a0 = s[i] & 0xff, a1 = s[i + 1] & 0xff, a2 = s[i + 2] & 0xff, a3 = s[i + 3] & 0xff;
            s[i]     = (byte) (GaloisField.mul(a0, 14) ^ GaloisField.mul(a1, 11) ^ GaloisField.mul(a2, 13) ^ GaloisField.mul(a3, 9));
            s[i + 1] = (byte) (GaloisField.mul(a0, 9) ^ GaloisField.mul(a1, 14) ^ GaloisField.mul(a2, 11) ^ GaloisField.mul(a3, 13));
            s[i + 2] = (byte) (GaloisField.mul(a0, 13) ^ GaloisField.mul(a1, 9) ^ GaloisField.mul(a2, 14) ^ GaloisField.mul(a3, 11));
            s[i + 3] = (byte) (GaloisField.mul(a0, 11) ^ GaloisField.mul(a1, 13) ^ GaloisField.mul(a2, 9) ^ GaloisField.mul(a3, 14));
        }
    }

    // ---------- block encrypt / decrypt ----------
    public byte[] encryptBlock(byte[] block) {
        requireBlock(block);
        byte[] s = block.clone();
        addRoundKey(s, roundKeys[0]);
        for (int round = 1; round < nr; round++) {
            subBytes(s); shiftRows(s); mixColumns(s); addRoundKey(s, roundKeys[round]);
        }
        subBytes(s); shiftRows(s); addRoundKey(s, roundKeys[nr]);
        return s;
    }

    public byte[] decryptBlock(byte[] block) {
        requireBlock(block);
        byte[] s = block.clone();
        addRoundKey(s, roundKeys[nr]);
        for (int round = nr - 1; round >= 1; round--) {
            invShiftRows(s); invSubBytes(s); addRoundKey(s, roundKeys[round]); invMixColumns(s);
        }
        invShiftRows(s); invSubBytes(s); addRoundKey(s, roundKeys[0]);
        return s;
    }

    /**
     * States after the initial AddRoundKey (index 0) and after each round
     * (index 1..Nr; index Nr is the ciphertext). Used for the diffusion /
     * avalanche-per-round experiment.
     */
    public List<byte[]> encryptBlockTrace(byte[] block) {
        requireBlock(block);
        List<byte[]> trace = new ArrayList<>();
        byte[] s = block.clone();
        addRoundKey(s, roundKeys[0]);
        trace.add(s.clone());
        for (int round = 1; round < nr; round++) {
            subBytes(s); shiftRows(s); mixColumns(s); addRoundKey(s, roundKeys[round]);
            trace.add(s.clone());
        }
        subBytes(s); shiftRows(s); addRoundKey(s, roundKeys[nr]);
        trace.add(s.clone());
        return trace;
    }

    private static void requireBlock(byte[] block) {
        if (block.length != 16)
            throw new IllegalArgumentException("AES block must be 16 bytes, got " + block.length);
    }
}
