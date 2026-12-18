package aes;

import java.nio.charset.StandardCharsets;

/** Encrypts one message under ECB/CBC/CTR and decrypts it back. */
public final class ModeDemo {
    public static void main(String[] args) {
        byte[] key = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] iv = Hex.decode("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
        byte[] msg = "AES from scratch: SubBytes, ShiftRows, MixColumns!"
                .getBytes(StandardCharsets.UTF_8);
        System.out.println("plaintext : " + new String(msg, StandardCharsets.UTF_8));
        System.out.println("key       : AES-256 " + Hex.encode(key));
        System.out.println("iv        : " + Hex.encode(iv));
        for (AesModes.Mode mode : AesModes.Mode.values()) {
            byte[] ct = AesModes.encrypt(mode, key, iv, msg);
            byte[] back = AesModes.decrypt(mode, key, iv, ct);
            System.out.printf("%-4s ct (%d bytes): %s%n", mode, ct.length, Hex.encode(ct));
            System.out.printf("%-4s roundtrip ok : %s%n", mode,
                    new String(back, StandardCharsets.UTF_8).equals(new String(msg, StandardCharsets.UTF_8)));
        }
    }
}
