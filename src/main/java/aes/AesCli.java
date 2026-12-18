package aes;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * Command-line interface.
 *
 *   java aes.AesCli encrypt --mode CBC --key <hex> --iv <hex> --text "hello"
 *   java aes.AesCli decrypt --mode CBC --key <hex> --iv <hex> --hex <ciphertext-hex>
 *   java aes.AesCli encrypt --mode CTR --key <hex> --iv <hex> --file in.bin --out out.bin
 *   java aes.AesCli avalanche [--trials 512] [--seed 42]
 *   java aes.AesCli kat
 *
 * Hex input/output is the default for encrypt/decrypt unless --text/--file
 * is given; decrypt prints recovered bytes as hex unless --as-text true is given.
 */
public final class AesCli {
    public static void main(String[] args) throws IOException {
        if (args.length == 0) { usage(); System.exit(2); }
        String cmd = args[0];
        Map<String, String> opts = parseOpts(args);
        switch (cmd) {
            case "encrypt", "decrypt" -> crypt(cmd.equals("encrypt"), opts);
            case "avalanche" -> avalanche(opts);
            case "kat" -> kat();
            default -> { usage(); System.exit(2); }
        }
    }

    private static void crypt(boolean encrypt, Map<String, String> opts) throws IOException {
        AesModes.Mode mode = AesModes.Mode.valueOf(opts.getOrDefault("mode", "CBC").toUpperCase());
        byte[] key = Hex.decode(require(opts, "key"));
        byte[] iv = opts.containsKey("iv") ? Hex.decode(opts.get("iv")) : null;
        byte[] input;
        if (opts.containsKey("file")) input = Files.readAllBytes(Path.of(opts.get("file")));
        else if (opts.containsKey("hex")) input = Hex.decode(opts.get("hex"));
        else input = require(opts, "text").getBytes(StandardCharsets.UTF_8);

        byte[] output = encrypt ? AesModes.encrypt(mode, key, iv, input)
                                : AesModes.decrypt(mode, key, iv, input);
        if (opts.containsKey("out")) {
            Files.write(Path.of(opts.get("out")), output);
            System.out.println("wrote " + output.length + " bytes to " + opts.get("out"));
        } else if (!encrypt && opts.containsKey("as-text")) {
            System.out.println(new String(output, StandardCharsets.UTF_8));
        } else {
            System.out.println(Hex.encode(output));
        }
    }

    private static void avalanche(Map<String, String> opts) {
        int trials = Integer.parseInt(opts.getOrDefault("trials", "512"));
        long seed = Long.parseLong(opts.getOrDefault("seed", "42"));
        Avalanche.Result r = Avalanche.run(trials, seed);
        System.out.printf("trials=%d seed=%d%n", r.trials(), seed);
        System.out.printf("plaintext 1-bit flip -> %.2f%% of ciphertext bits changed%n", r.plaintextFlipPct());
        System.out.printf("key       1-bit flip -> %.2f%% of ciphertext bits changed%n", r.keyFlipPct());
        System.out.println("round,avg_bits_changed_pct");
        for (int i = 0; i < r.perRoundPct().length; i++)
            System.out.printf("%d,%.2f%n", i, r.perRoundPct()[i]);
    }

    private static void kat() {
        String pt = "00112233445566778899aabbccddeeff";
        String[][] vectors = {
            {"AES-128", "000102030405060708090a0b0c0d0e0f"},
            {"AES-192", "000102030405060708090a0b0c0d0e0f1011121314151617"},
            {"AES-256", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"},
        };
        for (String[] v : vectors) {
            byte[] ct = new AesCore(Hex.decode(v[1])).encryptBlock(Hex.decode(pt));
            System.out.println(v[0] + " FIPS-197 App.C: " + Hex.encode(ct));
        }
    }

    private static Map<String, String> parseOpts(String[] args) {
        Map<String, String> opts = new HashMap<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("--") && i + 1 < args.length) opts.put(args[i].substring(2), args[++i]);
            else if (args[i].startsWith("--")) opts.put(args[i].substring(2), "true");
        }
        return opts;
    }

    private static String require(Map<String, String> opts, String name) {
        String v = opts.get(name);
        if (v == null) throw new IllegalArgumentException("missing required option --" + name);
        return v;
    }

    private static void usage() {
        System.out.println("""
            Usage:
              AesCli encrypt|decrypt --mode ECB|CBC|CTR --key <hex> [--iv <hex>]
                     (--hex <hex> | --text <text> | --file <path>) [--out <path>]
              AesCli avalanche [--trials N] [--seed S]
              AesCli kat""");
    }
}
