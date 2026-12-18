package aes;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Runs the deterministic avalanche experiment and writes CSV files that
 * examples/make_preview.py turns into assets/preview.png.
 * Usage (from repo root, after ./build.sh):
 *   java -cp out aes.AvalancheDemo [trials] [seed]
 */
public final class AvalancheDemo {
    public static void main(String[] args) throws IOException {
        int trials = args.length > 0 ? Integer.parseInt(args[0]) : 2048;
        long seed = args.length > 1 ? Long.parseLong(args[1]) : 42L;
        Avalanche.Result r = Avalanche.run(trials, seed);

        StringBuilder rounds = new StringBuilder("round,avg_bits_changed_pct\n");
        for (int i = 0; i < r.perRoundPct().length; i++)
            rounds.append(String.format("%d,%.4f%n", i, r.perRoundPct()[i]));
        Files.writeString(Path.of("examples/round-diffusion.csv"), rounds.toString());

        String summary = String.format(
                "trials=%d%nseed=%d%nplaintext_flip_pct=%.4f%nkey_flip_pct=%.4f%n",
                r.trials(), seed, r.plaintextFlipPct(), r.keyFlipPct());
        Files.writeString(Path.of("examples/avalanche-summary.txt"), summary);
        System.out.print(summary);
        System.out.print(rounds);
    }
}
