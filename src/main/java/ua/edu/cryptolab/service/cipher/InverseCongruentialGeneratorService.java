// src/main/java/ua/edu/cryptolab/service/cipher/InverseCongruentialGeneratorService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.util.NumberTheoryUtil;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Inverse Congruential Generator (ICG) — Lab 3, Variant 6.
 *
 * Formula:  X_{i+1} = (a * X_i^{-1} + b) mod m
 * where X_i^{-1} is the modular inverse of X_i modulo m.
 * If X_i = 0, convention: X_i^{-1} = 0.
 *
 * Key format (request.key): "a b m X0" — 4 space-separated integers.
 * request.key2 = desired gamma length (default 11 for variant 6).
 *
 * Output gamma: X_i mod 33 mapped to Ukrainian alphabet (А=0..Я=32).
 */
@Service("inverseCongruentialGeneratorService")
public class InverseCongruentialGeneratorService implements CipherService {

    private static final String UA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";
    private static final int ALPHA = UA.length(); // 33

    private final Random random = new Random();

    @Override public String getName()        { return "Інверсний конгруентний генератор"; }
    @Override public String getDescription() {
        return "X_{i+1} = (a·X_i⁻¹ + b) mod m. Генерує псевдовипадкову гаму.";
    }

    @Override
    public String validate(CipherRequest request) {
        if (request.getKey() == null || request.getKey().isBlank())
            return "Введіть або згенеруйте параметри генератора (a, b, m, X₀)";
        try {
            parseParams(request.getKey().trim());
        } catch (Exception e) {
            return "Формат: a b m X0 — 4 цілих числа через пробіл";
        }
        return null;
    }

    // ==================================================
    // GENERATE — основна операція для цього завдання
    // ==================================================

    /**
     * Generates the pseudo-random sequence and maps it to a gamma string.
     * Used as "encrypt" action in the UI (just generates, no text to encrypt).
     */
    @Override
    public CipherResult encrypt(CipherRequest request) {
        return generate(request);
    }

    @Override
    public CipherResult decrypt(CipherRequest request) {
        return generate(request); // same — just generate
    }

    public CipherResult generate(CipherRequest request) {
        String validErr = validate(request);
        if (validErr != null) return CipherResult.error(validErr);

        long[] p = parseParams(request.getKey().trim());
        long a  = p[0], b = p[1], m = p[2], x0 = p[3];

        int length = 11; // variant 6 default
        try {
            if (request.getKey2() != null && !request.getKey2().isBlank())
                length = Integer.parseInt(request.getKey2().trim());
        } catch (NumberFormatException ignored) {}

        List<String> steps = new ArrayList<>();

        steps.add("КРОК 1 — параметри генератора:");
        steps.add(String.format("a = %d,  b = %d,  m = %d,  X₀ = %d", a, b, m, x0));
        steps.add("Формула: X_{i+1} = (a · X_i⁻¹ + b) mod m");
        steps.add("де X_i⁻¹ — обернене число до X_i по модулю m");
        steps.add("─".repeat(50));

        // Validate params
        if (m <= 1) return CipherResult.error("m має бути > 1");
        if (x0 < 0 || x0 >= m) return CipherResult.error("X₀ має бути в діапазоні [0, m-1]");
        if (NumberTheoryUtil.gcd(x0, m) != 1 && x0 != 0)
            steps.add("⚠ Увага: X₀ і m не взаємно прості — деякі елементи можуть не мати оберненого");

        steps.add("КРОК 2 — генерація послідовності:");
        steps.add("");
        steps.add(String.format("%-5s %-10s %-12s %-10s %-6s %-4s",
                "№", "X_i", "X_i⁻¹ mod m", "X_{i+1}", "mod " + ALPHA, "Літера"));
        steps.add("─".repeat(50));

        StringBuilder sequence  = new StringBuilder(); // X values
        StringBuilder gammaLetters = new StringBuilder();

        long xi = x0;
        for (int i = 0; i < length; i++) {
            long xiInv;
            if (xi == 0) {
                xiInv = 0;
            } else {
                xiInv = NumberTheoryUtil.modInverse(xi, m);
                if (xiInv == -1) {
                    steps.add(String.format("X_%d = %d не має оберненого mod %d — пропускаємо", i, xi, m));
                    xi = (xi + 1) % m; // skip
                    continue;
                }
            }

            long xi1 = (a * xiInv + b) % m;
            int  code = (int)(xi1 % ALPHA);
            char letter = UA.charAt(code);
            gammaLetters.append(letter);
            sequence.append(xi1).append(' ');

            steps.add(String.format("%-5d %-10d %-12d %-10d %-6d %-4s",
                    i, xi, xiInv, xi1, code, letter));

            xi = xi1;
        }

        steps.add("─".repeat(50));
        steps.add("КРОК 3 — отримана гама:");
        steps.add("Послідовність X_i: " + sequence.toString().trim());
        steps.add("Гама (літери):     " + gammaLetters);

        return CipherResult.success(gammaLetters.toString(), steps);
    }

    // ==================================================
    // RANDOM PARAMETER GENERATION
    // ==================================================

    /**
     * Generates random valid parameters: a, b, m, X0.
     * Returns "a b m X0" string.
     * m is a prime > 33 for good distribution.
     * X0 is coprime with m (easy since m is prime, just avoid 0).
     */
    public String generateParams(int gammaLength) {
        // Pick a prime m > 33 and > gammaLength for diversity
        long m = randomPrime(37, 200);
        long a = 1 + random.nextInt((int)(m - 1));
        long b = random.nextInt((int)m);
        // X0: random, non-zero, < m (all non-zero are coprime with prime m)
        long x0 = 1 + random.nextInt((int)(m - 1));
        return a + " " + b + " " + m + " " + x0;
    }

    // ==================================================
    // HELPERS
    // ==================================================

    private long[] parseParams(String key) {
        String[] p = key.trim().split("[,\\s]+");
        if (p.length < 4) throw new IllegalArgumentException("Need 4 params");
        return new long[]{
                Long.parseLong(p[0]), Long.parseLong(p[1]),
                Long.parseLong(p[2]), Long.parseLong(p[3])
        };
    }

    private long randomPrime(int min, int max) {
        List<Integer> primes = new ArrayList<>();
        for (int n = min; n <= max; n++)
            if (NumberTheoryUtil.isPrime(n)) primes.add(n);
        return primes.get(random.nextInt(primes.size()));
    }
}
