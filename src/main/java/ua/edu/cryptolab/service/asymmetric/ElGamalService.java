// src/main/java/ua/edu/cryptolab/service/asymmetric/ElGamalService.java
package ua.edu.cryptolab.service.asymmetric;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherResult;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * ElGamal asymmetric encryption — Lab 7.
 *
 * Варіант 6: p = 31, k = 19 (за замовчуванням)
 *
 * Кодування: порядковий номер літери українського алфавіту (А=1 … Я=33).
 * Символи поза алфавітом передаються без змін із маркером #ASCII_code.
 *
 * Обмеження: код символу T має задовольняти умову T < p (інакше виникає
 * колізія за модулем p). Для p=31 доступні літери з кодами 1…30 (А…Щ).
 *
 * Шифрування:   a = g^k mod p,  b = (y^k × T) mod p  →  пара (a, b)
 * Дешифрування: T = b × a^(p−1−x) mod p
 */
@Service
public class ElGamalService {

    // ── Параметри варіанту 6 ─────────────────────────────────────────
    public static final long DEFAULT_P = 31;
    public static final long DEFAULT_K = 19;

    // Український алфавіт — 33 літери, А=1 … Я=33
    public static final String ALPHABET = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";

    // ════════════════════════════════════════════════════════════════
    // ГЕНЕРАЦІЯ КЛЮЧІВ
    // ════════════════════════════════════════════════════════════════

    /**
     * Генерує ключову пару для алгоритму Ель-Гамаля.
     * outputText = "y=...\ng=...\np=...\nx=..."
     */
    public CipherResult generateKeys(long p) {
        List<String> steps = new ArrayList<>();

        if (!isPrime(p))
            return CipherResult.error("p = " + p + " не є простим числом");

        steps.add("══ ГЕНЕРАЦІЯ КЛЮЧІВ ЕЛЬГАМАЛЯ ══");
        steps.add("");
        steps.add("КРОК 1 — Вибір простого числа p:");
        steps.add("  p = " + p + "  (просте: ✓)");
        steps.add("─".repeat(70));

        // КРОК 2: знаходимо первісний корінь g
        steps.add("КРОК 2 — Пошук первісного кореня g по модулю p:");
        steps.add("  Умова: g^φ(p) mod p = 1,  g^i mod p ≠ 1 для 1 ≤ i < φ(p)");
        steps.add("  φ(p) = p − 1 = " + (p - 1) + "  (p — просте)");
        steps.add("");

        List<Long> roots = findPrimitiveRoots(p);
        if (roots.isEmpty())
            return CipherResult.error("Не вдалось знайти первісний корінь для p = " + p);

        steps.add("  Первісні корені по модулю " + p + ": " + roots);
        long g = roots.get(0);
        steps.add("  Вибираємо g = " + g);
        steps.add("─".repeat(70));

        // КРОК 3: закритий ключ x
        steps.add("КРОК 3 — Вибір закритого ключа x:");
        steps.add("  Умова: 1 < x < p − 1 = " + (p - 1));
        Random rnd = new Random();
        long x = 2 + Math.abs(rnd.nextLong()) % (p - 4);
        steps.add("  x = " + x);
        steps.add("─".repeat(70));

        // КРОК 4: y = g^x mod p
        steps.add("КРОК 4 — Обчислення y = g^x mod p:");
        long y = modPow(g, x, p);
        steps.add("  y = " + g + "^" + x + " mod " + p + " = " + y);
        steps.add("─".repeat(70));

        // КРОК 5: публікація ключів
        steps.add("КРОК 5 — Формування ключів:");
        steps.add("  Відкритий ключ: (y, g, p) = (" + y + ", " + g + ", " + p + ")");
        steps.add("  Закритий ключ:  x = " + x);

        String output = "y=" + y + "\ng=" + g + "\np=" + p + "\nx=" + x;
        return CipherResult.success(output, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ШИФРУВАННЯ
    // ════════════════════════════════════════════════════════════════

    public CipherResult encrypt(String text, String yStr, String gStr,
                                String pStr, String kStr) {
        List<String> steps = new ArrayList<>();

        if (text == null || text.isBlank())
            return CipherResult.error("Введіть текст для шифрування");

        long y, g, p, k;
        try {
            y = Long.parseLong(yStr.trim());
            g = Long.parseLong(gStr.trim());
            p = Long.parseLong(pStr.trim());
            k = Long.parseLong(kStr.trim());
        } catch (NumberFormatException ex) {
            return CipherResult.error("Некоректні параметри ключа");
        }

        if (!isPrime(p))
            return CipherResult.error("p = " + p + " не є простим числом");
        if (k <= 1 || k >= p - 1)
            return CipherResult.error("k має бути у межах 1 < k < p−1 = " + (p - 1));

        String normalised = text.toUpperCase();

        // Перевірка обмеження T < p: код символу має бути меншим за модуль p.
        for (int i = 0; i < normalised.length(); i++) {
            char ch = normalised.charAt(i);
            int idx = ALPHABET.indexOf(ch);
            if (idx >= 0) {
                long code = idx + 1;
                if (code >= p) {
                    return CipherResult.error(
                            "Літера '" + ch + "' має код " + code +
                                    ", який не задовольняє умову T < p (" + p + ").");
                }
            }
        }

        steps.add("══ ШИФРУВАННЯ (Ель-Гамаль) ══");
        steps.add("Відкритий ключ: y=" + y + ", g=" + g + ", p=" + p);
        steps.add("k = " + k + "  (випадкове число, 1 < k < " + (p - 1) + ")");
        steps.add("Кодування: порядковий номер у кириличному алфавіті (А=1 …), умова T < p");
        steps.add("─".repeat(70));
        steps.add("КРОК 1 — a = g^k mod p:");
        long a = modPow(g, k, p);
        steps.add("  a = " + g + "^" + k + " mod " + p + " = " + a);
        steps.add("  (a однакове для всіх символів при фіксованому k)");
        steps.add("─".repeat(70));
        steps.add("КРОК 2 — y^k mod p:");
        long yk = modPow(y, k, p);
        steps.add("  y^k = " + y + "^" + k + " mod " + p + " = " + yk);
        steps.add("─".repeat(70));
        steps.add("КРОК 3 — Шифрування символів (b = y^k × T mod p):");
        steps.add("");
        steps.add(String.format("%-10s %-6s %-6s %-8s %-20s %-10s %-12s",
                "Символ", "T", "k", "a", "b = " + yk + "×T mod " + p, "b", "(a,b)"));
        steps.add("─".repeat(72));

        List<String> tokens = new ArrayList<>();
        int shown = 0;
        final int LIMIT = 30;

        for (int i = 0; i < normalised.length(); i++) {
            char ch = normalised.charAt(i);
            int idx = ALPHABET.indexOf(ch);

            if (idx >= 0) {
                long T = idx + 1; // А=1 (T < p гарантовано перевіркою вище)
                long b = (yk * T) % p;
                tokens.add(a + "," + b);

                if (shown < LIMIT) {
                    steps.add(String.format("%-10s %-6d %-6d %-8d %-20s %-10d %-12s",
                            String.valueOf(ch), T, k, a,
                            yk + "×" + T + " mod " + p, b,
                            "(" + a + "," + b + ")"));
                    shown++;
                }
            } else {
                // Не-літера
                tokens.add("#" + (int) ch);
                if (shown < LIMIT) {
                    steps.add(String.format("%-10s %-6s %-6s %-8s %-20s %-10s %-12s",
                            "'" + ch + "'", "—", "—", "—", "не-літера", "—",
                            "#" + (int) ch));
                    shown++;
                }
            }
        }

        if (normalised.length() > LIMIT)
            steps.add("... (показано перші " + LIMIT + " символів із "
                    + normalised.length() + ")");

        String cipherText = String.join(" ", tokens);
        steps.add("─".repeat(72));
        steps.add("Шифротекст (пари a,b): " + cipherText);
        steps.add("─".repeat(70));
        steps.add("Підсумок: зашифровано " + normalised.length() + " символів.");

        return CipherResult.success(cipherText, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ДЕШИФРУВАННЯ
    // ════════════════════════════════════════════════════════════════

    public CipherResult decrypt(String cipherText, String xStr,
                                String gStr, String pStr) {
        List<String> steps = new ArrayList<>();

        if (cipherText == null || cipherText.isBlank())
            return CipherResult.error("Шифротекст порожній");

        long x, g, p;
        try {
            x = Long.parseLong(xStr.trim());
            g = Long.parseLong(gStr.trim());
            p = Long.parseLong(pStr.trim());
        } catch (NumberFormatException ex) {
            return CipherResult.error("Некоректні параметри ключа");
        }

        if (!isPrime(p))
            return CipherResult.error("p = " + p + " не є простим числом");
        if (x <= 0 || x >= p)
            return CipherResult.error("x має бути у межах 0 < x < p");

        // Розбиваємо на токени: "12,24 12,17 #32 ..."
        String[] tokens = cipherText.trim().split("\\s+");

        // Узгоджено з шифруванням: валідні коди T лише 1…min(p−1, |алфавіту|)
        int maxValidT = (int) Math.min(p - 1, ALPHABET.length());

        steps.add("══ ДЕШИФРУВАННЯ (Ель-Гамаль) ══");
        steps.add("Закритий ключ: x=" + x + ", g=" + g + ", p=" + p);
        steps.add("Формула: T = b × a^(p−1−x) mod p");
        steps.add("  (a^x)⁻¹ = a^(p−1−x) mod p  — за малою теоремою Ферма");
        steps.add("─".repeat(70));
        steps.add("КРОК 1 — Показник степеня для оберненого: p−1−x = "
                + p + "−1−" + x + " = " + (p - 1 - x));
        steps.add("─".repeat(70));
        steps.add("КРОК 2–3 — Дешифрування символів:");
        steps.add("");
        steps.add(String.format("%-12s %-6s %-6s %-14s %-12s %-6s %-10s",
                "(a,b)", "a", "b", "a^(p-1-x) mod p", "b×... mod p", "T", "Символ"));
        steps.add("─".repeat(68));

        StringBuilder plain = new StringBuilder();
        int shown = 0;
        final int LIMIT = 30;
        long exp = p - 1 - x;

        for (String token : tokens) {
            if (token.startsWith("#")) {
                int code = Integer.parseInt(token.substring(1));
                char ch = (char) code;
                plain.append(ch);
                if (shown < LIMIT) {
                    steps.add(String.format("%-12s %-6s %-6s %-14s %-12s %-6s %-10s",
                            token, "—", "—", "—", "—", "—", "'" + ch + "'"));
                    shown++;
                }
                continue;
            }

            String[] parts = token.split(",");
            if (parts.length != 2) {
                return CipherResult.error(
                        "Некоректний токен: '" + token + "'. Очікується формат 'a,b'");
            }

            long a, b;
            try {
                a = Long.parseLong(parts[0].trim());
                b = Long.parseLong(parts[1].trim());
            } catch (NumberFormatException ex) {
                return CipherResult.error("Некоректне значення: '" + token + "'");
            }

            long aInv = modPow(a, exp, p);   // a^(p-1-x) mod p
            long T    = (b * aInv) % p;

            String sym;
            if (T >= 1 && T <= maxValidT) {
                sym = String.valueOf(ALPHABET.charAt((int) T - 1));
            } else {
                sym = "?";
            }
            plain.append(sym);

            if (shown < LIMIT) {
                steps.add(String.format("%-12s %-6d %-6d %-14d %-12d %-6d %-10s",
                        "(" + a + "," + b + ")", a, b, aInv,
                        T, T, sym));
                shown++;
            }
        }

        if (tokens.length > LIMIT)
            steps.add("... (показано перші " + LIMIT + " символів із "
                    + tokens.length + ")");

        String result = plain.toString();
        steps.add("─".repeat(68));
        steps.add("Розшифрований текст: " + result);
        steps.add("─".repeat(70));
        steps.add("Підсумок: дешифровано " + tokens.length + " токенів.");

        return CipherResult.success(result, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // УТИЛІТИ
    // ════════════════════════════════════════════════════════════════

    /** Знаходить всі первісні корені по модулю простого p. */
    public List<Long> findPrimitiveRoots(long p) {
        List<Long> roots = new ArrayList<>();
        long phi = p - 1;
        for (long g = 2; g < p; g++) {
            if (isPrimitiveRoot(g, p, phi))
                roots.add(g);
            if (roots.size() >= 8) break; // обмежуємо для швидкості
        }
        return roots;
    }

    /** Перевіряє чи є g первісним коренем по модулю простого p. */
    public boolean isPrimitiveRoot(long g, long p, long phi) {
        if (gcd(g, p) != 1) return false;
        long val = 1;
        for (long i = 1; i < phi; i++) {
            val = (val * g) % p;
            if (val == 1) return false;
        }
        return true;
    }

    /** Генерує випадкове k: 1 < k < p−1. */
    public long generateK(long p) {
        Random rnd = new Random();
        long k;
        do {
            k = 2 + Math.abs(rnd.nextLong()) % (p - 4);
        } while (k <= 1 || k >= p - 1);
        return k;
    }

    private long modPow(long base, long exp, long mod) {
        return BigInteger.valueOf(base)
                .modPow(BigInteger.valueOf(exp), BigInteger.valueOf(mod))
                .longValue();
    }

    public long gcd(long a, long b) {
        while (b != 0) { long t = b; b = a % b; a = t; }
        return a;
    }

    public boolean isPrime(long n) {
        if (n < 2) return false;
        if (n == 2) return true;
        if (n % 2 == 0) return false;
        for (long i = 3; i * i <= n; i += 2)
            if (n % i == 0) return false;
        return true;
    }

    public long getDefaultP() { return DEFAULT_P; }
    public long getDefaultK() { return DEFAULT_K; }
    public String getAlphabet() { return ALPHABET; }
}