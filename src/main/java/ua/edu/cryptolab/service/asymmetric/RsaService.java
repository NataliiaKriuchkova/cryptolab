// src/main/java/ua/edu/cryptolab/service/asymmetric/RsaService.java
package ua.edu.cryptolab.service.asymmetric;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherResult;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * RSA asymmetric encryption — Lab 5.
 *
 * Варіант 6: p = 13, q = 67
 *   n    = p × q = 871
 *   φ(n) = (p-1)(q-1) = 792
 *
 * Кодування: порядковий номер літери українського алфавіту (А=0 … Я=32).
 * Решта символів (пробіли, розділові знаки) передаються без змін із маркером #.
 *
 * Шифрування:  C = M^e mod n
 * Дешифрування: M = C^d mod n
 *
 * Закритий ключ d знаходиться через розширений алгоритм Евкліда
 * з покроковою таблицею ітерацій.
 */
@Service
public class RsaService {

    // ── Параметри варіанту 6 ──────────────────────────────────────────
    public static final long DEFAULT_P   = 13;
    public static final long DEFAULT_Q   = 67;
    public static final long DEFAULT_N   = DEFAULT_P * DEFAULT_Q;              // 871
    public static final long DEFAULT_PHI = (DEFAULT_P - 1) * (DEFAULT_Q - 1); // 792

    // Український алфавіт — 33 літери, індекси 0–32
    public static final String ALPHABET = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";

    // ════════════════════════════════════════════════════════════════
    // ШИФРУВАННЯ
    // ════════════════════════════════════════════════════════════════

    public CipherResult encrypt(String text, String pStr, String qStr, String eStr) {
        List<String> steps = new ArrayList<>();

        // Парсимо параметри
        long p, q, e;
        try {
            p = Long.parseLong(pStr.trim());
            q = Long.parseLong(qStr.trim());
            e = Long.parseLong(eStr.trim());
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні цілі числа для p, q, e");
        }

        String validErr = validateParams(p, q, e);
        if (validErr != null) return CipherResult.error(validErr);

        if (text == null || text.isBlank())
            return CipherResult.error("Введіть текст для шифрування");

        long n   = p * q;
        long phi = (p - 1) * (q - 1);

        // Кроки: генерація ключів
        addKeyGenerationSteps(steps, p, q, n, phi, e);

        // Знаходимо d з таблицею Евкліда
        long d = addExtendedEuclidSteps(steps, phi, e);

        steps.add("КРОК 4 — Формування ключів:");
        steps.add("  Відкритий ключ (e, n) = (" + e + ", " + n + ")");
        steps.add("  Закритий ключ  (d, n) = (" + d + ", " + n + ")");
        steps.add("─".repeat(70));

        // Шифрування тексту
        String normalised = text.toUpperCase();
        steps.add("КРОК 5 — Шифрування символів (C = M^e mod n):");
        steps.add("");
        steps.add(String.format("%-10s %-8s %-20s %-12s",
                "Символ", "Код M", "C = M^" + e + " mod " + n, "C"));
        steps.add("─".repeat(55));

        List<String> cipherBlocks = new ArrayList<>();
        int shown = 0;
        final int LIMIT = 30;

        for (int i = 0; i < normalised.length(); i++) {
            char ch = normalised.charAt(i);
            int idx = ALPHABET.indexOf(ch);
            if (idx >= 0) {
                long M = idx;
                long C = modPow(M, e, n);
                cipherBlocks.add(String.valueOf(C));
                if (shown < LIMIT) {
                    steps.add(String.format("%-10s %-8d %-20s %-12d",
                            String.valueOf(ch), M,
                            M + "^" + e + " mod " + n, C));
                    shown++;
                }
            } else {
                // Не-літера: зберігаємо ASCII-код із маркером #
                cipherBlocks.add("#" + (int) ch);
                if (shown < LIMIT) {
                    steps.add(String.format("%-10s %-8s %-20s %-12s",
                            "'" + ch + "'", "—", "не-літера", "#" + (int) ch));
                    shown++;
                }
            }
        }

        if (normalised.length() > LIMIT)
            steps.add("... (показано перші " + LIMIT + " символів із "
                    + normalised.length() + ")");

        String cipherText = String.join(" ", cipherBlocks);
        steps.add("─".repeat(55));
        steps.add("Шифротекст (числа): " + cipherText);
        steps.add("─".repeat(70));
        steps.add("Підсумок: зашифровано " + normalised.length() + " символів.");
        steps.add("Відкритий ключ (e, n) = (" + e + ", " + n + ")");
        steps.add("Закритий ключ  (d, n) = (" + d + ", " + n + ")");

        return CipherResult.success(cipherText, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ДЕШИФРУВАННЯ
    // ════════════════════════════════════════════════════════════════

    public CipherResult decrypt(String cipherText, String nStr, String dStr) {
        List<String> steps = new ArrayList<>();

        long n, d;
        try {
            if (nStr.isBlank()) return CipherResult.error("Введіть модуль n або завантажте файл закритого ключа");
            if (dStr.isBlank()) return CipherResult.error("Введіть закритий ключ d або завантажте файл закритого ключа");
            n = Long.parseLong(nStr.trim());
            d = Long.parseLong(dStr.trim());
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні цілі числа для n та d");
        }
        if (n <= 0) return CipherResult.error("n має бути додатнім числом");
        if (d <= 0) return CipherResult.error("d має бути додатнім числом");
        if (cipherText == null || cipherText.isBlank())
            return CipherResult.error("Шифротекст порожній");

        String[] tokens = cipherText.trim().split("\\s+");

        steps.add("══ ДЕШИФРУВАННЯ RSA ══");
        steps.add("Приватний ключ: d = " + d + ", n = " + n);
        steps.add("Формула: M = C^d mod n");
        steps.add("─".repeat(70));
        steps.add("КРОК 1 — Дешифрування символів (M = C^d mod n):");
        steps.add("");
        steps.add(String.format("%-16s %-20s %-8s %-10s",
                "C", "M = C^" + d + " mod " + n, "Код M", "Символ"));
        steps.add("─".repeat(58));

        StringBuilder plain = new StringBuilder();
        int shown = 0;
        final int LIMIT = 30;

        for (String token : tokens) {
            if (token.startsWith("#")) {
                int code = Integer.parseInt(token.substring(1));
                char ch = (char) code;
                plain.append(ch);
                if (shown < LIMIT) {
                    steps.add(String.format("%-16s %-20s %-8s %-10s",
                            token, "—", "не-літера", "'" + ch + "'"));
                    shown++;
                }
            } else {
                try {
                    long C = Long.parseLong(token);
                    long M = modPow(C, d, n);
                    char sym = (M >= 0 && M < ALPHABET.length())
                            ? ALPHABET.charAt((int) M) : '?';
                    plain.append(sym);
                    if (shown < LIMIT) {
                        steps.add(String.format("%-16d %-20s %-8d %-10s",
                                C,
                                C + "^" + d + " mod " + n,
                                M, String.valueOf(sym)));
                        shown++;
                    }
                } catch (NumberFormatException ex) {
                    return CipherResult.error(
                            "Некоректне значення в шифротексті: '" + token + "'");
                }
            }
        }

        if (tokens.length > LIMIT)
            steps.add("... (показано перші " + LIMIT + " символів із "
                    + tokens.length + ")");

        String result = plain.toString();
        steps.add("─".repeat(58));
        steps.add("Розшифрований текст: " + result);
        steps.add("─".repeat(70));
        steps.add("Підсумок: дешифровано " + tokens.length + " блоків.");

        return CipherResult.success(result, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ГЕНЕРАЦІЯ ВИПАДКОВОГО e
    // ════════════════════════════════════════════════════════════════

    public long generateE(long phi) {
        Random rnd = new Random();
        long e;
        int attempts = 0;
        do {
            e = 2 + Math.abs(rnd.nextLong()) % (phi - 2);
            attempts++;
            if (attempts > 100_000) return 5; // fallback
        } while (gcd(e, phi) != 1);
        return e;
    }

    // ════════════════════════════════════════════════════════════════
    // ВАЛІДАЦІЯ
    // ════════════════════════════════════════════════════════════════

    public String validateParams(long p, long q, long e) {
        if (p < 2) return "p має бути простим числом ≥ 2";
        if (q < 2) return "q має бути простим числом ≥ 2";
        if (!isPrime(p)) return "p = " + p + " не є простим числом";
        if (!isPrime(q)) return "q = " + q + " не є простим числом";
        if (p == q)      return "p і q мають бути різними числами";
        long phi = (p - 1) * (q - 1);
        if (e <= 1)     return "e має бути > 1";
        if (e >= phi)   return "e = " + e + " має бути < φ(n) = " + phi;
        if (gcd(e, phi) != 1)
            return "e = " + e + " не взаємно просте з φ(n) = " + phi
                    + ". НСД = " + gcd(e, phi) + ". Оберіть інше e.";
        return null;
    }

    // ════════════════════════════════════════════════════════════════
    // ПРИВАТНІ МЕТОДИ
    // ════════════════════════════════════════════════════════════════

    private void addKeyGenerationSteps(List<String> steps,
                                       long p, long q, long n, long phi, long e) {
        steps.add("══ ГЕНЕРАЦІЯ КЛЮЧІВ RSA ══");
        steps.add("");
        steps.add("КРОК 1 — Вибір простих чисел:");
        steps.add("  p = " + p + "  (просте: " + isPrime(p) + ")");
        steps.add("  q = " + q + "  (просте: " + isPrime(q) + ")");
        steps.add("");
        steps.add("КРОК 2 — Обчислення модуля та функції Ейлера:");
        steps.add("  n = p × q = " + p + " × " + q + " = " + n);
        steps.add("  φ(n) = (p − 1)(q − 1) = "
                + (p - 1) + " × " + (q - 1) + " = " + phi);
        steps.add("");
        steps.add("КРОК 3 — Вибір відкритого ключа e:");
        steps.add("  e = " + e);
        steps.add("  Умова 1: 1 < e < φ(n)  →  1 < " + e + " < " + phi + " ✓");
        steps.add("  Умова 2: НСД(e, φ(n)) = НСД("
                + e + ", " + phi + ") = " + gcd(e, phi) + " ✓");
        steps.add("─".repeat(70));
    }

    /**
     * Розширений алгоритм Евкліда: знаходить d = e⁻¹ mod phi.
     * Виводить покрокову таблицю ітерацій у steps.
     */
    private long addExtendedEuclidSteps(List<String> steps, long phi, long e) {
        steps.add("══ ПОШУК ЗАКРИТОГО КЛЮЧА d ══");
        steps.add("Розширений алгоритм Евкліда");
        steps.add("");
        steps.add("Потрібно знайти: d × " + e + " ≡ 1 (mod " + phi + ")");
        steps.add("Знаходимо обернений елемент до e = " + e
                + " за модулем φ(n) = " + phi);
        steps.add("");
        steps.add(String.format("%-10s %-8s %-10s %-10s %-8s %-10s %-10s %-10s",
                "Ітерація", "Q", "A", "B", "R", "T1", "T2", "T"));
        steps.add("─".repeat(78));

        long A = phi, B = e;
        long t1 = 0, t2 = 1;
        int iter = 1;
        long prevT2 = t2; // зберігаємо останній t2 (він стане d)

        while (B != 0) {
            long Q = A / B;
            long R = A % B;
            long T = t1 - t2 * Q;

            steps.add(String.format("%-10d %-8d %-10d %-10d %-8d %-10d %-10d %-10d",
                    iter, Q, A, B, R, t1, t2, T));

            prevT2 = t2;
            A = B; B = R;
            t1 = t2; t2 = T;
            iter++;
        }

        // Остання рядок — B=0
        steps.add(String.format("%-10d %-8s %-10d %-10d %-8s %-10d %-10s %-10s",
                iter, "—", A, 0, "—", t1, "—", "—"));
        steps.add("─".repeat(78));

        long d = t1 % phi;
        if (d < 0) d += phi;

        steps.add("Кінцеве значення T1 = " + t1);
        if (t1 < 0)
            steps.add("d = " + t1 + " mod " + phi + " = " + d
                    + "  (додаємо φ(n), бо від'ємне)");
        steps.add("d = " + d);
        steps.add("");
        steps.add("Перевірка: (d × e) mod φ(n) = ("
                + d + " × " + e + ") mod " + phi
                + " = " + (d * e % phi) + " ✓");
        steps.add("─".repeat(70));

        return d;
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

    // Геттери для контролера
    public long getDefaultP()   { return DEFAULT_P; }
    public long getDefaultQ()   { return DEFAULT_Q; }
    public long getDefaultN()   { return DEFAULT_N; }
    public long getDefaultPhi() { return DEFAULT_PHI; }
}
