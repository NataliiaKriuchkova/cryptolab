// src/main/java/ua/edu/cryptolab/service/asymmetric/KnapsackService.java
package ua.edu.cryptolab.service.asymmetric;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherResult;

import java.math.BigInteger;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Knapsack cipher — Lab 6.
 *
 * Варіант 6: d₀ = 64, h ∈ [50, 100]
 *
 * Кодування: Windows-1251 (CP1251), 8 біт на символ.
 *
 * Алгоритм:
 *  Закритий ключ d — надзростаюча послідовність (8 елементів):
 *    d[i] > h + d[0] + d[1] + ... + d[i-1]
 *
 *  Відкритий ключ e:
 *    m > sum(d),  gcd(n, m) = 1
 *    e[i] = (d[i] * n) mod m
 *
 *  Шифрування:  C = Σ(e[i] * b[i])
 *  Дешифрування: S = (C * n⁻¹) mod m → жадібний алгоритм по d
 */
@Service
public class KnapsackService {

    // ── Параметри варіанту 6 ─────────────────────────────────────────
    public static final long DEFAULT_D0   = 64;
    public static final int  DEFAULT_HMIN = 50;
    public static final int  DEFAULT_HMAX = 100;
    public static final int  KEY_SIZE     = 8;   // 8 елементів = 8 біт = 1 байт

    private static final Charset WIN1251 = Charset.forName("windows-1251");

    // ════════════════════════════════════════════════════════════════
    // ГЕНЕРАЦІЯ КЛЮЧІВ
    // ════════════════════════════════════════════════════════════════

    /**
     * Генерує повний набір параметрів: d, m, n, e.
     * Повертає CipherResult з покроковим розбором.
     * outputText = "d=...\nm=...\nn=...\ne=..."
     */
    public CipherResult generateKeys(long d0, int hMin, int hMax) {
        List<String> steps = new ArrayList<>();
        Random rnd = new Random();

        // ── КРОК 1: надзростаюча послідовність d ─────────────────────
        steps.add("══ ГЕНЕРАЦІЯ КЛЮЧІВ ══");
        steps.add("");
        steps.add("КРОК 1 — Генерація надзростаючої послідовності d:");
        steps.add("  Умова: d[i] > h + d[0] + d[1] + ... + d[i-1],  h ∈ ["
                + hMin + ", " + hMax + "]");
        steps.add("  Перший елемент d[0] = " + d0);
        steps.add("");
        steps.add(String.format("  %-6s %-8s %-12s %-12s %-10s",
                "i", "h", "sum(d[0..i-1])", "мін. d[i]", "d[i]"));
        steps.add("  " + "─".repeat(52));

        long[] d = new long[KEY_SIZE];
        d[0] = d0;
        steps.add(String.format("  %-6d %-8s %-12s %-12s %-10d", 0, "—", "0", "—", d0));

        for (int i = 1; i < KEY_SIZE; i++) {
            int h = hMin + rnd.nextInt(hMax - hMin + 1);
            long sumPrev = 0;
            for (int j = 0; j < i; j++) sumPrev += d[j];
            long minNext = sumPrev + h + 1;
            d[i] = minNext + rnd.nextInt(20); // невеликий випадковий додаток
            steps.add(String.format("  %-6d %-8d %-12d %-12d %-10d",
                    i, h, sumPrev, minNext, d[i]));
        }

        long sumD = 0;
        for (long v : d) sumD += v;
        steps.add("  " + "─".repeat(52));
        steps.add("  Закритий ключ d = " + arrayToString(d));
        steps.add("  sum(d) = " + sumD);
        steps.add("─".repeat(70));

        // ── КРОК 2: вибір m ──────────────────────────────────────────
        steps.add("КРОК 2 — Вибір модуля m:");
        steps.add("  Умова: m > sum(d) = " + sumD);
        long m = sumD + hMin + rnd.nextInt(hMax - hMin + 1) + 1;
        steps.add("  m = " + m);
        steps.add("─".repeat(70));

        // ── КРОК 3: вибір n ──────────────────────────────────────────
        steps.add("КРОК 3 — Вибір множника n:");
        steps.add("  Умова: НСД(n, m) = 1,  1 < n < m");
        long n = 2 + Math.abs(rnd.nextLong()) % (m - 3);
        int attempts = 0;
        while (gcd(n, m) != 1) {
            n = 2 + Math.abs(rnd.nextLong()) % (m - 3);
            if (++attempts > 100_000) { n = findCoprime(m); break; }
        }
        steps.add("  n = " + n);
        steps.add("  НСД(" + n + ", " + m + ") = " + gcd(n, m) + " ✓");
        steps.add("─".repeat(70));

        // ── КРОК 4: відкритий ключ e ─────────────────────────────────
        steps.add("КРОК 4 — Формування відкритого ключа e:");
        steps.add("  e[i] = (d[i] × n) mod m = (d[i] × " + n + ") mod " + m);
        steps.add("");
        steps.add(String.format("  %-6s %-12s %-20s %-12s",
                "i", "d[i]", "d[i] × n mod m", "e[i]"));
        steps.add("  " + "─".repeat(52));

        long[] e = new long[KEY_SIZE];
        for (int i = 0; i < KEY_SIZE; i++) {
            e[i] = (d[i] * n) % m;
            steps.add(String.format("  %-6d %-12d %-20s %-12d",
                    i, d[i], d[i] + " × " + n + " mod " + m, e[i]));
        }

        steps.add("  " + "─".repeat(52));
        steps.add("  Відкритий ключ e = " + arrayToString(e));
        steps.add("─".repeat(70));
        steps.add("ПІДСУМОК:");
        steps.add("  Закритий ключ d = " + arrayToString(d));
        steps.add("  Відкритий ключ e = " + arrayToString(e));
        steps.add("  m = " + m + ",  n = " + n);

        // Формат виводу: "d=...\nm=...\nn=...\ne=..."
        String output = "d=" + arrayToString(d)
                + "\nm=" + m
                + "\nn=" + n
                + "\ne=" + arrayToString(e);

        return CipherResult.success(output, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ШИФРУВАННЯ
    // ════════════════════════════════════════════════════════════════

    public CipherResult encrypt(String text, String eStr, String mStr, String nStr) {
        List<String> steps = new ArrayList<>();

        if (text == null || text.isBlank())
            return CipherResult.error("Введіть текст для шифрування");

        long[] e;
        long m, n;
        try {
            e = parseArray(eStr);
            m = Long.parseLong(mStr.trim());
            n = Long.parseLong(nStr.trim());
        } catch (Exception ex) {
            return CipherResult.error("Некоректні параметри ключа: " + ex.getMessage());
        }

        if (e.length != KEY_SIZE)
            return CipherResult.error("Відкритий ключ e повинен містити рівно " + KEY_SIZE + " елементів");

        // Кодуємо текст у Windows-1251
        byte[] textBytes;
        try {
            textBytes = text.getBytes(WIN1251);
        } catch (Exception ex) {
            return CipherResult.error("Помилка кодування тексту у Windows-1251");
        }

        steps.add("══ ШИФРУВАННЯ (Алгоритм ранця) ══");
        steps.add("Відкритий ключ e = " + arrayToString(e));
        steps.add("m = " + m + ",  n = " + n);
        steps.add("Кодування: Windows-1251,  8 біт на символ");
        steps.add("─".repeat(70));
        steps.add("КРОК 5 — Шифрування символів (C = Σ eᵢ × bᵢ):");
        steps.add("");
        steps.add(String.format("%-10s %-6s %-12s %-30s %-12s",
                "Символ", "Байт", "BIN", "Сума ваг", "C"));
        steps.add("─".repeat(72));

        List<String> cipherTokens = new ArrayList<>();
        int shown = 0;
        final int LIMIT = 30;

        for (int byteIdx = 0; byteIdx < textBytes.length; byteIdx++) {
            int byteVal = textBytes[byteIdx] & 0xFF;
            // Біти MSB→LSB: b[0]=MSB, b[7]=LSB
            int[] bits = new int[KEY_SIZE];
            for (int i = 0; i < KEY_SIZE; i++)
                bits[i] = (byteVal >> (KEY_SIZE - 1 - i)) & 1;

            long C = 0;
            StringBuilder sumParts = new StringBuilder();
            for (int i = 0; i < KEY_SIZE; i++) {
                if (bits[i] == 1) {
                    C += e[i];
                    if (sumParts.length() > 0) sumParts.append("+");
                    sumParts.append(e[i]);
                }
            }
            cipherTokens.add(String.valueOf(C));

            if (shown < LIMIT) {
                String binStr = bitsToString(bits);
                String sym;
                try { sym = new String(new byte[]{(byte) byteVal}, WIN1251); }
                catch (Exception ex) { sym = "?"; }
                steps.add(String.format("%-10s %-6d %-12s %-30s %-12d",
                        sym, byteVal, binStr, sumParts.toString(), C));
                shown++;
            }
        }

        if (textBytes.length > LIMIT)
            steps.add("... (показано перші " + LIMIT + " символів із " + textBytes.length + ")");

        String cipherText = String.join(" ", cipherTokens);
        steps.add("─".repeat(72));
        steps.add("Шифротекст (числа): " + cipherText);
        steps.add("─".repeat(70));
        steps.add("Підсумок: зашифровано " + textBytes.length + " символів.");

        return CipherResult.success(cipherText, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ДЕШИФРУВАННЯ
    // ════════════════════════════════════════════════════════════════

    public CipherResult decrypt(String cipherText, String dStr, String mStr, String nStr) {
        List<String> steps = new ArrayList<>();

        if (cipherText == null || cipherText.isBlank())
            return CipherResult.error("Шифротекст порожній");

        long[] d;
        long m, n;
        try {
            d = parseArray(dStr);
            m = Long.parseLong(mStr.trim());
            n = Long.parseLong(nStr.trim());
        } catch (Exception ex) {
            return CipherResult.error("Некоректні параметри ключа: " + ex.getMessage());
        }

        if (d.length != KEY_SIZE)
            return CipherResult.error("Закритий ключ d повинен містити рівно " + KEY_SIZE + " елементів");

        String[] tokens = cipherText.trim().split("\\s+");

        steps.add("══ ДЕШИФРУВАННЯ (Алгоритм ранця) ══");
        steps.add("Закритий ключ d = " + arrayToString(d));
        steps.add("m = " + m + ",  n = " + n);
        steps.add("─".repeat(70));

        // ── КРОК 1: знаходимо n⁻¹ mod m ─────────────────────────────
        steps.add("КРОК 1 — Пошук n⁻¹ (розширений алгоритм Евкліда):");
        steps.add("  Потрібно: (n × n⁻¹) mod m = 1");
        steps.add("  Тобто: (" + n + " × n⁻¹) mod " + m + " = 1");
        steps.add("");

        long nInv = addExtendedEuclidSteps(steps, m, n);
        if (nInv < 0)
            return CipherResult.error("n = " + n + " не має оберненого за модулем m = " + m
                    + ". НСД(n, m) = " + gcd(n, m));

        steps.add("  n⁻¹ = " + nInv);
        steps.add("  Перевірка: (" + n + " × " + nInv + ") mod " + m
                + " = " + (n * nInv % m) + " ✓");
        steps.add("─".repeat(70));

        // ── КРОКИ 2–4: дешифрування кожного числа ───────────────────
        steps.add("КРОК 2–4 — Дешифрування символів:");
        steps.add("");
        steps.add(String.format("%-12s %-18s %-12s %-25s %-12s %-10s",
                "C", "C×n⁻¹ mod m", "S", "Сума ваг d[i]", "BIN", "Символ"));
        steps.add("─".repeat(92));

        StringBuilder plain = new StringBuilder();
        int shown = 0;
        final int LIMIT = 30;

        for (String token : tokens) {
            long C;
            try { C = Long.parseLong(token.trim()); }
            catch (NumberFormatException ex) {
                return CipherResult.error("Некоректне значення в шифротексті: '" + token + "'");
            }

            // КРОК 2: S = (C * n^-1) mod m
            long S = (C % m * nInv % m) % m;

            // КРОК 3: жадібний алгоритм по d (від більшого до меншого)
            int[] bits = new int[KEY_SIZE];
            long rem = S;
            for (int i = KEY_SIZE - 1; i >= 0; i--) {
                if (d[i] <= rem) {
                    bits[i] = 1;
                    rem -= d[i];
                }
            }

            // КРОК 4: біти → байт → символ Windows-1251
            int byteVal = 0;
            for (int i = 0; i < KEY_SIZE; i++)
                byteVal = (byteVal << 1) | bits[i];

            String sym;
            try { sym = new String(new byte[]{(byte) byteVal}, WIN1251); }
            catch (Exception ex) { sym = "?"; }
            plain.append(sym);

            if (shown < LIMIT) {
                StringBuilder sumParts = new StringBuilder();
                for (int i = 0; i < KEY_SIZE; i++)
                    if (bits[i] == 1) {
                        if (sumParts.length() > 0) sumParts.append("+");
                        sumParts.append(d[i]);
                    }
                steps.add(String.format("%-12d %-18s %-12d %-25s %-12s %-10s",
                        C,
                        C + "×" + nInv + " mod " + m,
                        S,
                        sumParts.toString(),
                        bitsToString(bits),
                        sym));
                shown++;
            }
        }

        if (tokens.length > LIMIT)
            steps.add("... (показано перші " + LIMIT + " символів із " + tokens.length + ")");

        String result = plain.toString();
        steps.add("─".repeat(92));
        steps.add("Розшифрований текст: " + result);
        steps.add("─".repeat(70));
        steps.add("Підсумок: дешифровано " + tokens.length + " символів.");

        return CipherResult.success(result, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // РОЗШИРЕНИЙ АЛГОРИТМ ЄВКЛІДА (таблиця ітерацій)
    // ════════════════════════════════════════════════════════════════

    private long addExtendedEuclidSteps(List<String> steps, long phi, long e) {
        steps.add(String.format("  %-10s %-8s %-10s %-10s %-8s %-10s %-10s %-10s",
                "Ітерація", "Q", "A", "B", "R", "T1", "T2", "T"));
        steps.add("  " + "─".repeat(76));

        long A = phi, B = e;
        long t1 = 0, t2 = 1;
        int iter = 1;

        while (B != 0) {
            long Q = A / B;
            long R = A % B;
            long T = t1 - t2 * Q;
            steps.add(String.format("  %-10d %-8d %-10d %-10d %-8d %-10d %-10d %-10d",
                    iter, Q, A, B, R, t1, t2, T));
            A = B; B = R; t1 = t2; t2 = T;
            iter++;
        }
        steps.add(String.format("  %-10d %-8s %-10d %-10d %-8s %-10d %-10s %-10s",
                iter, "—", A, 0, "—", t1, "—", "—"));
        steps.add("  " + "─".repeat(76));

        long inv = t1 % phi;
        if (inv < 0) inv += phi;
        if (gcd(e, phi) != 1) return -1;
        return inv;
    }

    // ════════════════════════════════════════════════════════════════
    // УТИЛІТИ
    // ════════════════════════════════════════════════════════════════

    public long gcd(long a, long b) {
        while (b != 0) { long t = b; b = a % b; a = t; }
        return a;
    }

    private long findCoprime(long m) {
        for (long x = 2; x < m; x++)
            if (gcd(x, m) == 1) return x;
        return 2;
    }

    private String bitsToString(int[] bits) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < bits.length; i++) {
            if (i == 4) sb.append(' ');
            sb.append(bits[i]);
        }
        return sb.toString();
    }

    public String arrayToString(long[] arr) {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < arr.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append(arr[i]);
        }
        return sb.append("}").toString();
    }

    public long[] parseArray(String s) {
        if (s == null || s.isBlank()) throw new IllegalArgumentException("Порожній масив");
        s = s.trim();
        if (s.startsWith("{")) s = s.substring(1);
        if (s.endsWith("}"))   s = s.substring(0, s.length() - 1);
        String[] parts = s.split("[,;\\s]+");
        long[] arr = new long[parts.length];
        for (int i = 0; i < parts.length; i++)
            arr[i] = Long.parseLong(parts[i].trim());
        return arr;
    }

    // Геттери для контролера
    public long getDefaultD0()   { return DEFAULT_D0; }
    public int  getDefaultHMin() { return DEFAULT_HMIN; }
    public int  getDefaultHMax() { return DEFAULT_HMAX; }
    public int  getKeySize()     { return KEY_SIZE; }
}
