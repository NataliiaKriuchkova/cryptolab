// src/main/java/ua/edu/cryptolab/service/signature/SignatureService.java
package ua.edu.cryptolab.service.signature;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherResult;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/**
 * SignatureService — Електронний цифровий підпис (ЕЦП), Лабораторна робота №9.
 *
 * Реалізовано два алгоритми ЕЦП (за Лекціями 9 та 10):
 *   • RSA-підпис
 *   • Підпис Ель-Гамаля
 *
 * Підписується не саме повідомлення M, а його хеш m = h(M) (Лекція 9).
 * Усі обчислення — на BigInteger, тому однаково працюють і на малих числах
 * (варіант 6), і на великих (завдання зі *).
 *
 * ── RSA (Лекція 9) ──────────────────────────────────────────────────
 *   Ключі (e, n) — відкритий, (d, n) — закритий.
 *   Підпис:    s = m^d mod n
 *   Перевірка: підпис справжній, якщо m = s^e mod n.
 *
 * ── Ель-Гамаль (методичка; Лекція 10) ───────────────────────────────
 *   Параметри: просте p, первісний корінь g, секрет x, y = g^x mod p.
 *   Підпис хешу m:
 *     обрати k, gcd(k, p−1) = 1;
 *     a = g^k mod p;
 *     b = k^(−1) · (m − x·a) mod (p−1).
 *   Підпис — пара (a, b).
 *   Перевірка: підпис справжній, якщо  y^a · a^b mod p = g^m mod p.
 *
 * Параметри ВАРІАНТУ 6:
 *   RSA:        n = 145, e = 43;  пари (m, s): (46,85), (16,74), (129,116).
 *   Ель-Гамаль: спільні p = 23, g = 5;  секрет x = 19, k = 5;  m = 11.
 */
@Service
public class SignatureService {

    private static final BigInteger ONE = BigInteger.ONE;

    // ════════════════════════════════════════════════════════════════
    // RSA — ПІДПИС
    // ════════════════════════════════════════════════════════════════

    /**
     * Формує RSA-підпис для хешу m. Закритий показник d НЕ задається користувачем,
     * а обчислюється з параметрів RSA (за Лекцією 9):
     *   n = p·q  (якщо p,q не задані — n факторизується автоматично);
     *   φ(n) = (p−1)(q−1);
     *   d = e^(−1) mod φ(n);
     *   s = m^d mod n.
     *
     * pStr, qStr можуть бути порожні — тоді n розкладається на два прості множники.
     */
    public CipherResult rsaSign(String mStr, String eStr,
                                String pStr, String qStr, String nStr) {
        BigInteger m, e;
        try {
            m = new BigInteger(mStr.trim());
            e = new BigInteger(eStr.trim());
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні цілі числа m та e");
        }

        List<String> steps = new ArrayList<>();
        steps.add("══ RSA — ФОРМУВАННЯ ПІДПИСУ ══");
        steps.add("Хеш повідомлення: m = " + m + ";  відкритий показник e = " + e);
        steps.add("─".repeat(60));

        BigInteger p, q, n;
        boolean hasPQ = pStr != null && !pStr.isBlank() && qStr != null && !qStr.isBlank();

        if (hasPQ) {
            try {
                p = new BigInteger(pStr.trim());
                q = new BigInteger(qStr.trim());
            } catch (NumberFormatException ex) {
                return CipherResult.error("Введіть коректні прості числа p та q");
            }
            n = p.multiply(q);
            steps.add("КРОК 1 — модуль n = p · q = " + p + " · " + q + " = " + n);
        } else {
            // факторизуємо n на два прості множники
            try {
                n = new BigInteger(nStr.trim());
            } catch (NumberFormatException ex) {
                return CipherResult.error("Задайте або p та q, або модуль n");
            }
            if (n.signum() <= 0) return CipherResult.error("n має бути додатним");
            BigInteger[] pq = factorTwoPrimes(n);
            if (pq == null)
                return CipherResult.error("Не вдалося розкласти n=" + n
                        + " на два прості множники. Задайте p та q вручну.");
            p = pq[0]; q = pq[1];
            steps.add("КРОК 1 — розклад модуля: n = " + n + " = " + p + " · " + q);
        }

        if (!p.isProbablePrime(20)) steps.add("  ⚠ p=" + p + " не є простим");
        if (!q.isProbablePrime(20)) steps.add("  ⚠ q=" + q + " не є простим");

        BigInteger phi = p.subtract(ONE).multiply(q.subtract(ONE));
        steps.add("КРОК 2 — функція Ейлера φ(n) = (p−1)(q−1) = "
                + p.subtract(ONE) + " · " + q.subtract(ONE) + " = " + phi);
        steps.add("─".repeat(60));

        if (e.gcd(phi).compareTo(ONE) != 0)
            return CipherResult.error("e=" + e + " не взаємно просте з φ(n)=" + phi
                    + " (НСД=" + e.gcd(phi) + ")");

        BigInteger d = e.modInverse(phi);
        steps.add("КРОК 3 — закритий показник d = e^(−1) mod φ(n):");
        steps.add("  " + e + " · d ≡ 1 (mod " + phi + ")  →  d = " + d);
        steps.add("  Перевірка: e · d mod φ(n) = " + e.multiply(d).mod(phi));
        steps.add("─".repeat(60));

        if (m.compareTo(n) >= 0)
            return CipherResult.error("Хеш m=" + m + " має бути меншим за n=" + n);

        BigInteger s = m.modPow(d, n);
        steps.add("КРОК 4 — підпис s = m^d mod n = "
                + m + "^" + d + " mod " + n + " = " + s);
        steps.add("─".repeat(60));
        steps.add("Відкритий ключ (для перевірки): (e, n) = (" + e + ", " + n + ")");
        steps.add("Закритий ключ (для підписання): (d, n) = (" + d + ", " + n + ")");
        steps.add("Підписане повідомлення: (m, s) = (" + m + ", " + s + ")");

        // Структурований, але читабельний вивід; JS перевірки парсить ці рядки регуляркою
        String out = "Відкритий ключ: (e, n) = (" + e + ", " + n + ")"
                + "\nЗакритий ключ: (d, n) = (" + d + ", " + n + ")"
                + "\nn = " + n + " = " + p + " × " + q + ",  φ(n) = " + phi
                + "\nПідпис: (m, s) = (" + m + ", " + s + ")";
        return CipherResult.success(out, steps);
    }

    /** Розкладає n на два прості множники p·q (для малих навчальних n). Null, якщо не вдалось. */
    private BigInteger[] factorTwoPrimes(BigInteger n) {
        BigInteger two = BigInteger.valueOf(2);
        BigInteger i = two;
        while (i.multiply(i).compareTo(n) <= 0) {
            if (n.mod(i).signum() == 0) {
                BigInteger other = n.divide(i);
                if (i.isProbablePrime(20) && other.isProbablePrime(20))
                    return new BigInteger[]{i, other};
                return null; // не добуток рівно двох простих
            }
            i = i.add(ONE);
        }
        return null;
    }

    /**
     * Перевіряє RSA-підпис: рахує m' = s^e mod n і порівнює з заявленим m.
     * Чесно повертає вердикт (справжній / недійсний).
     */
    public CipherResult rsaVerify(String mStr, String sStr, String eStr, String nStr) {
        BigInteger m, s, e, n;
        try {
            m = new BigInteger(mStr.trim());
            s = new BigInteger(sStr.trim());
            e = new BigInteger(eStr.trim());
            n = new BigInteger(nStr.trim());
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні цілі числа m, s, e, n");
        }
        if (n.signum() <= 0) return CipherResult.error("n має бути додатним");

        List<String> steps = new ArrayList<>();
        steps.add("══ RSA — ПЕРЕВІРКА ПІДПИСУ ══");
        steps.add("Відкритий ключ: (e, n) = (" + e + ", " + n + ")");
        steps.add("Перевіряємо пару: (m, s) = (" + m + ", " + s + ")");
        steps.add("─".repeat(60));
        steps.add("КРОК 1 — обчислення m' = s^e mod n:");
        BigInteger mPrime = s.modPow(e, n);
        steps.add("  " + s + "^" + e + " mod " + n + " = " + mPrime);
        steps.add("─".repeat(60));
        steps.add("КРОК 2 — порівняння m' з m:");
        boolean valid = mPrime.equals(m);
        steps.add(valid
                ? "  " + mPrime + " = " + m + "  →  значення збігаються."
                : "  " + mPrime + " ≠ " + m + "  →  значення не збігаються.");
        steps.add(valid
                ? "✓ Підпис справжній."
                : "✗ Підпис недійсний.");

        String out = "m' = s^e mod n = " + mPrime
                + "\nОчікуване m = " + m
                + "\nВисновок: " + (valid ? "підпис справжній." : "підпис недійсний.");
        return CipherResult.success(out, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ЕЛЬ-ГАМАЛЬ — ПІДПИС
    // ════════════════════════════════════════════════════════════════

    /**
     * Знаходить відкритий ключ y = g^x mod p і формує підпис (a, b) для хешу m.
     * b = k^(-1) * (m - x*a) mod (p-1).
     */
    public CipherResult elGamalSign(String mStr, String pStr, String gStr,
                                    String xStr, String kStr) {
        BigInteger m, p, g, x, k;
        try {
            m = new BigInteger(mStr.trim());
            p = new BigInteger(pStr.trim());
            g = new BigInteger(gStr.trim());
            x = new BigInteger(xStr.trim());
            k = new BigInteger(kStr.trim());
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні цілі числа m, p, g, x, k");
        }
        if (!p.isProbablePrime(20))
            return CipherResult.error("p = " + p + " не є простим числом");

        BigInteger pm1 = p.subtract(ONE);
        if (k.gcd(pm1).compareTo(ONE) != 0)
            return CipherResult.error("k = " + k + " має бути взаємно простим з p−1 = " + pm1
                    + " (НСД = " + k.gcd(pm1) + ")");

        List<String> steps = new ArrayList<>();
        steps.add("══ ЕЛЬ-ГАМАЛЬ — ФОРМУВАННЯ ПІДПИСУ ══");
        steps.add("Спільні параметри: p = " + p + ", g = " + g);
        steps.add("Секретний ключ: x = " + x + ";  випадкове k = " + k);
        steps.add("Хеш повідомлення: m = " + m);
        steps.add("─".repeat(60));

        BigInteger y = g.modPow(x, p);
        steps.add("КРОК 1 — відкритий ключ y = g^x mod p:");
        steps.add("  " + g + "^" + x + " mod " + p + " = " + y);
        steps.add("─".repeat(60));

        BigInteger a = g.modPow(k, p);
        steps.add("КРОК 2 — перша частина a = g^k mod p:");
        steps.add("  " + g + "^" + k + " mod " + p + " = " + a);
        steps.add("─".repeat(60));

        BigInteger kInv = k.modInverse(pm1);
        steps.add("КРОК 3 — k^(−1) mod (p−1):");
        steps.add("  " + k + "^(−1) mod " + pm1 + " = " + kInv);
        steps.add("─".repeat(60));

        // b = kInv * (m - x*a) mod (p-1), з нормалізацією у [0, p-1)
        BigInteger inner = m.subtract(x.multiply(a)).mod(pm1);
        BigInteger b = kInv.multiply(inner).mod(pm1);
        steps.add("КРОК 4 — друга частина b = k^(−1)·(m − x·a) mod (p−1):");
        steps.add("  " + kInv + " · (" + m + " − " + x + "·" + a + ") mod " + pm1 + " = " + b);
        steps.add("─".repeat(60));
        steps.add("Підпис: (a, b) = (" + a + ", " + b + ")");
        steps.add("Відкритий ключ для перевірки: (y, g, p) = (" + y + ", " + g + ", " + p + ")");

        // у outputText кладемо все потрібне для перевірки
        String out = "Відкритий ключ y = " + y
                + "\nПідпис (a, b) = (" + a + ", " + b + ")";
        return CipherResult.success(out, steps);
    }

    /**
     * Перевіряє підпис Ель-Гамаля: y^a · a^b mod p =?= g^m mod p.
     */
    public CipherResult elGamalVerify(String mStr, String aStr, String bStr,
                                      String yStr, String pStr, String gStr) {
        BigInteger m, a, b, y, p, g;
        try {
            m = new BigInteger(mStr.trim());
            a = new BigInteger(aStr.trim());
            b = new BigInteger(bStr.trim());
            y = new BigInteger(yStr.trim());
            p = new BigInteger(pStr.trim());
            g = new BigInteger(gStr.trim());
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні цілі числа m, a, b, y, p, g");
        }
        if (!p.isProbablePrime(20))
            return CipherResult.error("p = " + p + " не є простим числом");

        List<String> steps = new ArrayList<>();
        steps.add("══ ЕЛЬ-ГАМАЛЬ — ПЕРЕВІРКА ПІДПИСУ ══");
        steps.add("Відкритий ключ: (y, g, p) = (" + y + ", " + g + ", " + p + ")");
        steps.add("Підпис: (a, b) = (" + a + ", " + b + ");  хеш m = " + m);
        steps.add("─".repeat(60));
        steps.add("КРОК 1 — ліва частина V1 = y^a · a^b mod p:");
        BigInteger left = y.modPow(a, p).multiply(a.modPow(b, p)).mod(p);
        steps.add("  " + y + "^" + a + " · " + a + "^" + b + " mod " + p + " = " + left);
        steps.add("─".repeat(60));
        steps.add("КРОК 2 — права частина V2 = g^m mod p:");
        BigInteger right = g.modPow(m, p);
        steps.add("  " + g + "^" + m + " mod " + p + " = " + right);
        steps.add("─".repeat(60));
        steps.add("КРОК 3 — порівняння V1 та V2:");
        boolean valid = left.equals(right);
        steps.add(valid
                ? "  " + left + " = " + right + "  →  частини збігаються."
                : "  " + left + " ≠ " + right + "  →  частини не збігаються.");
        steps.add(valid
                ? "✓ Підпис справжній."
                : "✗ Підпис недійсний.");

        String explanation = valid
                ? "Підпис справжній, тому що ліва та права частини перевірочного рівняння"
                + " Ель-Гамаля збігаються: V1 = V2 = " + left + "."
                : "Підпис недійсний, тому що ліва та права частини перевірочного рівняння"
                + " Ель-Гамаля не збігаються: V1 = " + left + ", V2 = " + right + ".";
        String out = "V1 = y^a·a^b mod p = " + left
                + "\nV2 = g^m mod p = " + right
                + "\n" + explanation;
        return CipherResult.success(out, steps);
    }
}
