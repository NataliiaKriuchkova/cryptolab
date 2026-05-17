// src/main/java/ua/edu/cryptolab/service/asymmetric/RsaService.java
package ua.edu.cryptolab.service.asymmetric;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/**
 * RSA asymmetric encryption — Lab 7.
 *
 * Manual implementation without java.security or javax.crypto.
 * Uses BigInteger only for modular exponentiation arithmetic.
 *
 * Key format in request:
 *   key  = "p,q,e" for encryption (public key generation)
 *   key  = "n,d"   for decryption (private key)
 *   input = space-separated numeric message blocks
 *
 * From Lec3: RSA algorithm:
 *   1. Choose primes p, q → N = p*q
 *   2. φ(N) = (p-1)*(q-1)
 *   3. Choose e: gcd(e, φ(N)) = 1
 *   4. Find d: e*d ≡ 1 (mod φ(N))
 *   5. Encrypt: C = M^e mod N
 *   6. Decrypt: M = C^d mod N
 */
@Service
public class RsaService {

    /**
     * Generate RSA key pair from primes p, q and public exponent e.
     * Returns key info as CipherResult with steps.
     */
    public CipherResult generateKeys(String p, String q, String e) {
        List<String> steps = new ArrayList<>();
        try {
            BigInteger P = new BigInteger(p.trim());
            BigInteger Q = new BigInteger(q.trim());
            BigInteger E = new BigInteger(e.trim());

            // Step 1: Compute N
            BigInteger N = P.multiply(Q);
            steps.add("Крок 1: N = p × q = " + P + " × " + Q + " = " + N);

            // Step 2: Euler's totient
            BigInteger phi = P.subtract(BigInteger.ONE).multiply(Q.subtract(BigInteger.ONE));
            steps.add("Крок 2: φ(N) = (p-1)(q-1) = " + P.subtract(BigInteger.ONE) +
                    " × " + Q.subtract(BigInteger.ONE) + " = " + phi);

            // Validate e
            if (!P.isProbablePrime(10)) steps.add("⚠ Увага: p=" + P + " не є простим числом");
            if (!Q.isProbablePrime(10)) steps.add("⚠ Увага: q=" + Q + " не є простим числом");

            BigInteger gcd = E.gcd(phi);
            steps.add("Крок 3: НСД(e, φ(N)) = НСД(" + E + ", " + phi + ") = " + gcd);
            if (!gcd.equals(BigInteger.ONE)) {
                return CipherResult.error("e=" + E + " не взаємно просте з φ(N)=" + phi +
                        ". НСД = " + gcd + ". Оберіть інше e.");
            }

            // Step 4: Find d = e^(-1) mod φ(N)
            BigInteger D = E.modInverse(phi);
            steps.add("Крок 4: d = e⁻¹ mod φ(N) = " + E + "⁻¹ mod " + phi + " = " + D);
            steps.add("Перевірка: e × d mod φ(N) = " + E.multiply(D).mod(phi));

            steps.add("─".repeat(50));
            steps.add("Відкритий ключ  (e, N) = (" + E + ", " + N + ")");
            steps.add("Приватний ключ  (d, N) = (" + D + ", " + N + ")");

            String result = "Відкритий ключ: e=" + E + ", N=" + N + "\n" +
                    "Приватний ключ: d=" + D + ", N=" + N;

            return CipherResult.success(result, steps);
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні цілі числа для p, q, e");
        } catch (ArithmeticException ex) {
            return CipherResult.error("Помилка обчислень: " + ex.getMessage());
        }
    }

    /**
     * Encrypt a numeric message M using public key (e, N).
     * C = M^e mod N
     */
    public CipherResult encrypt(String message, String eStr, String nStr) {
        List<String> steps = new ArrayList<>();
        try {
            BigInteger M = new BigInteger(message.trim());
            BigInteger E = new BigInteger(eStr.trim());
            BigInteger N = new BigInteger(nStr.trim());

            steps.add("Шифрування RSA: C = M^e mod N");
            steps.add("M (повідомлення) = " + M);
            steps.add("e (відкрита експонента) = " + E);
            steps.add("N (модуль) = " + N);

            if (M.compareTo(N) >= 0) {
                return CipherResult.error("Повідомлення M=" + M + " має бути < N=" + N);
            }

            BigInteger C = M.modPow(E, N);
            steps.add("─".repeat(50));
            steps.add("C = " + M + "^" + E + " mod " + N + " = " + C);

            return CipherResult.success(C.toString(), steps);
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні числа");
        }
    }

    /**
     * Decrypt ciphertext C using private key (d, N).
     * M = C^d mod N
     */
    public CipherResult decrypt(String ciphertext, String dStr, String nStr) {
        List<String> steps = new ArrayList<>();
        try {
            BigInteger C = new BigInteger(ciphertext.trim());
            BigInteger D = new BigInteger(dStr.trim());
            BigInteger N = new BigInteger(nStr.trim());

            steps.add("Дешифрування RSA: M = C^d mod N");
            steps.add("C (шифротекст) = " + C);
            steps.add("d (приватна експонента) = " + D);
            steps.add("N (модуль) = " + N);

            BigInteger M = C.modPow(D, N);
            steps.add("─".repeat(50));
            steps.add("M = " + C + "^" + D + " mod " + N + " = " + M);

            return CipherResult.success(M.toString(), steps);
        } catch (NumberFormatException ex) {
            return CipherResult.error("Введіть коректні числа");
        }
    }
}
