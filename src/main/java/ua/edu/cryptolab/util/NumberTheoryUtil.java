// src/main/java/ua/edu/cryptolab/util/NumberTheoryUtil.java
package ua.edu.cryptolab.util;

/**
 * Number-theoretic utilities used across cipher implementations.
 * Pure Java, no external dependencies.
 */
public final class NumberTheoryUtil {

    private NumberTheoryUtil() {}

    /** Extended Euclidean algorithm. Returns [gcd, x, y] such that ax + by = gcd */
    public static long[] extendedGcd(long a, long b) {
        if (b == 0) return new long[]{a, 1, 0};
        long[] res = extendedGcd(b, a % b);
        return new long[]{res[0], res[2], res[1] - (a / b) * res[2]};
    }

    /** Modular multiplicative inverse of a mod m. Returns -1 if not exists. */
    public static long modInverse(long a, long m) {
        long[] res = extendedGcd(a % m, m);
        if (res[0] != 1) return -1; // No inverse
        return ((res[1] % m) + m) % m;
    }

    /** Fast modular exponentiation: base^exp mod mod */
    public static long modPow(long base, long exp, long mod) {
        long result = 1;
        base %= mod;
        while (exp > 0) {
            if ((exp & 1) == 1) result = result * base % mod;
            exp >>= 1;
            base = base * base % mod;
        }
        return result;
    }

    /** Miller-Rabin primality test */
    public static boolean isPrime(long n) {
        if (n < 2) return false;
        if (n == 2 || n == 3) return true;
        if (n % 2 == 0) return false;

        long d = n - 1;
        int r = 0;
        while (d % 2 == 0) { d /= 2; r++; }

        // Deterministic witnesses for n < 3,215,031,751
        for (long a : new long[]{2, 3, 5, 7}) {
            if (a >= n) continue;
            long x = modPow(a, d, n);
            if (x == 1 || x == n - 1) continue;
            boolean composite = true;
            for (int i = 0; i < r - 1; i++) {
                x = modPow(x, 2, n);
                if (x == n - 1) { composite = false; break; }
            }
            if (composite) return false;
        }
        return true;
    }

    /** Greatest common divisor */
    public static long gcd(long a, long b) {
        return b == 0 ? a : gcd(b, a % b);
    }
}
