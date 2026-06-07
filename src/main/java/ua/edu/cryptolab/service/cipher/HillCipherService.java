package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.util.NumberTheoryUtil;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Hill Cipher — polygraphic substitution cipher.
 *
 * Variant 6 (from Lec2, lab2.pdf):
 *   - Ukrainian alphabet (33 chars: А=0 ... Я=32)
 *   - Block size m = 3 (3x3 matrix key)
 *   - Encrypt: C = K * P (mod 33)
 *   - Decrypt: P = K⁻¹ * C (mod 33)
 *   - Key matrix must be invertible mod 33
 *
 * Key format in request.key:
 *   "a00 a01 a02 a10 a11 a12 a20 a21 a22"
 *   9 space-separated integers (row-major)
 */
@Service("hillCipherService")
public class HillCipherService implements CipherService {

    private static final String UA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";
    private static final int MOD = 33;
    private static final int BLOCK = 3;

    private final Random random = new Random();

    @Override
    public String getName() { return "Шифр Хілла"; }

    @Override
    public String getDescription() {
        return "Матричний шифр. Блок із " + BLOCK + " символів множиться на матрицю " + BLOCK + "×" + BLOCK + " mod " + MOD + ".";
    }

    @Override
    public String validate(CipherRequest request) {
        if (request.getInputText() == null || request.getInputText().isBlank())
            return "Введіть текст";
        if (request.getKey() == null || request.getKey().isBlank())
            return "Введіть або згенеруйте ключову матрицю";
        try {
            parseMatrix(request.getKey().trim());
        } catch (Exception e) {
            return "Неправильний формат матриці: потрібно 9 цілих чисел через пробіл";
        }
        return null;
    }

    // ==================================================
    // ENCRYPT
    // ==================================================

    @Override
    public CipherResult encrypt(CipherRequest request) {
        String validErr = validate(request);
        if (validErr != null) return CipherResult.error(validErr);

        // Preserve positions of spaces and separators
        String rawUpper = request.getInputText().toUpperCase();
        // Filtered text (letters only)
        String input = prepareText(rawUpper);

        int[][] K = parseMatrix(request.getKey().trim());
        List<String> steps = new ArrayList<>();

        steps.add("КРОК 1 — кодуємо алфавіт: А=0, Б=1, ..., Я=32  (N = 33)");
        steps.add("Матриця ключа K:");
        steps.add(formatMatrix(K));
        steps.add("─".repeat(50));

        // Check invertibility
        int det = determinant3x3(K, MOD);
        steps.add("КРОК 2 — перевіряємо оборотність матриці:");
        steps.add("det(K) mod 33 = " + det);
        if (NumberTheoryUtil.modInverse(det, MOD) == -1) {
            return CipherResult.error(
                    "Матриця не є оборотною mod 33 (det=" + det + " не має оберненого).\n" +
                            "Натисніть 🎲 для генерації нової матриці."
            );
        }

        // Pad to multiple of BLOCK
        String padded = input;
        while (padded.length() % BLOCK != 0) padded += "Я";
        steps.add("КРОК 3 — доповнюємо текст до кратного " + BLOCK + ":");
        steps.add("Доповнений текст: " + padded);
        steps.add("КРОК 4 — шифруємо блоками по " + BLOCK + " символи:");
        steps.add("─".repeat(50));

        StringBuilder cipherLetters = new StringBuilder();

        for (int i = 0; i < padded.length(); i += BLOCK) {
            String block = padded.substring(i, i + BLOCK);
            int[] P = new int[BLOCK];
            for (int j = 0; j < BLOCK; j++) {
                int idx = UA.indexOf(block.charAt(j));
                P[j] = (idx >= 0) ? idx : 0;
            }

            steps.add("Блок: " + block + " → вектор " + vectorToString(P));

            int[] C = multiplyMatrixVector(K, P, MOD);

            StringBuilder blockStep = new StringBuilder();
            for (int r = 0; r < BLOCK; r++) {
                StringBuilder formula = new StringBuilder("(");
                for (int c = 0; c < BLOCK; c++) {
                    if (c > 0) formula.append(" + ");
                    formula.append(K[r][c]).append("×").append(P[c]);
                }
                formula.append(") mod ").append(MOD).append(" = ").append(C[r])
                        .append(" → ").append(UA.charAt(C[r]));
                steps.add(formula.toString());
                blockStep.append(UA.charAt(C[r]));
            }
            steps.add("Результат блоку: " + blockStep);
            steps.add("");
            cipherLetters.append(blockStep);
        }

        // Restore spaces to their original positions
        String result = restoreSpaces(rawUpper, cipherLetters.toString());

        steps.add("─".repeat(50));
        steps.add("КРОК 5 — відновлюємо пробіли та результат:");
        steps.add("Шифрограма: " + result);

        return CipherResult.success(result, steps);
    }

    // ==================================================
    // DECRYPT
    // ==================================================

    @Override
    public CipherResult decrypt(CipherRequest request) {
        String validErr = validate(request);
        if (validErr != null) return CipherResult.error(validErr);

        String input = prepareText(request.getInputText());
        int[][] K = parseMatrix(request.getKey().trim());
        List<String> steps = new ArrayList<>();

        steps.add("Матриця ключа K:");
        steps.add(formatMatrix(K));

        int det = determinant3x3(K, MOD);
        long detInv = NumberTheoryUtil.modInverse(det, MOD);
        if (detInv == -1) {
            return CipherResult.error(
                    "Матриця не є оборотною mod 33 (det=" + det + ")."
            );
        }

        int[][] Kinv = inverse3x3(K, MOD, detInv);
        steps.add("КРОК 1 — обчислюємо обернену матрицю:");
        steps.add("det(K) mod 33 = " + det + ",  det⁻¹ mod 33 = " + detInv);
        steps.add("Обернена матриця K⁻¹:");
        steps.add(formatMatrix(Kinv));
        steps.add("КРОК 2 — дешифруємо блоками по " + BLOCK + " символи:");
        steps.add("─".repeat(50));

        if (input.length() % BLOCK != 0) {
            return CipherResult.error(
                    "Довжина шифротексту (" + input.length() + ") не кратна розміру блоку " + BLOCK + "."
            );
        }

        StringBuilder result = new StringBuilder();

        for (int i = 0; i < input.length(); i += BLOCK) {
            String block = input.substring(i, i + BLOCK);
            int[] C = new int[BLOCK];
            for (int j = 0; j < BLOCK; j++) {
                int idx = UA.indexOf(block.charAt(j));
                C[j] = (idx >= 0) ? idx : 0;
            }

            steps.add("Блок: " + block + " → вектор " + vectorToString(C));

            int[] P = multiplyMatrixVector(Kinv, C, MOD);

            StringBuilder blockStep = new StringBuilder();
            for (int r = 0; r < BLOCK; r++) {
                StringBuilder formula = new StringBuilder("(");
                for (int c = 0; c < BLOCK; c++) {
                    if (c > 0) formula.append(" + ");
                    formula.append(Kinv[r][c]).append("×").append(C[c]);
                }
                formula.append(") mod ").append(MOD).append(" = ").append(P[r])
                        .append(" → ").append(UA.charAt(P[r]));
                steps.add(formula.toString());
                blockStep.append(UA.charAt(P[r]));
            }
            steps.add("Результат блоку: " + blockStep);
            steps.add("");
            result.append(blockStep);
        }

        steps.add("─".repeat(50));
        steps.add("КРОК 3 — видаляємо доповнення та відновлюємо пробіли:");
        String deciphered = result.toString().replaceAll("Я+$", "");
        // Restore spaces from the original ciphertext
        String rawCipher = request.getInputText().toUpperCase();
        String finalResult = restoreSpaces(rawCipher, deciphered);
        steps.add("Розшифрований текст: " + finalResult);

        return CipherResult.success(finalResult, steps);
    }

    // ==================================================
    // RANDOM KEY GENERATION
    // ==================================================

    /**
     * Generates a random invertible 3×3 matrix mod 33.
     * Returns 9 space-separated integers (row-major).
     */
    public String generateKey() {
        int[][] matrix;
        int attempts = 0;
        do {
            matrix = new int[BLOCK][BLOCK];
            for (int i = 0; i < BLOCK; i++)
                for (int j = 0; j < BLOCK; j++)
                    matrix[i][j] = random.nextInt(MOD);
            attempts++;
        } while (NumberTheoryUtil.modInverse(determinant3x3(matrix, MOD), MOD) == -1
                && attempts < 1000);

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < BLOCK; i++) {
            for (int j = 0; j < BLOCK; j++) {
                if (i > 0 || j > 0) sb.append(' ');
                sb.append(matrix[i][j]);
            }
        }
        return sb.toString();
    }

    /**
     * Returns the matrix nicely formatted for display (3 rows).
     */
    public String formatKeyForDisplay(String key) {
        int[][] m = parseMatrix(key.trim());
        return formatMatrix(m);
    }

    // ==================================================
    // PRIVATE HELPERS
    // ==================================================

    private String prepareText(String raw) {
        return raw.toUpperCase()
                .chars()
                .filter(c -> UA.indexOf(c) >= 0)
                .collect(StringBuilder::new,
                        StringBuilder::appendCodePoint,
                        StringBuilder::append)
                .toString();
    }

    private int[][] parseMatrix(String key) {
        String[] parts = key.trim().split("[,\\s]+");
        if (parts.length != BLOCK * BLOCK)
            throw new IllegalArgumentException("Потрібно " + (BLOCK*BLOCK) + " чисел");
        int[][] m = new int[BLOCK][BLOCK];
        int k = 0;
        for (int i = 0; i < BLOCK; i++)
            for (int j = 0; j < BLOCK; j++)
                m[i][j] = Integer.parseInt(parts[k++]);
        return m;
    }

    private int[] multiplyMatrixVector(int[][] M, int[] v, int mod) {
        int[] result = new int[BLOCK];
        for (int i = 0; i < BLOCK; i++) {
            long sum = 0;
            for (int j = 0; j < BLOCK; j++) sum += (long) M[i][j] * v[j];
            result[i] = (int) ((sum % mod + mod) % mod);
        }
        return result;
    }

    // 3x3 determinant mod m (cofactor expansion)
    private int determinant3x3(int[][] m, int mod) {
        long det = 0;
        for (int j = 0; j < 3; j++) {
            long minor = (long) m[1][(j+1)%3] * m[2][(j+2)%3]
                    - (long) m[1][(j+2)%3] * m[2][(j+1)%3];
            det += (long) m[0][j] * minor;
        }
        return (int) (((det % mod) + mod) % mod);
    }

    // 3x3 inverse mod m via adjugate
    private int[][] inverse3x3(int[][] m, int mod, long detInv) {
        int[][] adj = new int[3][3];
        for (int i = 0; i < 3; i++) {
            for (int j = 0; j < 3; j++) {
                // cofactor (j,i) — transposed
                int r1 = (i+1)%3, r2 = (i+2)%3;
                int c1 = (j+1)%3, c2 = (j+2)%3;
                long cof = (long) m[r1][c1] * m[r2][c2] - (long) m[r1][c2] * m[r2][c1];
                adj[j][i] = (int) (((cof % mod) + mod) % mod);
            }
        }
        int[][] inv = new int[3][3];
        for (int i = 0; i < 3; i++)
            for (int j = 0; j < 3; j++)
                inv[i][j] = (int) ((adj[i][j] * detInv) % mod);
        return inv;
    }

    private String formatMatrix(int[][] m) {
        StringBuilder sb = new StringBuilder();
        for (int[] row : m) {
            sb.append("[ ");
            for (int v : row) sb.append(String.format("%3d ", v));
            sb.append("]\n");
        }
        return sb.toString().stripTrailing();
    }

    private String vectorToString(int[] v) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < v.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append(v[i]);
        }
        return sb.append("]").toString();
    }

    /**
     * Inserts spaces back into the encrypted/decrypted text,
     * preserving the structure of the original text
     * (spaces remain in their original relative positions).
     */
    private String restoreSpaces(String original, String cipherLetters) {
        StringBuilder result = new StringBuilder();
        int letterIdx = 0;
        // Collect positions of non-letter characters from the original text
        // and track after which letter they appear
        List<int[]> spacesAfter = new ArrayList<>(); // [afterLetterN, char]
        int letCount = 0;
        for (int i = 0; i < original.length(); i++) {
            char c = original.charAt(i);
            if (UA.indexOf(Character.toUpperCase(c)) >= 0) {
                letCount++;
            } else {
                spacesAfter.add(new int[]{letCount, (int) c});
            }
        }
        // Insert encrypted letters and restore spaces at their original positions
        int spacePtr = 0;
        for (int i = 0; i < cipherLetters.length(); i++) {
            // First, insert all spaces that should appear before the current encrypted letter
            while (spacePtr < spacesAfter.size()
                    && spacesAfter.get(spacePtr)[0] == i) {
                result.append((char) spacesAfter.get(spacePtr)[1]);
                spacePtr++;
            }
            result.append(cipherLetters.charAt(i));
        }
        // Append any remaining spaces after all letters
        while (spacePtr < spacesAfter.size()) {
            result.append((char) spacesAfter.get(spacePtr)[1]);
            spacePtr++;
        }
        return result.toString();
    }
}
