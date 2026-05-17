package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.ArrayList;
import java.util.List;

/**
 * ==========================================================
 * Block Transposition Cipher
 * ==========================================================
 *
 * Algorithm:
 * 1. Split text into blocks of equal size
 * 2. Rearrange symbols inside each block
 *    using permutation key
 * 3. Combine encrypted blocks into final cipher text
 */
@Service("blockTranspositionCipherService")
public class BlockTranspositionCipherService {

    /**
     * Encrypt text using block transposition cipher
     */
    public CipherResult encrypt(CipherRequest request) {

        String inputText = request.getInputText()
                .toUpperCase()
                .trim();

        String keyString = request.getKey().trim();

        List<String> steps = new ArrayList<>();

        try {

            int[] permutation = parsePermutationKey(keyString);

            validatePermutation(permutation);

            int blockSize = permutation.length;

            // ==================================================
            // KEY ANALYSIS
            // ==================================================

            steps.add("Ключ перестановки: " + keyString);

            steps.add("КРОК 1 — аналізуємо ключ:");

            steps.add("Кожне число показує,");
            steps.add("на яку позицію переміщується символ.");

            steps.add("Приклад:");

            for (int i = 0; i < permutation.length; i++) {

                steps.add((i + 1)
                        + " -> "
                        + (permutation[i] + 1));
            }

            steps.add("Розмір блоку: " + blockSize);

            // ==================================================
            // PADDING
            // ==================================================

            String paddedText = padText(inputText, blockSize);

            if (!inputText.equals(paddedText)) {

                steps.add("КРОК 2 — доповнюємо текст:");

                steps.add("Початковий текст:");
                steps.add(inputText);

                steps.add("Текст після доповнення:");
                steps.add(paddedText);
            }

            // ==================================================
            // ENCRYPTION
            // ==================================================

            steps.add("КРОК 3 — шифруємо блоки:");

            StringBuilder encryptedText = new StringBuilder();

            // Process text block by block
            for (int i = 0; i < paddedText.length(); i += blockSize) {

                String block =
                        paddedText.substring(i, i + blockSize);

                steps.add("Блок: " + block);

                StringBuilder mapping =
                        new StringBuilder();

                for (int j = 0; j < permutation.length; j++) {

                    mapping.append(block.charAt(j))
                            .append(":")
                            .append(j + 1)
                            .append("→")
                            .append(permutation[j] + 1)
                            .append("  ");
                }

                steps.add(mapping.toString());

                String encryptedBlock =
                        encryptBlock(block, permutation);

                encryptedText.append(encryptedBlock);

                steps.add("Результат блоку: "
                        + encryptedBlock);
            }

            steps.add("Результат:");
            steps.add(encryptedText.toString());

            return CipherResult.success(
                    encryptedText.toString(),
                    steps
            );

        } catch (IllegalArgumentException e) {

            return CipherResult.error(e.getMessage());
        }
    }

    /**
     * Decrypt text using block transposition cipher
     */
    public CipherResult decrypt(CipherRequest request) {

        String encryptedText = request.getInputText()
                .toUpperCase();

        String keyString = request.getKey().trim();

        List<String> steps = new ArrayList<>();

        try {

            int[] permutation = parsePermutationKey(keyString);

            validatePermutation(permutation);

            int[] inversePermutation =
                    buildInversePermutation(permutation);

            int blockSize = permutation.length;

            // ==================================================
            // KEY ANALYSIS
            // ==================================================

            steps.add("Ключ перестановки: " + keyString);

            steps.add("КРОК 1 — будуємо зворотну перестановку:");

            for (int i = 0; i < inversePermutation.length; i++) {

                steps.add((i + 1)
                        + " -> "
                        + (inversePermutation[i] + 1));
            }

            // ==================================================
            // DECRYPTION
            // ==================================================

            steps.add("КРОК 2 — дешифруємо блоки:");

            StringBuilder decryptedText = new StringBuilder();

            // Process encrypted text block by block
            for (int i = 0; i < encryptedText.length(); i += blockSize) {

                String block =
                        encryptedText.substring(i, i + blockSize);

                steps.add("Блок: " + block);

                String decryptedBlock =
                        decryptBlock(block, inversePermutation);

                decryptedText.append(decryptedBlock);

                steps.add("Результат блоку: "
                        + decryptedBlock);
            }

            // ==================================================
            // CLEAN RESULT
            // ==================================================

            String cleanResult =
                    decryptedText.toString().replace("_", "");

            steps.add("КРОК 3 — видаляємо символи доповнення:");
            steps.add(cleanResult);

            return CipherResult.success(
                    cleanResult,
                    steps
            );

        } catch (IllegalArgumentException e) {

            return CipherResult.error(e.getMessage());
        }
    }

    /**
     * Encrypt single block
     */
    private String encryptBlock(String block,
                                int[] permutation) {

        char[] source = block.toCharArray();

        char[] encrypted = new char[source.length];

        // Main permutation logic:
        // encrypted[newPosition] = source[oldPosition]
        for (int i = 0; i < source.length; i++) {

            encrypted[permutation[i]] = source[i];
        }

        return new String(encrypted);
    }

    /**
     * Decrypt single block
     */
    private String decryptBlock(String block,
                                int[] inversePermutation) {

        char[] encrypted = block.toCharArray();

        char[] decrypted = new char[encrypted.length];

        // Restore original positions
        for (int i = 0; i < encrypted.length; i++) {

            decrypted[inversePermutation[i]] = encrypted[i];
        }

        return new String(decrypted);
    }

    /**
     * Build inverse permutation for decryption
     */
    private int[] buildInversePermutation(int[] permutation) {

        int[] inverse = new int[permutation.length];

        for (int i = 0; i < permutation.length; i++) {

            inverse[permutation[i]] = i;
        }

        return inverse;
    }

    /**
     * Convert key string into permutation array
     *
     * Example:
     * "3 5 1 4 2"
     * ->
     * [2,4,0,3,1]
     */
    private int[] parsePermutationKey(String keyString) {

        String[] parts = keyString.split("[,\\s]+");

        int[] permutation = new int[parts.length];

        for (int i = 0; i < parts.length; i++) {

            // Convert to zero-based indexes
            permutation[i] =
                    Integer.parseInt(parts[i]) - 1;
        }

        return permutation;
    }

    /**
     * Validate permutation correctness
     */
    private void validatePermutation(int[] permutation) {

        boolean[] used =
                new boolean[permutation.length];

        for (int value : permutation) {

            // Value must be within valid range
            if (value < 0 || value >= permutation.length) {

                throw new IllegalArgumentException(
                        "Ключ перестановки містить некоректні значення"
                );
            }

            // Duplicate values are not allowed
            if (used[value]) {

                throw new IllegalArgumentException(
                        "Ключ перестановки містить повторювані значення"
                );
            }

            used[value] = true;
        }
    }

    /**
     * Add padding symbols
     * until text length becomes divisible by block size
     */
    private String padText(String text,
                           int blockSize) {

        StringBuilder paddedText =
                new StringBuilder(text);

        while (paddedText.length() % blockSize != 0) {

            paddedText.append("_");
        }

        return paddedText.toString();
    }
}