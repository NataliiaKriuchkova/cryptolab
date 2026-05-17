// src/main/java/ua/edu/cryptolab/service/cipher/VerticalTranspositionCipherService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * ==========================================================
 * Vertical Transposition Cipher
 * ==========================================================
 *
 * Algorithm:
 * 1. Text is written row by row into table
 * 2. Number of columns = key length
 * 3. Column order is built from key letters
 * 4. Cipher text is read column by column
 */
@Service
public class VerticalTranspositionCipherService {

    /**
     * Encrypt text using vertical transposition cipher
     */
    public CipherResult encrypt(CipherRequest request) {

        String inputText = request.getInputText()
                .toUpperCase();

        String key = request.getKey()
                .toUpperCase()
                .trim();

        List<String> steps = new ArrayList<>();

        try {

            validateKey(key);

            int[] columnOrder = buildColumnOrder(key);

            int columns = key.length();

            String paddedText =
                    padText(inputText, columns);

            int rows =
                    paddedText.length() / columns;

            char[][] table =
                    buildEncryptionTable(
                            paddedText,
                            rows,
                            columns
                    );

            // ==================================================
            // KEY ANALYSIS
            // ==================================================

            steps.add("Ключ: " + key);

            steps.add("Індекси стовпців:");

            StringBuilder indexes =
                    new StringBuilder();

            for (int i = 1; i <= key.length(); i++) {

                indexes.append(i)
                        .append(" ");
            }

            steps.add(indexes.toString().trim());

            steps.add("КРОК 1 — сортуємо літери:");

            List<Character> sortedCharacters =
                    key.chars()
                            .mapToObj(c -> (char) c)
                            .sorted()
                            .toList();

            StringBuilder sorted =
                    new StringBuilder();

            for (char character : sortedCharacters) {

                sorted.append(character)
                        .append(" ");
            }

            steps.add(sorted.toString().trim());

            steps.add("КРОК 2 — формуємо порядок читання:");

            for (int order = 0;
                 order < columnOrder.length;
                 order++) {

                int column =
                        findColumnByOrder(columnOrder, order);

                char character =
                        key.charAt(column);

                steps.add(character
                        + " -> стовпець "
                        + (column + 1));
            }

            steps.add("Порядок читання стовпців: "
                    + buildReadingOrder(columnOrder));

            // ==================================================
            // TABLE
            // ==================================================

            steps.add("КРОК 3 — записуємо текст у таблицю:");

            steps.addAll(buildTableSteps(table));

            // ==================================================
            // ENCRYPTION
            // ==================================================

            steps.add("КРОК 4 — читаємо стовпці у заданому порядку:");

            StringBuilder encryptedText =
                    new StringBuilder();

            for (int order = 0; order < columns; order++) {

                int columnIndex =
                        findColumnByOrder(columnOrder, order);

                StringBuilder columnText =
                        new StringBuilder();

                for (int row = 0; row < rows; row++) {

                    char symbol =
                            table[row][columnIndex];

                    encryptedText.append(symbol);
                    columnText.append(symbol);
                }

                steps.add("Стовпець "
                        + (columnIndex + 1)
                        + " -> "
                        + columnText);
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
     * Decrypt text using vertical transposition cipher
     */
    public CipherResult decrypt(CipherRequest request) {

        String encryptedText = request.getInputText()
                .toUpperCase();

        String key = request.getKey()
                .toUpperCase()
                .trim();

        List<String> steps = new ArrayList<>();

        try {

            validateKey(key);

            int[] columnOrder = buildColumnOrder(key);

            int columns = key.length();

            if (encryptedText.length() % columns != 0) {

                throw new IllegalArgumentException(
                        "Довжина тексту не відповідає ключу"
                );
            }

            int rows =
                    encryptedText.length() / columns;

            char[][] table =
                    new char[rows][columns];

            int index = 0;

            // ==================================================
            // KEY ANALYSIS
            // ==================================================

            steps.add("Ключ: " + key);

            steps.add("Порядок читання стовпців: "
                    + buildReadingOrder(columnOrder));

            // ==================================================
            // COLUMN RESTORATION
            // ==================================================

            steps.add("КРОК 1 — заповнюємо стовпці:");

            for (int order = 0; order < columns; order++) {

                int columnIndex =
                        findColumnByOrder(columnOrder, order);

                StringBuilder columnText =
                        new StringBuilder();

                for (int row = 0; row < rows; row++) {

                    char symbol =
                            encryptedText.charAt(index++);

                    table[row][columnIndex] =
                            symbol;

                    columnText.append(symbol);
                }

                steps.add("Стовпець "
                        + (columnIndex + 1)
                        + " <- "
                        + columnText);
            }

            // ==================================================
            // RESTORED TABLE
            // ==================================================

            steps.add("КРОК 2 — відновлюємо таблицю:");

            steps.addAll(buildTableSteps(table));

            // ==================================================
            // READ TABLE
            // ==================================================

            steps.add("КРОК 3 — читаємо таблицю по рядках:");

            StringBuilder decryptedText =
                    new StringBuilder();

            for (int row = 0; row < rows; row++) {

                StringBuilder rowText =
                        new StringBuilder();

                for (int column = 0; column < columns; column++) {

                    char symbol =
                            table[row][column];

                    decryptedText.append(symbol);

                    rowText.append(symbol);
                }

                steps.add(rowText.toString());
            }

            String cleanResult =
                    decryptedText.toString()
                            .replace("_", "");

            steps.add("Результат:");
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
     * Build encryption table row by row
     */
    private char[][] buildEncryptionTable(String text,
                                          int rows,
                                          int columns) {

        char[][] table =
                new char[rows][columns];

        int index = 0;

        for (int row = 0; row < rows; row++) {

            for (int column = 0; column < columns; column++) {

                table[row][column] =
                        text.charAt(index++);
            }
        }

        return table;
    }

    /**
     * Build column order from key
     *
     * Example:
     * ДЯДИНА
     *
     * Result:
     * [1,5,2,3,4,0]
     */
    private int[] buildColumnOrder(String key) {

        List<KeyCharacter> characters =
                new ArrayList<>();

        for (int i = 0; i < key.length(); i++) {

            characters.add(
                    new KeyCharacter(
                            key.charAt(i),
                            i
                    )
            );
        }

        characters.sort(
                Comparator.comparing(KeyCharacter::symbol)
                        .thenComparing(KeyCharacter::index)
        );

        int[] order =
                new int[key.length()];

        for (int i = 0; i < characters.size(); i++) {

            order[characters.get(i).index()] = i;
        }

        return order;
    }

    /**
     * Build readable column reading order
     *
     * Example:
     * 6 1 3 4 5 2
     */
    private String buildReadingOrder(int[] order) {

        StringBuilder builder =
                new StringBuilder();

        for (int currentOrder = 0;
             currentOrder < order.length;
             currentOrder++) {

            int column =
                    findColumnByOrder(order, currentOrder);

            builder.append(column + 1)
                    .append(" ");
        }

        return builder.toString().trim();
    }

    /**
     * Find column index by order number
     */
    private int findColumnByOrder(int[] order,
                                  int targetOrder) {

        for (int i = 0; i < order.length; i++) {

            if (order[i] == targetOrder) {
                return i;
            }
        }

        throw new IllegalArgumentException(
                "Помилка побудови ключа"
        );
    }

    /**
     * Validate key
     */
    private void validateKey(String key) {

        if (key.isBlank()) {

            throw new IllegalArgumentException(
                    "Ключ не може бути порожнім"
            );
        }

        if (key.length() < 2) {

            throw new IllegalArgumentException(
                    "Ключ повинен містити мінімум 2 символи"
            );
        }
    }

    /**
     * Add padding symbols
     */
    private String padText(String text,
                           int columns) {

        StringBuilder padded =
                new StringBuilder(text);

        while (padded.length() % columns != 0) {

            padded.append("_");
        }

        return padded.toString();
    }

    /**
     * Convert table into readable steps
     */
    private List<String> buildTableSteps(char[][] table) {

        List<String> tableRows =
                new ArrayList<>();

        for (char[] row : table) {

            StringBuilder line =
                    new StringBuilder();

            for (char symbol : row) {

                line.append(symbol)
                        .append(" ");
            }

            tableRows.add(line.toString());
        }

        return tableRows;
    }

    /**
     * Helper class for sorting key characters
     */
    private record KeyCharacter(char symbol,
                                int index) {
    }
}