// src/main/java/ua/edu/cryptolab/service/cipher/DoubleTranspositionCipherService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * ==========================================================
 * Double Transposition Cipher
 * ==========================================================
 * <p>
 * Algorithm:
 * 1. Text is written into table
 * 2. Columns are rearranged using first word-key
 * 3. Rows are rearranged using second word-key
 * 4. Encrypted text is read row by row
 */
@Service
public class DoubleTranspositionCipherService {

    /**
     * Encrypt text using double transposition cipher
     */
    public CipherResult encrypt(CipherRequest request) {

        String inputText = request.getInputText()
                .toUpperCase();

        String columnKey = request.getKey()
                .toUpperCase()
                .trim();

        String rowKey = request.getKey2()
                .toUpperCase()
                .trim();

        List<String> steps = new ArrayList<>();

        try {

            validateKey(columnKey);
            validateKey(rowKey);

            int[] columnOrder =
                    buildColumnOrder(columnKey);

            int[] rowOrder =
                    buildColumnOrder(rowKey);

            int columns = columnKey.length();
            int rows = rowKey.length();

            int tableSize = rows * columns;

            // ==================================================
            // KEYS
            // ==================================================

            steps.add("Ключ стовпців: " + columnKey);
            steps.add("Порядок стовпців: "
                    + buildReadingOrder(columnOrder));

            steps.add("");

            steps.add("Ключ рядків: " + rowKey);
            steps.add("Порядок рядків: "
                    + buildReadingOrder(rowOrder));

            steps.add("");

            steps.add("Розмір таблиці: "
                    + rows
                    + " x "
                    + columns);

            // ==================================================
            // PADDING
            // ==================================================

            String paddedText =
                    padText(inputText, tableSize);

            if (!inputText.equals(paddedText)) {

                steps.add("КРОК 1 — доповнюємо текст:");
                steps.add(paddedText);
            }

            // ==================================================
            // SOURCE TABLE
            // ==================================================

            char[][] sourceTable =
                    buildTable(
                            paddedText,
                            rows,
                            columns
                    );

            steps.add("КРОК 2 — початкова таблиця:");
            steps.addAll(buildTableSteps(sourceTable));

            // ==================================================
            // COLUMN TRANSPOSITION
            // ==================================================

            char[][] columnTable =
                    transposeColumns(
                            sourceTable,
                            columnOrder
                    );

            steps.add("КРОК 3 — перестановка стовпців:");
            steps.addAll(buildTableSteps(columnTable));

            // ==================================================
            // ROW TRANSPOSITION
            // ==================================================

            char[][] finalTable =
                    transposeRows(
                            columnTable,
                            rowOrder
                    );

            steps.add("КРОК 4 — перестановка рядків:");
            steps.addAll(buildTableSteps(finalTable));

            // ==================================================
            // RESULT
            // ==================================================

            steps.add("КРОК 5 — читаємо таблицю:");

            StringBuilder encryptedText =
                    new StringBuilder();

            for (int row = 0; row < rows; row++) {

                StringBuilder line =
                        new StringBuilder();

                for (int column = 0;
                     column < columns;
                     column++) {

                    char symbol =
                            finalTable[row][column];

                    encryptedText.append(symbol);

                    line.append(symbol);
                }

                steps.add(line.toString());
            }

            steps.add("Результат:");
            steps.add(encryptedText.toString());

            return CipherResult.success(
                    encryptedText.toString(),
                    steps
            );

        } catch (IllegalArgumentException e) {

            return CipherResult.error(
                    e.getMessage()
            );
        }
    }

    /**
     * Decrypt text using double transposition cipher
     */
    public CipherResult decrypt(CipherRequest request) {

        String encryptedText = request.getInputText()
                .toUpperCase();

        String columnKey = request.getKey()
                .toUpperCase()
                .trim();

        String rowKey = request.getKey2()
                .toUpperCase()
                .trim();

        List<String> steps = new ArrayList<>();

        try {

            validateKey(columnKey);
            validateKey(rowKey);

            int[] columnOrder =
                    buildColumnOrder(columnKey);

            int[] rowOrder =
                    buildColumnOrder(rowKey);

            int[] inverseColumns =
                    buildInversePermutation(columnOrder);

            int[] inverseRows =
                    buildInversePermutation(rowOrder);

            int columns = columnKey.length();
            int rows = rowKey.length();

            if (encryptedText.length() != rows * columns) {

                throw new IllegalArgumentException(
                        "Довжина тексту не відповідає розміру таблиці"
                );
            }

            // ==================================================
            // KEYS
            // ==================================================

            steps.add("Ключ стовпців: " + columnKey);
            steps.add("Порядок стовпців: "
                    + buildReadingOrder(columnOrder));

            steps.add("");

            steps.add("Ключ рядків: " + rowKey);
            steps.add("Порядок рядків: "
                    + buildReadingOrder(rowOrder));

            steps.add("");

            // ==================================================
            // ENCRYPTED TABLE
            // ==================================================

            char[][] encryptedTable =
                    buildTable(
                            encryptedText,
                            rows,
                            columns
                    );

            steps.add("КРОК 1 — зашифрована таблиця:");
            steps.addAll(buildTableSteps(encryptedTable));

            // ==================================================
            // RESTORE ROWS
            // ==================================================

            steps.add("КРОК 2 — відновлюємо рядки:");
            steps.add("Використовуємо зворотний порядок рядків");

            char[][] restoredRows =
                    transposeRows(
                            encryptedTable,
                            inverseRows
                    );

            steps.addAll(buildTableSteps(restoredRows));

            // ==================================================
            // RESTORE COLUMNS
            // ==================================================

            steps.add("КРОК 3 — відновлюємо стовпці:");
            steps.add("Використовуємо зворотний порядок стовпців");

            char[][] restoredTable =
                    transposeColumns(
                            restoredRows,
                            inverseColumns
                    );

            steps.addAll(buildTableSteps(restoredTable));

            // ==================================================
            // RESULT
            // ==================================================

            steps.add("КРОК 4 — читаємо таблицю:");
            steps.add("Читаємо рядок за рядком зліва направо");

            StringBuilder decryptedText =
                    new StringBuilder();

            for (int row = 0; row < rows; row++) {

                StringBuilder line =
                        new StringBuilder();

                for (int column = 0;
                     column < columns;
                     column++) {

                    char symbol =
                            restoredTable[row][column];

                    decryptedText.append(symbol);

                    line.append(symbol);
                }

                steps.add(line.toString());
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

            return CipherResult.error(
                    e.getMessage()
            );
        }
    }

    /**
     * Build table row by row
     */
    private char[][] buildTable(String text,
                                int rows,
                                int columns) {

        char[][] table =
                new char[rows][columns];

        int index = 0;

        for (int row = 0; row < rows; row++) {

            for (int column = 0;
                 column < columns;
                 column++) {

                table[row][column] =
                        text.charAt(index++);
            }
        }

        return table;
    }

    /**
     * Rearrange columns
     */
    private char[][] transposeColumns(char[][] source,
                                      int[] order) {

        int rows = source.length;
        int columns = source[0].length;

        char[][] result =
                new char[rows][columns];

        for (int row = 0; row < rows; row++) {

            for (int column = 0;
                 column < columns;
                 column++) {

                result[row][order[column]] =
                        source[row][column];
            }
        }

        return result;
    }

    /**
     * Rearrange rows
     */
    private char[][] transposeRows(char[][] source,
                                   int[] order) {

        int rows = source.length;

        char[][] result =
                new char[rows][source[0].length];

        for (int row = 0; row < rows; row++) {

            result[order[row]] =
                    source[row].clone();
        }

        return result;
    }

    /**
     * Build inverse permutation
     */
    private int[] buildInversePermutation(int[] permutation) {

        int[] inverse =
                new int[permutation.length];

        for (int i = 0; i < permutation.length; i++) {

            inverse[permutation[i]] = i;
        }

        return inverse;
    }

    /**
     * Build order from word key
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
     * Build readable order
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
                           int size) {

        StringBuilder padded =
                new StringBuilder(text);

        while (padded.length() < size) {

            padded.append("_");
        }

        return padded.toString();
    }

    /**
     * Convert table into readable steps
     */
    private List<String> buildTableSteps(char[][] table) {

        List<String> rows =
                new ArrayList<>();

        for (char[] row : table) {

            StringBuilder line =
                    new StringBuilder();

            for (char symbol : row) {

                line.append(symbol)
                        .append(" ");
            }

            rows.add(line.toString());
        }

        return rows;
    }

    /**
     * Helper class for sorting key characters
     */
    private record KeyCharacter(char symbol,
                                int index) {
    }
}