// src/main/java/ua/edu/cryptolab/service/cipher/EquivalentPermutationCipherService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

@Service
public class EquivalentPermutationCipherService {

    /**
     * ==========================================================
     * Equivalent Permutation Cipher (ЕП)
     * ==========================================================
     *
     * 1. Build double transposition
     * 2. Get result after PП
     * 3. Build equivalent permutation key
     * 4. Apply simple permutation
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

            steps.add("");

            steps.add("КРОК 1 — доповнюємо текст:");

            steps.add(paddedText);

            // ==================================================
            // SOURCE TABLE
            // ==================================================

            char[][] sourceTable =
                    buildTable(
                            paddedText,
                            rows,
                            columns
                    );

            steps.add("");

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

            steps.add("");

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

            steps.add("");

            steps.add("КРОК 4 — перестановка рядків:");

            steps.addAll(buildTableSteps(finalTable));

            // ==================================================
            // RESULT AFTER DOUBLE TRANSPOSITION
            // ==================================================

            steps.add("");

            steps.add("КРОК 5 — читаємо таблицю:");

            StringBuilder ppResult =
                    new StringBuilder();

            for (int row = 0; row < rows; row++) {

                StringBuilder line =
                        new StringBuilder();

                for (int column = 0;
                     column < columns;
                     column++) {

                    char symbol =
                            finalTable[row][column];

                    ppResult.append(symbol);

                    line.append(symbol);
                }

                steps.add(line.toString());
            }

            steps.add("");

            steps.add("Результат подвійної перестановки:");

            steps.add(ppResult.toString());

            // ==================================================
            // BUILD EQUIVALENT KEY
            // ==================================================

            steps.add("");

            steps.add("КРОК 6 — будуємо еквівалентний ключ простої перестановки");

            steps.add("");

            steps.add("Початковий текст:");

            steps.add(buildIndexedText(paddedText));

            steps.add("");

            steps.add("Текст після подвійної перестановки:");

            steps.add(buildIndexedText(ppResult.toString()));

            List<Integer> equivalentKey =
                    buildEquivalentPermutationKey(
                            paddedText,
                            ppResult.toString(),
                            steps
                    );

            steps.add("");

            steps.add("Отриманий еквівалентний ключ:");

            steps.add(buildKeyString(equivalentKey));

            // ==================================================
            // APPLY SIMPLE PERMUTATION
            // ==================================================

            steps.add("");

            steps.add("КРОК 7 — застосовуємо просту перестановку");

            String finalResult =
                    applyEquivalentPermutation(
                            paddedText,
                            equivalentKey,
                            steps
                    );

            steps.add("");

            steps.add("КРОК 8 — фінальний результат:");

            steps.add(finalResult);

            return CipherResult.success(
                    finalResult,
                    steps
            );

        } catch (IllegalArgumentException e) {

            return CipherResult.error(
                    e.getMessage()
            );
        }
    }

    public CipherResult decrypt(CipherRequest request) {

        String encryptedText = request.getInputText()
                .toUpperCase();

        String columnKey = request.getKey()
                .toUpperCase()
                .trim();

        String rowKey = request.getKey2()
                .toUpperCase()
                .trim();

        List<String> steps =
                new ArrayList<>();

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
            // BUILD REFERENCE TEXT
            // ==================================================

            steps.add("");

            steps.add("КРОК 1 — будуємо еталонну подвійно переставлену таблицю");

            String referenceText =
                    padText(
                            buildReferenceText(tableSize),
                            tableSize
                    );

            steps.add("");

            steps.add("Еталонний текст:");

            steps.add(referenceText);

            // ==================================================
            // BUILD SOURCE TABLE
            // ==================================================

            char[][] sourceTable =
                    buildTable(
                            referenceText,
                            rows,
                            columns
                    );

            steps.add("");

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

            steps.add("");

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

            steps.add("");

            steps.add("КРОК 4 — перестановка рядків:");

            steps.addAll(buildTableSteps(finalTable));

            // ==================================================
            // READ PP RESULT
            // ==================================================

            StringBuilder ppResult =
                    new StringBuilder();

            for (int row = 0; row < rows; row++) {

                for (int column = 0;
                     column < columns;
                     column++) {

                    ppResult.append(
                            finalTable[row][column]
                    );
                }
            }

            steps.add("");

            steps.add("КРОК 5 — результат подвійної перестановки:");

            steps.add(ppResult.toString());

            // ==================================================
            // BUILD EQUIVALENT KEY
            // ==================================================

            steps.add("");

            steps.add("КРОК 6 — будуємо еквівалентний ключ");

            List<Integer> equivalentKey =
                    buildEquivalentPermutationKey(
                            referenceText,
                            ppResult.toString(),
                            steps
                    );

            steps.add("");

            steps.add("Еквівалентний ключ:");

            steps.add(buildKeyString(equivalentKey));

            // ==================================================
            // DECRYPT
            // ==================================================

            steps.add("");

            steps.add("КРОК 7 — відновлюємо початковий текст");

            char[] restored =
                    new char[encryptedText.length()];

            for (int i = 0;
                 i < equivalentKey.size();
                 i++) {

                int originalPosition =
                        equivalentKey.get(i) - 1;

                char symbol =
                        encryptedText.charAt(i);

                restored[originalPosition] =
                        symbol;

                steps.add(
                        "Символ "
                                + symbol
                                + " повертаємо на позицію "
                                + (originalPosition + 1)
                );
            }

            String result =
                    new String(restored)
                            .replace("_", "");

            steps.add("");

            steps.add("КРОК 8 — результат дешифрування:");

            steps.add(result);

            return CipherResult.success(
                    result,
                    steps
            );

        } catch (IllegalArgumentException e) {

            return CipherResult.error(
                    e.getMessage()
            );
        }
    }

    private String buildReferenceText(int size) {

        String alphabet =
                "АБВГДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";

        StringBuilder builder =
                new StringBuilder();

        int index = 0;

        while (builder.length() < size) {

            builder.append(
                    alphabet.charAt(
                            index % alphabet.length()
                    )
            );

            index++;
        }

        return builder.toString();
    }

    /**
     * ==========================================================
     * BUILD EQUIVALENT KEY
     * ==========================================================
     */
    private List<Integer> buildEquivalentPermutationKey(
            String original,
            String transformed,
            List<String> steps) {

        List<Integer> key =
                new ArrayList<>();

        boolean[] used =
                new boolean[original.length()];

        for (int i = 0; i < transformed.length(); i++) {

            char current =
                    transformed.charAt(i);

            steps.add("");
            steps.add((i + 1)
                    + " символ шифру:");

            steps.add(String.valueOf(current));

            for (int j = 0; j < original.length(); j++) {

                if (!used[j]
                        && original.charAt(j) == current) {

                    key.add(j + 1);

                    used[j] = true;

                    steps.add(
                            "У початковому тексті символ "
                                    + current
                                    + " знаходиться на позиції "
                                    + (j + 1)
                    );

                    break;
                }
            }
        }

        return key;
    }

    /**
     * ==========================================================
     * APPLY SIMPLE PERMUTATION
     * ==========================================================
     */
    private String applyEquivalentPermutation(
            String text,
            List<Integer> key,
            List<String> steps) {

        StringBuilder result =
                new StringBuilder();

        for (Integer position : key) {

            char symbol =
                    text.charAt(position - 1);

            result.append(symbol);

            steps.add(
                    "Позиція "
                            + position
                            + " -> "
                            + symbol
            );
        }

        return result.toString();
    }

    private String buildIndexedText(String text) {

        StringBuilder builder =
                new StringBuilder();

        for (int i = 0; i < text.length(); i++) {

            builder.append(i + 1)
                    .append(":")
                    .append(text.charAt(i))
                    .append("  ");
        }

        return builder.toString();
    }

    private String buildKeyString(List<Integer> key) {

        StringBuilder builder =
                new StringBuilder();

        for (Integer value : key) {

            builder.append(value)
                    .append(" ");
        }

        return builder.toString().trim();
    }

    // ==========================================================
    // ДАЛІ ЗАЛИШАЄШ УСІ СВОЇ МЕТОДИ БЕЗ ЗМІН
    // ==========================================================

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

    private String padText(String text,
                           int size) {

        StringBuilder padded =
                new StringBuilder(text);

        while (padded.length() < size) {

            padded.append("_");
        }

        return padded.toString();
    }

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

    private record KeyCharacter(char symbol,
                                int index) {
    }
}
