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
                .toUpperCase()
                .trim();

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

            int[] columnOrder = buildColumnOrder(columnKey);
            int[] rowOrder    = buildColumnOrder(rowKey);

            int columns   = columnKey.length();
            int rows      = rowKey.length();
            int tableSize = rows * columns;

            // ==================================================
            // ПЕРЕВІРКА ДОВЖИНИ — текст не може бути довшим за tableSize
            // ==================================================

            if (inputText.length() > tableSize) {
                return CipherResult.error(
                        "Повідомлення (" + inputText.length() + " симв.) довше за розмір таблиці " +
                                rows + " × " + columns + " = " + tableSize + " символів.\n" +
                                "Оберіть довші ключі. Мінімальна довжина кожного ключа — " +
                                (int) Math.ceil(Math.sqrt(inputText.length())) + " символів, " +
                                "або збільшіть один із ключів так, щоб добуток їх довжин був ≥ " +
                                inputText.length() + "."
                );
            }

            // ==================================================
            // КЛЮЧІ
            // ==================================================

            steps.add("Ключ стовпців: " + columnKey);
            steps.add("Порядок стовпців: " + buildReadingOrder(columnOrder));
            steps.add("");
            steps.add("Ключ рядків: " + rowKey);
            steps.add("Порядок рядків: " + buildReadingOrder(rowOrder));
            steps.add("");
            steps.add("Розмір таблиці: " + rows + " × " + columns + " = " + tableSize + " символів");

            // ==================================================
            // КРОК 1 — доповнення до tableSize
            // ==================================================

            String paddedText = padText(inputText, tableSize);

            steps.add("");
            steps.add("КРОК 1 — доповнюємо текст до розміру таблиці (" + tableSize + " символів):");
            steps.add(paddedText);

            // ==================================================
            // КРОК 2 — записуємо в таблицю зліва-направо зверху-вниз
            // ==================================================

            char[][] sourceTable = buildTable(paddedText, rows, columns);

            steps.add("");
            steps.add("КРОК 2 — записуємо текст у таблицю рядками:");
            steps.addAll(buildTableSteps(sourceTable));

            // ==================================================
            // КРОК 3 — перестановка стовпців за ключем стовпців
            // ==================================================

            char[][] colTable = transposeColumns(sourceTable, columnOrder);

            steps.add("");
            steps.add("КРОК 3 — перестановка стовпців (ключ: " + columnKey + "):");
            steps.addAll(buildTableSteps(colTable));

            // ==================================================
            // КРОК 4 — перестановка рядків за ключем рядків
            // ==================================================

            char[][] finalTable = transposeRows(colTable, rowOrder);

            steps.add("");
            steps.add("КРОК 4 — перестановка рядків (ключ: " + rowKey + "):");
            steps.addAll(buildTableSteps(finalTable));

            // ==================================================
            // КРОК 5 — читаємо таблицю — результат ПП
            // ==================================================

            StringBuilder ppResult = new StringBuilder();
            for (int r = 0; r < rows; r++)
                for (int c = 0; c < columns; c++)
                    ppResult.append(finalTable[r][c]);

            steps.add("");
            steps.add("КРОК 5 — читаємо таблицю зліва-направо зверху-вниз:");
            steps.add("Результат подвійної перестановки (ПП): " + ppResult);

            // ==================================================
            // КРОК 6 — будуємо еквівалентний ключ простої перестановки
            // ==================================================

            steps.add("");
            steps.add("КРОК 6 — будуємо еквівалентний ключ простої перестановки (ЕП):");
            steps.add("");
            steps.add("Початковий текст з позиціями:");
            steps.add(buildIndexedText(paddedText));
            steps.add("");
            steps.add("Текст ПП з позиціями:");
            steps.add(buildIndexedText(ppResult.toString()));

            List<Integer> equivalentKey =
                    buildEquivalentPermutationKey(paddedText, ppResult.toString(), steps);

            steps.add("");
            steps.add("Еквівалентний ключ ЕП:");
            steps.add(buildKeyString(equivalentKey));

            // ==================================================
            // КРОК 7 — застосовуємо просту перестановку з ключем ЕП
            // ==================================================

            steps.add("");
            steps.add("КРОК 7 — застосовуємо просту перестановку з еквівалентним ключем:");

            String finalResult = applyEquivalentPermutation(paddedText, equivalentKey, steps);

            steps.add("");
            steps.add("КРОК 8 — фінальний результат (ЕП = ПП):");
            steps.add(finalResult);

            return CipherResult.success(finalResult, steps);

        } catch (IllegalArgumentException e) {
            return CipherResult.error(e.getMessage());
        }
    }

    public CipherResult decrypt(CipherRequest request) {

        // ВАЖЛИВО: не робимо trim() — шифротекст може починатись/закінчуватись пробілом.
        // Але браузер/textarea може відрізати крайні пробіли — перевіряємо довжину
        // і якщо коротше за tableSize, доповнюємо пробілами до потрібної довжини.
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

            int[] columnOrder = buildColumnOrder(columnKey);
            int[] rowOrder    = buildColumnOrder(rowKey);

            int columns   = columnKey.length();
            int rows      = rowKey.length();
            int tableSize = rows * columns;

            // ==================================================
            // КЛЮЧІ
            // ==================================================

            steps.add("Ключ стовпців: " + columnKey);
            steps.add("Порядок стовпців: " + buildReadingOrder(columnOrder));
            steps.add("");
            steps.add("Ключ рядків: " + rowKey);
            steps.add("Порядок рядків: " + buildReadingOrder(rowOrder));
            steps.add("");
            steps.add("Розмір таблиці: " + rows + " × " + columns + " = " + tableSize + " символів");

            // ==================================================
            // ПЕРЕВІРКА ДОВЖИНИ — шифротекст має бути рівно tableSize
            // ==================================================

            // Браузер (textarea) відрізає крайні пробіли — якщо різниця невелика,
            // доповнюємо пробілами спереду (шифротекст починався з пробілу).
            int diff = tableSize - encryptedText.length();
            if (diff > 0 && diff <= 5) {
                StringBuilder padded = new StringBuilder();
                for (int i = 0; i < diff; i++) padded.append(' ');
                padded.append(encryptedText);
                encryptedText = padded.toString();
                steps.add("⚠ Відновлено " + diff + " пробіл(ів) на початку (браузер відрізав крайні пробіли).");
            }

            if (encryptedText.length() != tableSize) {
                return CipherResult.error(
                        "Шифротекст має " + encryptedText.length() + " символів, " +
                                "але ключі задають таблицю " + rows + " × " + columns + " = " + tableSize + " символів.\n" +
                                "Переконайтеся, що ключі ті самі, що використовувались при шифруванні."
                );
            }

            // ==================================================
            // КРОК 1 — будуємо еквівалентний ключ через еталонний текст
            // Еталонний текст — унікальний, тому buildEquivalentPermutationKey
            // однозначно визначає перестановку незалежно від вмісту
            // ==================================================

            steps.add("");
            steps.add("КРОК 1 — будуємо еквівалентний ключ ЕП за еталонним текстом:");

            String referenceText = buildReferenceText(tableSize);
            // Еталонний текст містить унікальні символи → відображаємо як позиції
            StringBuilder refDisplay = new StringBuilder();
            for (int i = 0; i < tableSize; i++) refDisplay.append(i+1).append(' ');
            steps.add("Еталонний текст (позиції 1.." + tableSize + "): " + refDisplay.toString().trim());

            char[][] sourceRef = buildTable(referenceText, rows, columns);
            char[][] colRef    = transposeColumns(sourceRef, columnOrder);
            char[][] finalRef  = transposeRows(colRef, rowOrder);

            StringBuilder ppRef = new StringBuilder();
            for (int r = 0; r < rows; r++)
                for (int c = 0; c < columns; c++)
                    ppRef.append(finalRef[r][c]);

            // Відображаємо ПП-результат як перестановку позицій
            StringBuilder ppRefDisplay = new StringBuilder();
            for (char ch : ppRef.toString().toCharArray())
                ppRefDisplay.append((int)(ch - 0xE000) + 1).append(' ');
            steps.add("Порядок позицій після ПП: " + ppRefDisplay.toString().trim());

            List<Integer> equivalentKey =
                    buildEquivalentPermutationKey(referenceText, ppRef.toString(), steps);

            steps.add("");
            steps.add("Еквівалентний ключ ЕП: " + buildKeyString(equivalentKey));

            // ==================================================
            // КРОК 2 — зворотна перестановка: відновлюємо вихідний текст
            // Якщо encrypt: result[key[i]-1] = input[i]
            // То decrypt:   restored[i] = cipher[key[i]-1]
            //   тобто символ cipher[i] ставимо на позицію key[i]-1
            // ==================================================

            steps.add("");
            steps.add("КРОК 2 — застосовуємо зворотну перестановку:");

            char[] restored = new char[tableSize];
            for (int i = 0; i < equivalentKey.size(); i++) {
                int origPos = equivalentKey.get(i) - 1;
                char symbol = encryptedText.charAt(i);
                restored[origPos] = symbol;
                steps.add("Символ '" + symbol + "' (позиція " + (i + 1) + " шифру) → позиція " + (origPos + 1) + " оригіналу");
            }

            String result = new String(restored).replace("_", "");

            steps.add("");
            steps.add("КРОК 3 — видаляємо символи доповнення '_', результат:");
            steps.add(result);

            return CipherResult.success(result, steps);

        } catch (IllegalArgumentException e) {
            return CipherResult.error(e.getMessage());
        }
    }

    /**
     * Будує еталонний текст з УНІКАЛЬНИХ символів.
     * Використовує символи Unicode з private-use area (U+E000+),
     * щоб кожна позиція була однозначно ідентифікована.
     * Це вирішує проблему повторюваних літер при size > 33.
     */
    private String buildReferenceText(int size) {
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < size; i++) {
            // Private Use Area: E000–F8FF, достатньо для будь-якого tableSize
            builder.append((char)(0xE000 + i));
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

            // Якщо символ з private-use area (еталонний) — показуємо номер позиції
            boolean isReference = (current >= 0xE000 && current <= 0xF8FF);
            String displayChar = isReference ? ("[поз." + ((int)(current - 0xE000) + 1) + "]") : String.valueOf(current);

            steps.add("");
            steps.add((i + 1) + " символ шифру: " + displayChar);

            for (int j = 0; j < original.length(); j++) {

                if (!used[j]
                        && original.charAt(j) == current) {

                    key.add(j + 1);
                    used[j] = true;

                    if (!isReference) {
                        steps.add(
                                "У початковому тексті символ "
                                        + current
                                        + " знаходиться на позиції "
                                        + (j + 1)
                        );
                    }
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

        StringBuilder padded = new StringBuilder(text);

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
