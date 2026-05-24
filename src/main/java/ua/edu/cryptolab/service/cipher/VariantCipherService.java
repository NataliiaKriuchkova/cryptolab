// src/main/java/ua/edu/cryptolab/service/cipher/VariantCipherService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.*;

/**
 * Варіантні шифри (Variant Cipher) — Лаб. №2, Варіант 6.
 *
 * З методички (Нерегулярні шифри — Варіантні):
 *   - Таблиця 6×6 будується за правилами Трисемус (гасло + решта алфавіту)
 *   - Рядки та стовпці мають по 2 буквені ідентифікатори
 *   - Ідентифікатори рядків та стовпців не повторюються
 *   - Шифрозаміна = пара ідентифікаторів (рядок + стовпець) у будь-якій комбінації (8 варіантів)
 *   - При шифруванні обирається випадкова одна з 8 можливих шифрозамін
 *
 * Ключ: ключове слово (гасло) для побудови таблиці Трисемус.
 *
 * Алфавіт: АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ (33 символи)
 * Таблиця: 6×6 = 36 клітинок (33 літери + 3 порожні в останньому рядку)
 */
@Service("variantCipherService")
public class VariantCipherService implements CipherService {

    private static final String UA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";
    private static final int TABLE_SIZE = 6;

    private final Random random = new Random();

    @Override
    public String getName() { return "Варіантні шифри"; }

    @Override
    public String getDescription() {
        return "Таблиця 6×6 (Трисемус). Кожен символ замінюється парою ідентифікаторів рядка і стовпця.";
    }

    @Override
    public String validate(CipherRequest request) {
        if (request.getInputText() == null || request.getInputText().isBlank())
            return "Введіть текст";
        if (request.getKey() == null || request.getKey().isBlank())
            return "Введіть або згенеруйте ключове слово";
        return null;
    }

    // ==================================================
    // ENCRYPT
    // ==================================================

    @Override
    public CipherResult encrypt(CipherRequest request) {
        String validErr = validate(request);
        if (validErr != null) return CipherResult.error(validErr);

        String input = prepareText(request.getInputText());
        String keyword = prepareText(request.getKey());

        List<String> steps = new ArrayList<>();

        // Build table and identifiers
        char[][] table = buildTrisemusTable(keyword);
        String[] rowIds = parseIdentifiers(request.getKey2(), "row", table);
        String[] colIds = parseIdentifiers(request.getKey3(), "col", table);

        steps.add("Ключове слово: " + keyword);
        steps.add("");
        steps.add("Таблиця Трисемус 6×6:");
        steps.addAll(buildTableSteps(table, rowIds, colIds));
        steps.add("");
        steps.add("Ідентифікатори рядків:   " + String.join(" | ", rowIds));
        steps.add("Ідентифікатори стовпців: " + String.join(" | ", colIds));
        steps.add("─".repeat(50));
        steps.add("Шифрування (для кожного символу обирається випадкова з 8 шифрозамін):");
        steps.add("");

        // Build lookup: char → (row, col)
        Map<Character, int[]> pos = buildPositionMap(table);

        StringBuilder result = new StringBuilder();

        for (char ch : input.toCharArray()) {
            int[] rc = pos.get(ch);
            if (rc == null) {
                steps.add(ch + " → не в таблиці, пропускається");
                continue;
            }
            int r = rc[0], c = rc[1];

            // 8 possible substitutions: all combinations of
            // (rowId1 or rowId2) + (colId1 or colId2) in any order (row+col or col+row)
            List<String> variants = new ArrayList<>();
            String[] ri = rowIds[r].split("");   // 2 chars
            String[] ci = colIds[c].split("");   // 2 chars
            for (String rid : ri)
                for (String cid : ci) {
                    variants.add(rid + cid);
                    variants.add(cid + rid);
                }
            // Remove duplicates
            List<String> unique = new ArrayList<>(new LinkedHashSet<>(variants));

            // Pick random substitution
            String chosen = unique.get(random.nextInt(unique.size()));
            result.append(chosen);

            steps.add(ch + " → рядок " + (r+1) + " (id=" + rowIds[r] + "), стовпець " + (c+1)
                    + " (id=" + colIds[c] + ")");
            steps.add("  можливі заміни: " + String.join(", ", unique));
            steps.add("  обрано: " + chosen);
            steps.add("");
        }

        steps.add("─".repeat(50));
        steps.add("Шифрограма: " + result);

        return CipherResult.success(result.toString(), steps);
    }

    // ==================================================
    // DECRYPT
    // ==================================================

    @Override
    public CipherResult decrypt(CipherRequest request) {
        String validErr = validate(request);
        if (validErr != null) return CipherResult.error(validErr);

        String input = request.getInputText().toUpperCase().trim().replaceAll("\\s", "");
        String keyword = prepareText(request.getKey());

        List<String> steps = new ArrayList<>();

        char[][] table = buildTrisemusTable(keyword);
        String[] rowIds = parseIdentifiers(request.getKey2(), "row", table);
        String[] colIds = parseIdentifiers(request.getKey3(), "col", table);

        steps.add("Ключове слово: " + keyword);
        steps.add("Ідентифікатори рядків:   " + String.join(" | ", rowIds));
        steps.add("Ідентифікатори стовпців: " + String.join(" | ", colIds));
        steps.add("─".repeat(50));

        // Build reverse lookup: (rowChar, colChar) → table char
        // Each pair of chars from cipher → find row and col → get original letter
        Map<Character, Integer> rowMap = new HashMap<>();
        Map<Character, Integer> colMap = new HashMap<>();
        for (int i = 0; i < TABLE_SIZE; i++) {
            rowMap.put(rowIds[i].charAt(0), i);
            rowMap.put(rowIds[i].charAt(1), i);
            colMap.put(colIds[i].charAt(0), i);
            colMap.put(colIds[i].charAt(1), i);
        }

        StringBuilder result = new StringBuilder();

        if (input.length() % 2 != 0) {
            return CipherResult.error(
                    "Шифротекст має непарну кількість символів (" + input.length() + ").\n" +
                            "Кожен символ оригіналу замінено парою літер."
            );
        }

        for (int i = 0; i < input.length(); i += 2) {
            char a = input.charAt(i);
            char b = input.charAt(i + 1);

            // Try (a=rowId, b=colId) or (a=colId, b=rowId)
            Integer row = null, col = null;

            if (rowMap.containsKey(a) && colMap.containsKey(b)) {
                row = rowMap.get(a);
                col = colMap.get(b);
            } else if (colMap.containsKey(a) && rowMap.containsKey(b)) {
                col = colMap.get(a);
                row = rowMap.get(b);
            }

            if (row == null || col == null) {
                steps.add("" + a + b + " → не розпізнано як шифрозаміну");
                continue;
            }

            char original = table[row][col];
            if (original == ' ') {
                steps.add("" + a + b + " → порожня клітинка таблиці, пропускається");
                continue;
            }

            result.append(original);
            steps.add("" + a + b + " → рядок " + (row+1) + ", стовпець " + (col+1) + " → " + original);
        }

        steps.add("─".repeat(50));
        steps.add("Розшифрований текст: " + result);

        return CipherResult.success(result.toString(), steps);
    }

    // ==================================================
    // TRISEMUS TABLE
    // ==================================================

    /**
     * Будує таблицю Трисемус 6×6:
     * спочатку літери ключового слова (без повторів),
     * потім решта алфавіту в алфавітному порядку.
     */
    public char[][] buildTrisemusTable(String keyword) {
        LinkedHashSet<Character> used = new LinkedHashSet<>();
        for (char c : keyword.toCharArray())
            if (UA.indexOf(c) >= 0) used.add(c);
        for (char c : UA.toCharArray())
            used.add(c);

        char[][] table = new char[TABLE_SIZE][TABLE_SIZE];
        Iterator<Character> it = used.iterator();
        for (int i = 0; i < TABLE_SIZE; i++)
            for (int j = 0; j < TABLE_SIZE; j++)
                table[i][j] = it.hasNext() ? it.next() : ' ';
        return table;
    }

    /**
     * Генерує випадкові ідентифікатори рядків або стовпців.
     * 6 пар з 2 унікальних літер кожна, всі 12 літер різні.
     */
    public String[] generateIdentifiers() {
        List<Character> letters = new ArrayList<>();
        for (char c : UA.toCharArray()) letters.add(c);
        Collections.shuffle(letters, random);

        String[] ids = new String[TABLE_SIZE];
        for (int i = 0; i < TABLE_SIZE; i++)
            ids[i] = "" + letters.get(i*2) + letters.get(i*2 + 1);
        return ids;
    }

    /**
     * Повертає ідентифікатори як рядок через пробіл: "ФИ ВА ПР ОЛ ДЖ ЄЯ"
     */
    public String generateIdentifiersString() {
        return String.join(" ", generateIdentifiers());
    }

    // ==================================================
    // PRIVATE HELPERS
    // ==================================================

    private String prepareText(String raw) {
        if (raw == null) return "";
        return raw.toUpperCase().chars()
                .filter(c -> UA.indexOf(c) >= 0)
                .collect(StringBuilder::new,
                        StringBuilder::appendCodePoint,
                        StringBuilder::append)
                .toString();
    }

    /**
     * Парсить ідентифікатори з рядка виду "ФИ ВА ПР ОЛ ДЖ ЄЯ".
     * Якщо рядок порожній — генерує нові.
     */
    private String[] parseIdentifiers(String raw, String type, char[][] table) {
        if (raw == null || raw.isBlank()) return generateIdentifiers();
        String[] parts = raw.trim().toUpperCase().split("\\s+");
        if (parts.length == TABLE_SIZE) return parts;
        return generateIdentifiers();
    }

    private Map<Character, int[]> buildPositionMap(char[][] table) {
        Map<Character, int[]> map = new HashMap<>();
        for (int i = 0; i < TABLE_SIZE; i++)
            for (int j = 0; j < TABLE_SIZE; j++)
                if (table[i][j] != ' ')
                    map.put(table[i][j], new int[]{i, j});
        return map;
    }

    private List<String> buildTableSteps(char[][] table, String[] rowIds, String[] colIds) {
        List<String> lines = new ArrayList<>();
        // Header
        StringBuilder header = new StringBuilder("       ");
        for (String id : colIds) header.append(String.format("%-5s", id));
        lines.add(header.toString());

        for (int i = 0; i < TABLE_SIZE; i++) {
            StringBuilder row = new StringBuilder(String.format("%-7s", rowIds[i]));
            for (int j = 0; j < TABLE_SIZE; j++) {
                row.append(table[i][j] == ' ' ? "  -  " : String.format("  %-3c", table[i][j]));
            }
            lines.add(row.toString());
        }
        return lines;
    }
}
