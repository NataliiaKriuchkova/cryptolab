// src/main/java/ua/edu/cryptolab/service/cipher/VariantCipherService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.*;

/**
 * Варіантні шифри — Лаб. №2, Варіант 6.
 *
 * Правила (з методички):
 *  - Таблиця 6×6 будується за правилами Трисемус
 *  - Кожен рядок і стовпець мають по 2 буквені ідентифікатори
 *  - КЛЮЧОВА УМОВА: літери рядкових і стовпцевих ідентифікаторів
 *    не повторюються між собою (12 унікальних для рядків + 12 для стовпців,
 *    всі 24 різні)
 *  - Шифрозаміна = одна літера з id рядка + одна літера з id стовпця
 *    у будь-якому порядку (8 комбінацій)
 *  - При шифруванні обирається випадкова з 8 шифрозамін
 */
@Service("variantCipherService")
public class VariantCipherService implements CipherService {

    private static final String UA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";
    private static final int TABLE_SIZE = 6;

    private final Random random = new Random();

    @Override public String getName() { return "Варіантні шифри"; }

    @Override public String getDescription() {
        return "Таблиця 6×6 (Трисемус). Шифрозаміна — пара літер-ідентифікаторів рядка і стовпця.";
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

        String input   = prepareText(request.getInputText());
        String keyword = prepareText(request.getKey());
        List<String> steps = new ArrayList<>();

        char[][] table  = buildTrisemusTable(keyword);
        // Парсимо ідентифікатори — якщо не передані, генеруємо разом (гарантовано без перетину)
        String[] rowIds = parseIds(request.getKey2(), TABLE_SIZE);
        String[] colIds = parseIds(request.getKey3(), TABLE_SIZE);

        // Перевіряємо що немає перетину між rowIds і colIds
        if (hasOverlap(rowIds, colIds)) {
            return CipherResult.error(
                    "Ідентифікатори рядків і стовпців містять однакові літери.\n" +
                            "Натисніть 🎲 для генерації коректних ідентифікаторів."
            );
        }

        steps.add("КРОК 1 — будуємо таблицю Трисемус:");
        steps.add("Ключове слово: " + keyword);
        steps.add("");
        steps.add("Таблиця Трисемус 6×6:");
        steps.addAll(buildTableSteps(table, rowIds, colIds));
        steps.add("");
        steps.add("Ідентифікатори рядків:   " + String.join(" | ", rowIds));
        steps.add("Ідентифікатори стовпців: " + String.join(" | ", colIds));
        steps.add("─".repeat(50));
        steps.add("КРОК 2 — шифруємо кожен символ (випадкова з 8 шифрозамін):");

        Map<Character, int[]> pos = buildPositionMap(table);
        StringBuilder cipherLetters = new StringBuilder(); // тільки літери без пробілів
        String rawInput = request.getInputText(); // зберігаємо оригінал для пробілів

        for (char ch : input.toCharArray()) {
            int[] rc = pos.get(ch);
            if (rc == null) {
                steps.add(ch + " → не в таблиці, пропускається");
                continue;
            }
            int r = rc[0], c = rc[1];
            String rid = rowIds[r]; // 2 chars: rid.charAt(0), rid.charAt(1)
            String cid = colIds[c]; // 2 chars: cid.charAt(0), cid.charAt(1)

            // 8 комбінацій: (r0|r1) × (c0|c1) × (порядок row+col або col+row)
            Set<String> variantSet = new LinkedHashSet<>();
            for (char rc1 : rid.toCharArray())
                for (char cc1 : cid.toCharArray()) {
                    variantSet.add("" + rc1 + cc1);
                    variantSet.add("" + cc1 + rc1);
                }
            List<String> variants = new ArrayList<>(variantSet);

            String chosen = variants.get(random.nextInt(variants.size()));
            cipherLetters.append(chosen);

            steps.add(ch + " → рядок " + (r+1) + " (id=" + rid + "), стовпець " + (c+1) + " (id=" + cid + ")");
            steps.add("  можливі заміни: " + String.join(", ", variants));
            steps.add("  обрано: " + chosen);
            steps.add("");
        }

        // Відновлюємо пробіли з оригіналу
        String resultWithSpaces = restoreSpacesVariant(rawInput, cipherLetters.toString());

        steps.add("─".repeat(50));
        steps.add("КРОК 3 — результат:");
        steps.add("Шифрограма: " + resultWithSpaces);

        return CipherResult.success(resultWithSpaces, steps);
    }

    // ==================================================
    // DECRYPT
    // ==================================================

    @Override
    public CipherResult decrypt(CipherRequest request) {
        String validErr = validate(request);
        if (validErr != null) return CipherResult.error(validErr);

        String input   = request.getInputText().toUpperCase().replaceAll("\\s", "");
        String keyword = prepareText(request.getKey());
        List<String> steps = new ArrayList<>();

        char[][] table  = buildTrisemusTable(keyword);
        String[] rowIds = parseIds(request.getKey2(), TABLE_SIZE);
        String[] colIds = parseIds(request.getKey3(), TABLE_SIZE);

        if (hasOverlap(rowIds, colIds)) {
            return CipherResult.error(
                    "Ідентифікатори рядків і стовпців містять однакові літери.\n" +
                            "Переконайтесь що ключ той самий що при шифруванні."
            );
        }

        if (input.length() % 2 != 0)
            return CipherResult.error("Шифротекст має непарну кількість символів (" + input.length() + ").");

        steps.add("КРОК 1 — відновлюємо таблицю:");
        steps.add("Ключове слово: " + keyword);
        steps.add("Ідентифікатори рядків:   " + String.join(" | ", rowIds));
        steps.add("Ідентифікатори стовпців: " + String.join(" | ", colIds));
        steps.add("─".repeat(50));
        steps.add("КРОК 2 — дешифруємо кожну пару символів:");

        // Будуємо lookup: літера → індекси рядків де вона є (лише rowIds)
        // і літера → індекси стовпців де вона є (лише colIds)
        // Завдяки гарантії відсутності перетину кожна літера належить або
        // до rowIds, або до colIds — але не до обох
        Map<Character, Integer> rowCharMap = new HashMap<>();
        Map<Character, Integer> colCharMap = new HashMap<>();
        for (int i = 0; i < TABLE_SIZE; i++) {
            for (char ch : rowIds[i].toCharArray()) rowCharMap.put(ch, i);
            for (char ch : colIds[i].toCharArray()) colCharMap.put(ch, i);
        }

        StringBuilder result = new StringBuilder();

        for (int i = 0; i < input.length(); i += 2) {
            char a = input.charAt(i);
            char b = input.charAt(i + 1);

            Integer row = null, col = null;

            boolean aIsRow = rowCharMap.containsKey(a);
            boolean aIsCol = colCharMap.containsKey(a);
            boolean bIsRow = rowCharMap.containsKey(b);
            boolean bIsCol = colCharMap.containsKey(b);

            // Варіант: a=рядок, b=стовпець
            if (aIsRow && bIsCol) {
                row = rowCharMap.get(a);
                col = colCharMap.get(b);
            }
            // Варіант: a=стовпець, b=рядок
            else if (aIsCol && bIsRow) {
                row = rowCharMap.get(b);
                col = colCharMap.get(a);
            }

            if (row == null || col == null || table[row][col] == ' ') {
                steps.add("" + a + b + " → не розпізнано або порожня клітинка, пропускається");
                continue;
            }

            char original = table[row][col];
            result.append(original);
            steps.add("" + a + b + " → рядок " + (row+1) + ", стовпець " + (col+1) + " → " + original);
        }

        // Відновлюємо пробіли зі шифротексту
        String finalResult = restoreSpacesDecrypt(request.getInputText(), result.toString());

        steps.add("─".repeat(50));
        steps.add("КРОК 3 — результат:");
        steps.add("Розшифрований текст: " + finalResult);

        return CipherResult.success(finalResult, steps);
    }

    // ==================================================
    // PUBLIC: TABLE + IDENTIFIERS
    // ==================================================

    public char[][] buildTrisemusTable(String keyword) {
        LinkedHashSet<Character> used = new LinkedHashSet<>();
        for (char c : keyword.toCharArray()) if (UA.indexOf(c) >= 0) used.add(c);
        for (char c : UA.toCharArray()) used.add(c);

        char[][] table = new char[TABLE_SIZE][TABLE_SIZE];
        Iterator<Character> it = used.iterator();
        for (int i = 0; i < TABLE_SIZE; i++)
            for (int j = 0; j < TABLE_SIZE; j++)
                table[i][j] = it.hasNext() ? it.next() : ' ';
        return table;
    }

    /**
     * Генерує ідентифікатори рядків і стовпців разом,
     * гарантуючи що жодна літера не повторюється між ними.
     * 6 рядків × 2 літери + 6 стовпців × 2 літери = 24 унікальні літери.
     */
    public String[] generateRowIds() { return lastGenerated[0]; }
    public String[] generateColIds() { return lastGenerated[1]; }

    private String[][] lastGenerated = {null, null};

    public void generateBothIds() {
        List<Character> letters = new ArrayList<>();
        for (char c : UA.toCharArray()) letters.add(c);
        Collections.shuffle(letters, random);
        // Беремо 24 унікальні літери: перші 12 для рядків, наступні 12 для стовпців
        String[] rows = new String[TABLE_SIZE];
        String[] cols = new String[TABLE_SIZE];
        for (int i = 0; i < TABLE_SIZE; i++) {
            rows[i] = "" + letters.get(i*2) + letters.get(i*2 + 1);
            cols[i] = "" + letters.get(12 + i*2) + letters.get(12 + i*2 + 1);
        }
        lastGenerated = new String[][]{rows, cols};
    }

    public String generateRowIdsString() {
        generateBothIds();
        return String.join(" ", lastGenerated[0]);
    }

    public String generateColIdsString() {
        // called after generateRowIdsString — returns already generated cols
        if (lastGenerated[1] == null) generateBothIds();
        return String.join(" ", lastGenerated[1]);
    }

    // ==================================================
    // PRIVATE HELPERS
    // ==================================================

    private String prepareText(String raw) {
        if (raw == null) return "";
        return raw.toUpperCase().chars()
                .filter(c -> UA.indexOf(c) >= 0)
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append)
                .toString();
    }

    private String[] parseIds(String raw, int size) {
        if (raw != null && !raw.isBlank()) {
            String[] parts = raw.trim().toUpperCase().split("\\s+");
            if (parts.length == size) return parts;
        }
        // fallback — generate (note: may overlap, caller should check)
        generateBothIds();
        return lastGenerated[0];
    }

    private boolean hasOverlap(String[] rowIds, String[] colIds) {
        Set<Character> rowChars = new HashSet<>();
        for (String id : rowIds) for (char c : id.toCharArray()) rowChars.add(c);
        for (String id : colIds) for (char c : id.toCharArray()) if (rowChars.contains(c)) return true;
        return false;
    }

    private Map<Character, int[]> buildPositionMap(char[][] table) {
        Map<Character, int[]> map = new HashMap<>();
        for (int i = 0; i < TABLE_SIZE; i++)
            for (int j = 0; j < TABLE_SIZE; j++)
                if (table[i][j] != ' ') map.put(table[i][j], new int[]{i, j});
        return map;
    }

    private List<String> buildTableSteps(char[][] table, String[] rowIds, String[] colIds) {
        List<String> lines = new ArrayList<>();
        StringBuilder header = new StringBuilder("       ");
        for (String id : colIds) header.append(String.format("%-5s", id));
        lines.add(header.toString());
        for (int i = 0; i < TABLE_SIZE; i++) {
            StringBuilder row = new StringBuilder(String.format("%-7s", rowIds[i]));
            for (int j = 0; j < TABLE_SIZE; j++)
                row.append(table[i][j] == ' ' ? "  -  " : String.format("  %-3c", table[i][j]));
            lines.add(row.toString());
        }
        return lines;
    }

    /**
     * Відновлює пробіли з оригінального тексту у шифрограму/розшифрований текст.
     * Варіантний шифр: кожна літера → 2 символи шифру, пробіл → пробіл.
     */
    private String restoreSpacesVariant(String original, String cipherPairs) {
        StringBuilder result = new StringBuilder();
        int pairIdx = 0;
        for (char origChar : original.toUpperCase().toCharArray()) {
            if (UA.indexOf(origChar) >= 0) {
                if (pairIdx + 1 < cipherPairs.length()) {
                    result.append(cipherPairs, pairIdx, pairIdx + 2);
                    pairIdx += 2;
                }
            } else {
                result.append(origChar);
            }
        }
        return result.toString();
    }

    /**
     * Відновлює пробіли з шифротексту у розшифрований текст.
     * Шифротекст містить пари літер без пробілів, оригінальний — з пробілами.
     * Але при дешифруванні ми маємо шифротекст (може мати пробіли якщо вони збереглись).
     * Тут ми відновлюємо пробіли за шаблоном оригінального шифротексту.
     */
    private String restoreSpacesDecrypt(String cipherWithSpaces, String deciphered) {
        // cipherWithSpaces — шифротекст як ввів користувач (може містити пробіли)
        // deciphered — розшифровані літери без пробілів
        StringBuilder result = new StringBuilder();
        int letterIdx = 0;
        // Рахуємо пари в шифротексті (пропускаємо пробіли)
        String cipherOnly = cipherWithSpaces.toUpperCase().replaceAll("\s", "");
        // позиції пробілів відносно пар: пробіл після i-ї пари
        // але простіше: проходимо по оригінальному шифротексту символ за символом
        int pairCount = 0;
        for (int i = 0; i < cipherWithSpaces.length(); i++) {
            char ch = Character.toUpperCase(cipherWithSpaces.charAt(i));
            if (ch == ' ') {
                // пробіл між парами → пробіл у результаті
                if (letterIdx > 0) result.append(' ');
            } else {
                // частина пари — рахуємо по 2
                pairCount++;
                if (pairCount % 2 == 0) {
                    // завершили пару → додаємо одну розшифровану літеру
                    if (letterIdx < deciphered.length()) {
                        result.append(deciphered.charAt(letterIdx++));
                    }
                }
            }
        }
        return result.toString();
    }

}
