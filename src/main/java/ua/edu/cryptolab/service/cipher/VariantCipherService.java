package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.*;

/**
 * Variant Ciphers — Lab #2, Variant 6.
 * <p>
 * Rules (according to the assignment):
 * - A 6×6 table is constructed using the Trisemus method.
 * - Each row and column has two letter identifiers.
 * - KEY REQUIREMENT: row and column identifier letters must not overlap (12 unique letters for rows and
 * 12 unique letters for columns, all 24 distinct).
 * - Each plaintext letter is encoded as one row identifier letter and one column identifier letter in any order
 * (8 possible combinations).
 * - During encryption, one of the 8 substitutions is selected randomly.
 */
@Service("variantCipherService")
public class VariantCipherService implements CipherService {

    private static final String UA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";
    private static final int TABLE_SIZE = 6;

    private final Random random = new Random();

    @Override
    public String getName() {
        return "Варіантні шифри";
    }

    @Override
    public String getDescription() {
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

        String input = prepareText(request.getInputText());
        String keyword = prepareText(request.getKey());
        List<String> steps = new ArrayList<>();

        char[][] table = buildTrisemusTable(keyword);
        // Parse identifiers; if not provided, generate them automatically (guaranteed to be non-overlapping)
        String[] rowIds = parseIds(request.getKey2(), TABLE_SIZE);
        String[] colIds = parseIds(request.getKey3(), TABLE_SIZE);

        // Verify that there is no overlap between rowIds and colIds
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
        StringBuilder cipherLetters = new StringBuilder(); // Cipher letters only (without spaces)
        String rawInput = request.getInputText(); // Preserve original input for space restoration

        for (char ch : input.toCharArray()) {
            int[] rc = pos.get(ch);
            if (rc == null) {
                steps.add(ch + " → не в таблиці, пропускається");
                continue;
            }
            int r = rc[0], c = rc[1];
            String rid = rowIds[r]; // 2 chars: rid.charAt(0), rid.charAt(1)
            String cid = colIds[c]; // 2 chars: cid.charAt(0), cid.charAt(1)

            // 8 combinations of row IDs, column IDs, and concatenation order
            Set<String> variantSet = new LinkedHashSet<>();
            for (char rc1 : rid.toCharArray())
                for (char cc1 : cid.toCharArray()) {
                    variantSet.add("" + rc1 + cc1);
                    variantSet.add("" + cc1 + rc1);
                }
            List<String> variants = new ArrayList<>(variantSet);

            String chosen = variants.get(random.nextInt(variants.size()));
            cipherLetters.append(chosen);

            steps.add(ch + " → рядок " + (r + 1) + " (id=" + rid + "), стовпець " + (c + 1) + " (id=" + cid + ")");
            steps.add("  можливі заміни: " + String.join(", ", variants));
            steps.add("  обрано: " + chosen);
            steps.add("");
        }

        // Restore spaces from the original text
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

        String input = request.getInputText().toUpperCase()
                .replaceAll("[^АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ]", "");
        String keyword = prepareText(request.getKey());
        List<String> steps = new ArrayList<>();

        char[][] table = buildTrisemusTable(keyword);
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

        // Build lookup maps:
        // letter -> row indices where it appears (rowIds only)
        // letter -> column indices where it appears (colIds only)
        //
        // Since rowIds and colIds do not overlap,
        // each letter belongs either to rowIds or to colIds, but never both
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

            // Case: a = row identifier, b = column identifier
            if (aIsRow && bIsCol) {
                row = rowCharMap.get(a);
                col = colCharMap.get(b);
            }
            // Case: a = column identifier, b = row identifier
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
            steps.add("" + a + b + " → рядок " + (row + 1) + ", стовпець " + (col + 1) + " → " + original);
        }

        // Restore spaces from the ciphertext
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
     * Generates row and column identifiers together,
     * ensuring that no letter is shared between them.
     * 6 rows × 2 letters + 6 columns × 2 letters
     * = 24 unique letters.
     */
    public String[] generateRowIds() {
        return lastGenerated[0];
    }

    public String[] generateColIds() {
        return lastGenerated[1];
    }

    private String[][] lastGenerated = {null, null};

    public void generateBothIds() {
        List<Character> letters = new ArrayList<>();
        for (char c : UA.toCharArray()) letters.add(c);
        Collections.shuffle(letters, random);
        // Use 24 unique letters: the first 12 for row identifiers, the next 12 for column identifiers
        String[] rows = new String[TABLE_SIZE];
        String[] cols = new String[TABLE_SIZE];
        for (int i = 0; i < TABLE_SIZE; i++) {
            rows[i] = "" + letters.get(i * 2) + letters.get(i * 2 + 1);
            cols[i] = "" + letters.get(12 + i * 2) + letters.get(12 + i * 2 + 1);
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
     * Restores spaces from the original text in the encrypted/decrypted output.
     * Variant cipher: each letter is encoded as two characters, while spaces are preserved as spaces.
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
     * Restores spaces from the ciphertext in the decrypted text.
     * The ciphertext consists of letter pairs, while spaces may
     * be preserved from the original input.
     * Spaces are restored according to the layout of the original ciphertext.
     */
    private String restoreSpacesDecrypt(String cipherWithSpaces, String deciphered) {
        // cipherWithSpaces - ciphertext entered by the user (may contain spaces)
        // deciphered - decrypted letters without spaces
        StringBuilder result = new StringBuilder();
        int letterIdx = 0;
        // Count letter pairs in the ciphertext (ignoring spaces)
        String cipherOnly = cipherWithSpaces.toUpperCase().replaceAll("\s", "");
        // Space positions relative to letter pairs: a space appears after the i-th pair.
        // Simpler approach: iterate through the original ciphertext character by character.
        int pairCount = 0;
        for (int i = 0; i < cipherWithSpaces.length(); i++) {
            char ch = Character.toUpperCase(cipherWithSpaces.charAt(i));
            if (ch == ' ') {
                // Space between letter pairs -> space in the output
                if (letterIdx > 0) result.append(' ');
            } else {
                // Part of a pair - process two characters at a time
                pairCount++;
                if (pairCount % 2 == 0) {
                    // Complete pair processed -> append one decrypted letter
                    if (letterIdx < deciphered.length()) {
                        result.append(deciphered.charAt(letterIdx++));
                    }
                }
            }
        }
        return result.toString();
    }

}
