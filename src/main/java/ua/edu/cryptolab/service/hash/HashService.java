// src/main/java/ua/edu/cryptolab/service/hash/HashService.java
package ua.edu.cryptolab.service.hash;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherResult;

import java.util.ArrayList;
import java.util.List;

/**
 * HashService — Лабораторна робота №8. Хешування.
 *
 * Реалізовано 5 методів побудови хеш-функцій (за Лекцією 4):
 *   1) Метод контрольних сум (XOR / поздовжній контроль парності)
 *   2) Метод середніх квадратів
 *   3) Модульне хешування (метод ділення)
 *   4) Метод перетворення системи числення
 *   5) Метод згортання
 *
 * Параметри ВАРІАНТУ 6:
 *   - Ділення повідомлення на блоки (спільне для всіх методів):
 *       7 рівних блоків, зліва направо; короткі блоки доповнюються
 *       незначущими пробілами до однакової довжини (зауваження методички).
 *   - Метод 1 (XOR):        табличний поздовжній контроль парності.
 *   - Метод 2 (сер. квадрати): з квадрату беремо ОСТАННЮ та ПЕРЕДОСТАННЮ
 *                              цифри; міжблочне об'єднання — XOR.
 *   - Метод 3 (ділення):    модуль m = 29.
 *   - Метод 4 (сис. числення): P = 2, Q = 8.
 *   - Метод 5 (згортання):  розмір адреси = 5.
 *
 * Перетворення блоку-рядка на число (де потрібно для методів 2,3,5) виконується
 * як СУМА кодів символів блоку — згідно з Лекцією 4 (s += *key; return s % m).
 * Коди символів — Unicode-значення (codePoint), а не порядковий номер в алфавіті.
 */
@Service
public class HashService {

    // ── Параметри варіанту 6 ─────────────────────────────────────────
    public static final int    DEFAULT_BLOCKS    = 7;   // кількість блоків
    public static final long   DEFAULT_MOD        = 29;  // модуль для методу ділення
    public static final int    DEFAULT_P          = 2;   // система числення P
    public static final int    DEFAULT_Q          = 8;   // система числення Q
    public static final int    DEFAULT_FOLD_SIZE  = 5;   // розмір адреси (згортання)

    // ════════════════════════════════════════════════════════════════
    // СПІЛЬНЕ: ділення повідомлення на N рівних блоків зліва направо
    // ════════════════════════════════════════════════════════════════

    /**
     * Ділить рядок на blocks рівних блоків зліва направо.
     * Останні блоки доповнюються пробілами справа до однакової довжини.
     */
    public List<String> splitIntoBlocks(String text, int blocks) {
        List<String> result = new ArrayList<>();
        if (text == null) text = "";
        int len = text.length();
        // довжина блоку — округлення вгору, щоб усі символи помістились
        int blockLen = (int) Math.ceil((double) len / blocks);
        if (blockLen < 1) blockLen = 1;

        for (int i = 0; i < blocks; i++) {
            int from = i * blockLen;
            int to   = Math.min(from + blockLen, len);
            String part = (from < len) ? text.substring(from, to) : "";
            // доповнюємо пробілами до blockLen (незначущі пробіли)
            StringBuilder sb = new StringBuilder(part);
            while (sb.length() < blockLen) sb.append(' ');
            result.add(sb.toString());
        }
        return result;
    }

    /** Сума кодів символів рядка (ключ → ціле число), за Лекцією 4. */
    private long sumOfCodes(String block) {
        long s = 0;
        for (int i = 0; i < block.length(); i++) s += block.charAt(i);
        return s;
    }

    private void addBlockTable(List<String> steps, List<String> blocks) {
        steps.add("Поділ на " + blocks.size() + " блоків (рівні, зліва направо, доповнення пробілами):");
        for (int i = 0; i < blocks.size(); i++) {
            String b = blocks.get(i);
            steps.add(String.format("  Блок %d: \"%s\"  (сума кодів = %d)",
                    i + 1, b, sumOfCodes(b)));
        }
        steps.add("─".repeat(70));
    }

    // ════════════════════════════════════════════════════════════════
    // МЕТОД 1 — Контрольних сум (XOR, поздовжній контроль парності)
    // ════════════════════════════════════════════════════════════════

    public CipherResult checksumXor(String text, int blocks) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть повідомлення для хешування");

        List<String> steps = new ArrayList<>();
        steps.add("══ МЕТОД КОНТРОЛЬНИХ СУМ (XOR, поздовжній контроль парності) ══");
        steps.add("Формула: Cᵢ = b_i1 ⊕ b_i2 ⊕ … ⊕ b_im  (XOR по позиціях блоків)");
        steps.add("─".repeat(70));

        List<String> blockList = splitIntoBlocks(text, blocks);
        addBlockTable(steps, blockList);

        int blockLen = blockList.get(0).length();

        // XOR кодів символів по кожній позиції (стовпці таблиці блоків)
        int[] hashCodes = new int[blockLen];
        for (int pos = 0; pos < blockLen; pos++) {
            int x = 0;
            for (String b : blockList) x ^= b.charAt(pos);
            hashCodes[pos] = x;
        }

        steps.add("XOR по позиціях (стовпцях):");
        StringBuilder hex = new StringBuilder();
        StringBuilder dec = new StringBuilder();
        for (int pos = 0; pos < blockLen; pos++) {
            StringBuilder calc = new StringBuilder();
            for (int j = 0; j < blockList.size(); j++) {
                if (j > 0) calc.append(" ⊕ ");
                calc.append((int) blockList.get(j).charAt(pos));
            }
            steps.add(String.format("  Позиція %d: %s = %d", pos + 1, calc, hashCodes[pos]));
            hex.append(String.format("%02X", hashCodes[pos] & 0xFF));
            if (pos > 0) dec.append(",");
            dec.append(hashCodes[pos]);
        }
        steps.add("─".repeat(70));
        steps.add("Хеш (десяткові коди позицій): " + dec);
        steps.add("Хеш (hex): " + hex);

        return CipherResult.success(hex.toString(), steps);
    }

    // ════════════════════════════════════════════════════════════════
    // МЕТОД 2 — Середніх квадратів (остання+передостання цифри, XOR)
    // ════════════════════════════════════════════════════════════════

    public CipherResult midSquare(String text, int blocks) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть повідомлення для хешування");

        List<String> steps = new ArrayList<>();
        steps.add("══ МЕТОД СЕРЕДНІХ КВАДРАТІВ ══");
        steps.add("Варіант 6: беремо ОСТАННЮ та ПЕРЕДОСТАННЮ цифри квадрата; об'єднання — XOR");
        steps.add("─".repeat(70));

        List<String> blockList = splitIntoBlocks(text, blocks);
        addBlockTable(steps, blockList);

        steps.add(String.format("%-10s %-8s %-12s %-18s %-8s",
                "Блок", "key", "key²", "ост.+передост.", "порція"));
        steps.add("─".repeat(70));

        int acc = 0;
        for (int i = 0; i < blockList.size(); i++) {
            long key = sumOfCodes(blockList.get(i));
            long sq  = key * key;
            String sqStr = String.valueOf(sq);

            // остання та передостання цифри квадрата
            char last = sqStr.charAt(sqStr.length() - 1);
            char prev = sqStr.length() >= 2 ? sqStr.charAt(sqStr.length() - 2) : '0';
            // порція = двозначне число "передостання остання"
            int portion = (prev - '0') * 10 + (last - '0');

            acc ^= portion; // міжблочне об'єднання XOR

            steps.add(String.format("%-10s %-8d %-12d %-18s %-8d",
                    "Блок " + (i + 1), key, sq, "" + prev + last, portion));
        }
        steps.add("─".repeat(70));
        steps.add("Хеш (XOR порцій усіх блоків): " + acc);

        return CipherResult.success(String.valueOf(acc), steps);
    }

    // ════════════════════════════════════════════════════════════════
    // МЕТОД 3 — Модульне хешування (метод ділення), m = 29
    // ════════════════════════════════════════════════════════════════

    public CipherResult modular(String text, int blocks, long mod) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть повідомлення для хешування");
        if (mod < 2)
            return CipherResult.error("Модуль m має бути ≥ 2");

        List<String> steps = new ArrayList<>();
        steps.add("══ МОДУЛЬНЕ ХЕШУВАННЯ (метод ділення) ══");
        steps.add("Формула: h(key) = key mod m,  m = " + mod);
        steps.add("─".repeat(70));

        List<String> blockList = splitIntoBlocks(text, blocks);
        addBlockTable(steps, blockList);

        steps.add(String.format("%-10s %-10s %-16s", "Блок", "key", "key mod " + mod));
        steps.add("─".repeat(70));

        // Загальний ключ повідомлення = сума кодів усіх символів
        long totalKey = sumOfCodes(text);
        StringBuilder perBlock = new StringBuilder();
        for (int i = 0; i < blockList.size(); i++) {
            long key = sumOfCodes(blockList.get(i));
            long h = ((key % mod) + mod) % mod;
            if (i > 0) perBlock.append(",");
            perBlock.append(h);
            steps.add(String.format("%-10s %-10d %-16d", "Блок " + (i + 1), key, h));
        }
        long totalHash = ((totalKey % mod) + mod) % mod;
        steps.add("─".repeat(70));
        steps.add("Сумарний ключ повідомлення (сума всіх кодів): " + totalKey);
        steps.add("Хеш повідомлення: " + totalKey + " mod " + mod + " = " + totalHash);
        steps.add("Хеші блоків: " + perBlock);

        return CipherResult.success(String.valueOf(totalHash), steps);
    }

    // ════════════════════════════════════════════════════════════════
    // МЕТОД 4 — Перетворення системи числення, P = 2, Q = 8
    // ════════════════════════════════════════════════════════════════

    public CipherResult radixConvert(String text, int blocks, int p, int q) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть повідомлення для хешування");
        if (p < 2 || q <= p)
            return CipherResult.error("Має бути 2 ≤ P < Q (за умовою Q > P)");

        List<String> steps = new ArrayList<>();
        steps.add("══ МЕТОД ПЕРЕТВОРЕННЯ СИСТЕМИ ЧИСЛЕННЯ ══");
        steps.add("P = " + p + ", Q = " + q);
        steps.add("Ключ (цифри в основі P) інтерпретуємо як число в основі Q, далі — назад у P.");
        steps.add("─".repeat(70));

        List<String> blockList = splitIntoBlocks(text, blocks);
        addBlockTable(steps, blockList);

        // Будуємо ключ як рядок P-кових цифр від суми кодів повідомлення
        long totalKey = sumOfCodes(text);
        String pDigits = Long.toString(totalKey, p);  // запис у системі P
        steps.add("Сумарний ключ (сума кодів) = " + totalKey);
        steps.add("Запис ключа в системі P=" + p + ": " + pDigits);

        // інтерпретуємо ці цифри як число в основі Q
        long valQ = 0;
        for (int i = 0; i < pDigits.length(); i++) {
            int d = pDigits.charAt(i) - '0';
            valQ = valQ * q + d;
        }
        steps.add("Ті самі цифри як число в основі Q=" + q + ": " + valQ);

        // переводимо назад у систему P
        String back = Long.toString(valQ, p);
        steps.add("Представлення " + valQ + " у системі P=" + p + ": " + back);
        steps.add("─".repeat(70));
        steps.add("Хеш-адреса (значення " + valQ + "): " + valQ);

        return CipherResult.success(String.valueOf(valQ), steps);
    }

    // ════════════════════════════════════════════════════════════════
    // МЕТОД 5 — Згортання, розмір адреси = 5
    // ════════════════════════════════════════════════════════════════

    public CipherResult folding(String text, int blocks, int addrSize) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть повідомлення для хешування");
        if (addrSize < 1)
            return CipherResult.error("Розмір адреси має бути ≥ 1");

        List<String> steps = new ArrayList<>();
        steps.add("══ МЕТОД ЗГОРТАННЯ ══");
        steps.add("Розмір адреси = " + addrSize + " цифр. Ключ ділиться на частини по "
                + addrSize + " цифр, частини додаються, перенесення ігнорується.");
        steps.add("─".repeat(70));

        List<String> blockList = splitIntoBlocks(text, blocks);
        addBlockTable(steps, blockList);

        // числовий ключ = конкатенація кодів усіх символів (щоб мати «довгий» ключ)
        StringBuilder keyDigits = new StringBuilder();
        for (int i = 0; i < text.length(); i++) keyDigits.append((int) text.charAt(i));
        String key = keyDigits.toString();
        steps.add("Числовий ключ (конкатенація кодів символів): " + key);

        // ділимо на частини по addrSize цифр зліва направо
        List<String> parts = new ArrayList<>();
        for (int i = 0; i < key.length(); i += addrSize) {
            parts.add(key.substring(i, Math.min(i + addrSize, key.length())));
        }
        steps.add("Частини по " + addrSize + " цифр: " + String.join(" + ", parts));

        // сума частин
        long sum = 0;
        for (String part : parts) sum += Long.parseLong(part);
        steps.add("Сума частин: " + sum);

        // ігноруємо перенесення у старший розряд: лишаємо addrSize молодших цифр
        long mod = (long) Math.pow(10, addrSize);
        long addr = sum % mod;
        steps.add("Ігноруємо перенесення (лишаємо " + addrSize + " молодших цифр): "
                + sum + " mod " + mod + " = " + addr);
        steps.add("─".repeat(70));
        steps.add("Хеш-адреса: " + addr);

        return CipherResult.success(String.valueOf(addr), steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ПЕРЕВІРКА ЦІЛІСНОСТІ (порівняння хешу оригіналу й «підробки»)
    // ════════════════════════════════════════════════════════════════

    /**
     * Перевіряє цілісність: рахує хеш обох текстів обраним методом і порівнює.
     * method: "xor" | "midsquare" | "modular" | "radix" | "folding"
     */
    public CipherResult verifyIntegrity(String original, String suspect, String method,
                                        int blocks, long mod, int p, int q, int addrSize) {
        if (original == null || original.isBlank() || suspect == null || suspect.isBlank())
            return CipherResult.error("Введіть обидва повідомлення (оригінал і отримане)");

        CipherResult h1 = hashBy(method, original, blocks, mod, p, q, addrSize);
        CipherResult h2 = hashBy(method, suspect,  blocks, mod, p, q, addrSize);
        if (!h1.isSuccess()) return h1;
        if (!h2.isSuccess()) return h2;

        String hashOrig    = h1.getOutputText();
        String hashSuspect = h2.getOutputText();
        boolean same = hashOrig.equals(hashSuspect);

        List<String> steps = new ArrayList<>();
        steps.add("══ ПЕРЕВІРКА ЦІЛІСНОСТІ ══");
        steps.add("Метод: " + methodName(method));
        steps.add("Сценарій: оригінал → хеш → передача → отримане → повторний хеш → порівняння.");
        steps.add("─".repeat(70));
        steps.add("КРОК 1 — хеш оригінального повідомлення:");
        steps.add("  \"" + original + "\"  →  " + hashOrig);
        steps.add("─".repeat(70));
        steps.add("КРОК 2 — повторне обчислення хешу отриманого повідомлення:");
        steps.add("  \"" + suspect + "\"  →  " + hashSuspect);
        steps.add("─".repeat(70));
        steps.add("КРОК 3 — порівняння хешів:");
        steps.add(same
                ? "  " + hashOrig + " = " + hashSuspect + "  →  хеші збігаються."
                : "  " + hashOrig + " ≠ " + hashSuspect + "  →  хеші різні.");
        steps.add(same
                ? "✓ Цілісність підтверджена — повідомлення не змінювалося."
                : "✗ Цілісність порушена — повідомлення було змінено (підробка).");

        // Самодостатній підсумок: обидва хеші + висновок (видно без покрокового блоку)
        String verdict = same ? "Цілісність підтверджена." : "Цілісність порушена.";
        String out = "Хеш оригіналу: " + hashOrig
                + "\nХеш отриманого повідомлення: " + hashSuspect
                + "\nВисновок: " + verdict;
        return CipherResult.success(out, steps);
    }

    /** Диспетчер: рахує хеш обраним методом. */
    public CipherResult hashBy(String method, String text,
                               int blocks, long mod, int p, int q, int addrSize) {
        switch (method == null ? "" : method.toLowerCase()) {
            case "xor":       return checksumXor(text, blocks);
            case "midsquare": return midSquare(text, blocks);
            case "modular":   return modular(text, blocks, mod);
            case "radix":     return radixConvert(text, blocks, p, q);
            case "folding":   return folding(text, blocks, addrSize);
            default:          return CipherResult.error("Невідомий метод: " + method);
        }
    }

    private String methodName(String method) {
        switch (method == null ? "" : method.toLowerCase()) {
            case "xor":       return "Контрольних сум (XOR)";
            case "midsquare": return "Середніх квадратів";
            case "modular":   return "Модульне хешування (ділення)";
            case "radix":     return "Перетворення системи числення";
            case "folding":   return "Згортання";
            default:          return method;
        }
    }
}
