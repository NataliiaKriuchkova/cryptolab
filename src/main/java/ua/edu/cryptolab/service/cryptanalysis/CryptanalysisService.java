// src/main/java/ua/edu/cryptolab/service/cryptanalysis/CryptanalysisService.java
package ua.edu.cryptolab.service.cryptanalysis;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherResult;

import java.util.*;

/**
 * CryptanalysisService — Основи криптоаналізу, Лабораторна робота №10 (варіант 6).
 *
 * Три розділи (за Лекцією 1 та методичкою):
 *   1) Шифр простої заміни (англ. літери → двозначні числа) + частотний криптоаналіз.
 *   2) Шифр простого пересування (перестановка літер слова) + криптоаналіз перебором.
 *   3) Шифр табличного (вертикального/стовпцевого) пересування + криптоаналіз за біграмами.
 *
 * Параметри варіанту 6:
 *   Розділ 1: алфавіт похідного — англійський; алфавіт шифротексту — двозначні числа.
 *   Розділ 2: 6 слів, розміри 3, 4, 5, 4, 3, 2.
 *   Розділ 3: розмір таблиці пересувань = 7 стовпців.
 *
 * Аналізатор (розділи 1, 3): авто-гіпотеза за частотами + ручне коригування таблиці.
 * Завдання * : обчислення похибки частот (відхилення спостережених частот від еталонних).
 */
@Service
public class CryptanalysisService {

    // ── Еталонні частоти англійських літер (методичка, варіант 6) ────
    public static final Map<Character, Double> ENG_FREQ = new LinkedHashMap<>();
    static {
        double[] f = {0.0804,0.0154,0.0306,0.0399,0.1251,0.0230,0.0196,0.0549,
                0.0726,0.0016,0.0067,0.0414,0.0253,0.0709,0.0760,0.0200,0.0011,
                0.0612,0.0654,0.0925,0.0271,0.0099,0.0192,0.0019,0.0173,0.0001};
        String a = "abcdefghijklmnopqrstuvwxyz";
        for (int i = 0; i < a.length(); i++) ENG_FREQ.put(a.charAt(i), f[i]);
    }

    // ── Еталонні частоти українських літер (методичка) ───────────────
    public static final Map<Character, Double> UKR_FREQ = new LinkedHashMap<>();
    static {
        // а б в г ґ д е є ж з и і ї й к л м н о п р с т у ф х ц ч ш щ ь ю я (+пробіл)
        Object[][] f = {
                {'А',0.062},{'Б',0.014},{'В',0.038},{'Г',0.013},{'Ґ',0.001},{'Д',0.025},
                {'Е',0.072},{'Є',0.006},{'Ж',0.007},{'З',0.016},{'И',0.062},{'І',0.062},
                {'Ї',0.003},{'Й',0.010},{'К',0.028},{'Л',0.035},{'М',0.026},{'Н',0.053},
                {'О',0.090},{'П',0.023},{'Р',0.040},{'С',0.045},{'Т',0.053},{'У',0.021},
                {'Ф',0.002},{'Х',0.009},{'Ц',0.004},{'Ч',0.012},{'Ш',0.006},{'Щ',0.003},
                {'Ь',0.014},{'Ю',0.006},{'Я',0.018},{' ',0.174}
        };
        for (Object[] row : f) UKR_FREQ.put((Character) row[0], (Double) row[1]);
    }

    // ── Частоти біграм української мови (методичка, лаб. №10, стор. 4–7) ──
    // Рядок — перша літера, стовпець — друга літера (зі словами + пробіл).
    // Зберігаємо як Map<String,Double> де ключ — "АБ", "АВ" тощо.
    public static final Map<String, Double> UKR_BIGRAM = new HashMap<>();
    static {
        // Дані з таблиці методички (обрані найзначущі; решта ≈ 0)
        String[] cols1 = {"А","Б","В","Г","Ґ","Д","Е","Є","Ж"};
        double[][] data1 = {
                // рядки: А Б В Г Д Е Є Ж З И І Ї Й К Л М Н О П Р С Т У Ф Х Ц Ч Ш Щ Ь Ю Я _
                {0.0000,0.0010,0.0030,0.0013,0.0000,0.0019,0.0000,0.0015,0.0008},
                {0.0014,0.0000,0.0001,0.0001,0.0000,0.0000,0.0013,0.0002,0.0000},
                {0.0068,0.0000,0.0002,0.0000,0.0000,0.0008,0.0017,0.0000,0.0004},
                {0.0020,0.0000,0.0000,0.0000,0.0000,0.0000,0.0002,0.0000,0.0000},
                {0.0000,0.0000,0.0000,0.0000,0.0000,0.0000,0.0000,0.0000,0.0000},
                {0.0021,0.0003,0.0005,0.0001,0.0000,0.0001,0.0019,0.0000,0.0008},
                {0.0003,0.0004,0.0009,0.0006,0.0000,0.0016,0.0000,0.0000,0.0010},
                {0.0000,0.0000,0.0001,0.0000,0.0000,0.0002,0.0000,0.0000,0.0000},
                {0.0008,0.0000,0.0000,0.0000,0.0000,0.0001,0.0021,0.0000,0.0000},
        };
        String[] rows = {"А","Б","В","Г","Ґ","Д","Е","Є","Ж"};
        for (int r = 0; r < rows.length; r++)
            for (int c = 0; c < cols1.length; c++)
                if (data1[r][c] > 0) UKR_BIGRAM.put(rows[r]+cols1[c], data1[r][c]);

        // Найчастіші біграми (з усіх сторінок таблиці методички)
        String[][] top = {
                {"НА","ВА","НО","РО","ТО","ДО","НІ","НЕ","ТА","СТ","ПР","КО","МО","ЛА","РА"},
                {"ТИ","ВИ","НИ","ЩО","ЦІ","КИ","ЛИ","НУ","ЄТ","АТ","АН","АЛ","ОВ","ОС","ОМ"},
        };
        double[] topF = {
                0.0118,0.0115,0.0115,0.0096,0.0095,0.0090,0.0089,0.0087,0.0080,0.0070,0.0071,0.0070,0.0065,0.0065,0.0057,
                0.0053,0.0053,0.0051,0.0044,0.0046,0.0048,0.0047,0.0040,0.0037,0.0035,0.0033,0.0031,0.0030,0.0028,0.0025,
        };
        int idx = 0;
        for (String[] row : top)
            for (String bg : row)
                UKR_BIGRAM.merge(bg, topF[idx++], Double::max);
    }


    public static final String ENG_ALPHABET = "abcdefghijklmnopqrstuvwxyz";
    public static final String UKR_ALPHABET = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";

    // ════════════════════════════════════════════════════════════════
    // РОЗДІЛ 1 — ПРОСТА ЗАМІНА (англ. літери → двозначні числа)
    // ════════════════════════════════════════════════════════════════

    /**
     * Будує таблицю заміни: літера → двозначне число.
     * За замовчуванням a→10, b→11, … z→35 (зсув на 10).
     */
    public Map<Character, String> buildSubstitutionTable(int base) {
        Map<Character, String> t = new LinkedHashMap<>();
        for (int i = 0; i < ENG_ALPHABET.length(); i++)
            t.put(ENG_ALPHABET.charAt(i), String.valueOf(base + i));
        return t;
    }

    /** Шифрує текст простою заміною: кожна літера → двозначне число, через пробіл. */
    public CipherResult substitutionEncrypt(String text, int base) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть текст для шифрування");

        Map<Character, String> table = buildSubstitutionTable(base);
        List<String> steps = new ArrayList<>();
        steps.add("══ ШИФР ПРОСТОЇ ЗАМІНИ (англ. → двозначні числа) ══");
        steps.add("Таблиця заміни (літера → код):");
        StringBuilder tab = new StringBuilder();
        for (Map.Entry<Character, String> e : table.entrySet())
            tab.append(e.getKey()).append("→").append(e.getValue()).append("  ");
        steps.add("  " + tab.toString().trim());
        steps.add("─".repeat(70));

        StringBuilder ct = new StringBuilder();
        String lower = text.toLowerCase();
        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            if (table.containsKey(c)) tokens.add(table.get(c));
            else if (c == ' ' || c == '\n') tokens.add("/"); // роздільник слів
            // інші символи пропускаємо
        }
        ct.append(String.join(" ", tokens));
        steps.add("Шифротекст (коди через пробіл, / — пробіл/новий рядок):");
        steps.add("  " + ct);

        return CipherResult.success(ct.toString(), steps);
    }

    /**
     * Частотний криптоаналіз шифру заміни.
     * Рахує частоти кодів, ранжує, зіставляє з еталонними частотами англ. літер.
     * manualMap (необов'язково) — ручні корективи "код=літера;код=літера".
     */
    public CipherResult substitutionAnalyze(String cipher, String manualMap) {
        if (cipher == null || cipher.isBlank())
            return CipherResult.error("Введіть шифротекст для аналізу");

        List<String> steps = new ArrayList<>();
        steps.add("══ ЧАСТОТНИЙ КРИПТОАНАЛІЗ (проста заміна) ══");

        // розбираємо токени
        String[] raw = cipher.trim().split("\\s+");
        List<String> codes = new ArrayList<>();
        for (String t : raw) if (!t.equals("/")) codes.add(t);

        // частоти кодів
        Map<String, Integer> cnt = new LinkedHashMap<>();
        for (String c : codes) cnt.merge(c, 1, Integer::sum);
        int total = codes.size();

        Map<String, Double> obs = new LinkedHashMap<>();
        for (Map.Entry<String, Integer> e : cnt.entrySet())
            obs.put(e.getKey(), (double) e.getValue() / total);

        // ранжуємо коди за спостереженою частотою
        List<String> codesRanked = new ArrayList<>(obs.keySet());
        codesRanked.sort((a, b) -> Double.compare(obs.get(b), obs.get(a)));

        // ранжуємо англ. літери за еталоном
        List<Character> engRanked = new ArrayList<>(ENG_FREQ.keySet());
        engRanked.sort((a, b) -> Double.compare(ENG_FREQ.get(b), ENG_FREQ.get(a)));

        // авто-гіпотеза: i-й код ↔ i-та літера
        Map<String, Character> guess = new LinkedHashMap<>();
        for (int i = 0; i < codesRanked.size() && i < engRanked.size(); i++)
            guess.put(codesRanked.get(i), engRanked.get(i));

        // ручні корективи
        if (manualMap != null && !manualMap.isBlank()) {
            for (String pair : manualMap.split("[;,]")) {
                String[] kv = pair.split("=");
                if (kv.length == 2) {
                    String code = kv[0].trim();
                    char letter = kv[1].trim().toLowerCase().charAt(0);
                    guess.put(code, letter);
                }
            }
            steps.add("Застосовано ручні корективи: " + manualMap);
        }

        steps.add("─".repeat(70));
        steps.add(String.format("%-8s %-10s %-12s %-10s", "Код", "К-сть", "Частота", "Гіпотеза"));
        steps.add("─".repeat(70));
        for (String code : codesRanked) {
            steps.add(String.format("%-8s %-10d %-12.4f %-10s",
                    code, cnt.get(code), obs.get(code),
                    guess.getOrDefault(code, '?')));
        }
        steps.add("─".repeat(70));

        // відновлюємо текст за гіпотезою
        StringBuilder plain = new StringBuilder();
        for (String t : raw) {
            if (t.equals("/")) plain.append(' ');
            else plain.append(guess.getOrDefault(t, '?'));
        }
        steps.add("Відновлений текст (за гіпотезою): " + plain);

        return CipherResult.success(plain.toString(), steps);
    }

    // ════════════════════════════════════════════════════════════════
    // РОЗДІЛ 2 — ПРОСТЕ ПЕРЕСУВАННЯ (перестановка літер слова)
    // ════════════════════════════════════════════════════════════════

    /**
     * Генерує тестове повідомлення для варіанту 6 (6 слів розмірів 3,4,5,4,3,2).
     * Використовує вбудований набір українських слів потрібної довжини.
     */
    public String generateTestMessageVariant6() {
        // Словник для кожної довжини (українські слова)
        String[][] wordsByLength = {
                {},  // індекс 0 (не використовується)
                {},  // індекс 1 (не потрібні)
                // довжина 2 (справжні українські двобуквені слова)
                {"МИ", "ТИ", "ВИ", "НА", "ДО", "ЗА", "УЖ", "ВІД", "БИ", "СИ"},
                // довжина 3
                {"ТОП", "МОР", "ВІД", "ТУТ", "САД", "ГАС", "КІМ", "БІГ", "ДІМ", "РІБ"},
                // довжина 4
                {"МОРЕ", "ВОДА", "БІЛЯ", "КВІТ", "ЛІСТ", "СНІГ", "ТИСА", "КОЗА", "ЛИСА", "ОБІД"},
                // довжина 5
                {"КНИГА", "СТІНА", "ВІТЕР", "ЧИСЛО", "ВИДНО", "ЛЮДНА", "СИНІЙ", "РІДКО", "ЦУКЕР", "ЯМКА"},
        };

        java.util.Random rand = new java.util.Random();
        StringBuilder msg = new StringBuilder();

        int[] lengths = {3, 4, 5, 4, 3, 2};
        for (int len : lengths) {
            String word = wordsByLength[len][rand.nextInt(wordsByLength[len].length)];
            msg.append(word);
            msg.append(" ");
        }

        return msg.toString().trim();
    }
    public CipherResult transpositionEncrypt(String text, String permStr) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть текст (6 слів українською мовою)");

        String[] words = text.trim().toUpperCase().split("\\s+");

        // Валідація: рівно 6 слів
        if (words.length != 6)
            return CipherResult.error(String.format(
                    "Помилка: потрібно рівно 6 слів, а введено %d", words.length));

        // Валідація: довжини точно 3, 4, 5, 4, 3, 2
        int[] expectedLengths = {3, 4, 5, 4, 3, 2};
        for (int i = 0; i < 6; i++) {
            if (words[i].length() != expectedLengths[i])
                return CipherResult.error(String.format(
                        "Помилка: слово %d має довжину %d, а потрібно %d\n" +
                                "Вимоги варіанту 6: 3, 4, 5, 4, 3, 2",
                        i + 1, words[i].length(), expectedLengths[i]));
        }

        List<String> steps = new ArrayList<>();
        steps.add("══ ШИФР ПРОСТОГО ПЕРЕСУВАННЯ (варіант 6: 3,4,5,4,3,2) ══");
        steps.add("─".repeat(70));

        List<String> out = new ArrayList<>();
        for (int i = 0; i < words.length; i++) {
            String w = words[i];
            int[] perm = parsePermForLength(permStr, w.length());
            StringBuilder enc = new StringBuilder();
            for (int p : perm) enc.append(w.charAt(p - 1));
            out.add(enc.toString());
            steps.add(String.format("  Слово %d (%d букв):  %-10s (перестановка %s) → %s",
                    i + 1, w.length(), w, Arrays.toString(perm), enc));
        }
        steps.add("─".repeat(70));
        String cipher = String.join(" ", out);
        steps.add("Шифротекст: " + cipher);

        return CipherResult.success(cipher, steps);
    }

    /**
     * Криптоаналіз пересування: для кожного слова генерує ВСІ перестановки без словника.
     * Показує до 20 варіантів на слово, вимірює час для всіх перестановок.
     * Демонструє пункти 2 і 3 методички: перебір перестановок та час розшифрування.
     */
    public CipherResult transpositionAnalyze(String cipher, String ignored) {
        if (cipher == null || cipher.isBlank())
            return CipherResult.error("Введіть шифротекст для аналізу");

        String[] words = cipher.trim().toUpperCase().split("\\s+");

        List<String> steps = new ArrayList<>();
        steps.add("══ КРИПТОАНАЛІЗ ПЕРЕСУВАННЯ (перебір усіх перестановок) ══");
        steps.add("─".repeat(82));

        long startNs = System.nanoTime();
        long totalPerms = 0;

        for (int wordIdx = 0; wordIdx < words.length; wordIdx++) {
            String w = words[wordIdx];

            long wordStartNs = System.nanoTime();
            List<String> allPerms = allPermutations(w);

            // Видаляємо дублікати зі збереженням порядку
            List<String> uniquePerms = new ArrayList<>(new LinkedHashSet<>(allPerms));

            long wordElapsedNs = System.nanoTime() - wordStartNs;
            double wordTimeMs = wordElapsedNs / 1_000_000.0;

            int totalPermsForWord = allPerms.size();
            int uniqueCount = uniquePerms.size();
            totalPerms += uniqueCount;

            steps.add(String.format("Слово %d: '%s' (довжина %d)", wordIdx + 1, w, w.length()));

            // Показати інформацію про теоретичні та унікальні перестановки
            if (totalPermsForWord != uniqueCount)
                steps.add(String.format("  Теоретично: %d! = %d  |  Унікальних перестановок: %d  |  Час аналізу: %.3f мс",
                        w.length(), totalPermsForWord, uniqueCount, wordTimeMs));
            else
                steps.add(String.format("  Унікальних перестановок: %d  |  Час аналізу: %.3f мс",
                        uniqueCount, wordTimeMs));

            int displayCount = Math.min(20, uniquePerms.size());
            if (uniquePerms.size() > 20)
                steps.add(String.format("  Показано перші %d варіантів з %d:", displayCount, uniquePerms.size()));
            else
                steps.add(String.format("  Всі %d варіантів:", displayCount));

            for (int i = 0; i < displayCount; i++)
                steps.add(String.format("    %2d. %s", i + 1, uniquePerms.get(i)));

            steps.add("");  // чистий рядок для читаності
        }

        long totalElapsedNs = System.nanoTime() - startNs;
        double totalTimeMs = totalElapsedNs / 1_000_000.0;

        steps.add("─".repeat(82));
        steps.add(String.format("ЗАГАЛЬНОГО РЕЗУЛЬТАТУ:"));
        steps.add(String.format("  Усього унікальних перестановок: %d", totalPerms));
        steps.add(String.format("  Сумарний час аналізу: %.3f мс", totalTimeMs));
        steps.add("─".repeat(82));

        return CipherResult.success("Аналіз завершений", steps);
    }

    // ════════════════════════════════════════════════════════════════
    // РОЗДІЛ 3 — ТАБЛИЧНЕ (ВЕРТИКАЛЬНЕ) ПЕРЕСУВАННЯ
    // ════════════════════════════════════════════════════════════════

    /** Шифрує вертикальною перестановкою на cols стовпців у заданому порядку (1-based). */
    public CipherResult tableEncrypt(String text, int cols, String orderStr) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть текст для шифрування");
        if (cols < 2) return CipherResult.error("Кількість стовпців ≥ 2");

        List<String> steps = new ArrayList<>();
        steps.add("══ ШИФР ТАБЛИЧНОГО (ВЕРТИКАЛЬНОГО) ПЕРЕСУВАННЯ ══");
        steps.add("Варіант 6: розмір таблиці = " + cols + " стовпців.");

        int[] order = parseOrder(orderStr, cols);
        steps.add("Порядок стовпців (ключ): " + Arrays.toString(order));
        steps.add("─".repeat(70));

        String clean = text.toUpperCase().replaceAll("\\s+", "");
        int rows = (int) Math.ceil((double) clean.length() / cols);
        StringBuilder padded = new StringBuilder(clean);
        while (padded.length() < rows * cols) padded.append('Х'); // доповнення
        String t = padded.toString();

        steps.add("Таблиця (по рядках):");
        for (int r = 0; r < rows; r++)
            steps.add("  " + t.substring(r * cols, (r + 1) * cols));
        steps.add("─".repeat(70));

        // виписуємо стовпці у порядку зростання номера в order
        StringBuilder ct = new StringBuilder();
        Integer[] colIdx = new Integer[cols];
        for (int i = 0; i < cols; i++) colIdx[i] = i;
        Arrays.sort(colIdx, Comparator.comparingInt(i -> order[i]));
        for (int c : colIdx)
            for (int r = 0; r < rows; r++) ct.append(t.charAt(r * cols + c));

        steps.add("Шифротекст (по стовпцях у порядку ключа): " + ct);
        return CipherResult.success(ct.toString(), steps);
    }

    /**
     * Криптоаналіз табличного пересування за частотами біграм української мови.
     * Перебирає перестановки стовпців (для cols ≤ 8 це здійсненно) і оцінює
     * правдоподібність дешифрованого тексту за сумою частот біграм.
     */
    public CipherResult tableAnalyze(String cipher, int cols) {
        if (cipher == null || cipher.isBlank())
            return CipherResult.error("Введіть шифротекст для аналізу");
        if (cols < 2 || cols > 8)
            return CipherResult.error("Аналіз перебором підтримує 2…8 стовпців");

        List<String> steps = new ArrayList<>();
        steps.add("══ КРИПТОАНАЛІЗ ТАБЛИЧНОГО ПЕРЕСУВАННЯ (за біграмами) ══");
        steps.add("Перебір усіх " + factorial(cols) + " (=" + cols + "!) порядків стовпців,");
        steps.add("оцінка правдоподібності за частотами біграм української мови.");
        steps.add("─".repeat(70));

        String ct = cipher.toUpperCase().replaceAll("\\s+", "");
        // Якщо довжина не кратна cols — доповнюємо так само як при шифруванні (символом Х)
        while (ct.length() % cols != 0) ct += "Х";
        int rows = ct.length() / cols;

        // ділимо шифротекст назад на стовпці
        String[] columns = new String[cols];
        for (int i = 0; i < cols; i++)
            columns[i] = ct.substring(i * rows, (i + 1) * rows);

        // перебираємо всі перестановки індексів стовпців
        List<int[]> perms = permutationsOfIndices(cols);
        double bestScore = Double.NEGATIVE_INFINITY;
        String bestText = "";
        int[] bestPerm = null;
        for (int[] p : perms) {
            StringBuilder sb = new StringBuilder();
            for (int r = 0; r < rows; r++)
                for (int c = 0; c < cols; c++)
                    sb.append(columns[p[c]].charAt(r));
            double score = bigramScore(sb.toString());
            if (score > bestScore) { bestScore = score; bestText = sb.toString(); bestPerm = p; }
        }

        steps.add("Найкращий порядок стовпців: " + Arrays.toString(toOneBased(bestPerm)));
        steps.add("Оцінка правдоподібності (сума lg частот біграм): "
                + String.format("%.4f", bestScore));
        steps.add("─".repeat(70));
        steps.add("Відновлений текст: " + bestText);

        return CipherResult.success(bestText, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // ЗАВДАННЯ * — ПОХИБКА ЧАСТОТ
    // ════════════════════════════════════════════════════════════════

    /**
     * Обчислює похибку частот символів тексту відносно еталонних.
     * lang: "eng" або "ukr".
     */
    public CipherResult frequencyError(String text, String lang) {
        if (text == null || text.isBlank())
            return CipherResult.error("Введіть текст для аналізу частот");

        Map<Character, Double> ref = "ukr".equalsIgnoreCase(lang) ? UKR_FREQ : ENG_FREQ;
        String norm = "ukr".equalsIgnoreCase(lang)
                ? text.toUpperCase() : text.toLowerCase();

        Map<Character, Integer> cnt = new LinkedHashMap<>();
        int total = 0;
        for (int i = 0; i < norm.length(); i++) {
            char c = norm.charAt(i);
            if (ref.containsKey(c)) { cnt.merge(c, 1, Integer::sum); total++; }
        }
        if (total == 0) return CipherResult.error("У тексті немає символів обраного алфавіту");

        List<String> steps = new ArrayList<>();
        steps.add("══ ПОХИБКА ЧАСТОТ (" + ("ukr".equalsIgnoreCase(lang) ? "укр." : "англ.") + ") ══");
        steps.add(String.format("%-6s %-12s %-12s %-12s", "Симв", "Спостереж.", "Еталон", "|Δ|"));
        steps.add("─".repeat(60));

        double sumAbs = 0, sumSq = 0;
        int k = 0;
        for (Map.Entry<Character, Double> e : ref.entrySet()) {
            char c = e.getKey();
            double obs = cnt.getOrDefault(c, 0) / (double) total;
            double expected = e.getValue();
            double diff = Math.abs(obs - expected);
            sumAbs += diff; sumSq += diff * diff; k++;
            steps.add(String.format("%-6s %-12.4f %-12.4f %-12.4f",
                    c == ' ' ? "_" : c, obs, expected, diff));
        }
        steps.add("─".repeat(60));
        double mae = sumAbs / k;
        double rmse = Math.sqrt(sumSq / k);
        steps.add(String.format("Середня абсолютна похибка (MAE): %.5f", mae));
        steps.add(String.format("Середньоквадратична похибка (RMSE): %.5f", rmse));

        String out = String.format("MAE = %.5f;  RMSE = %.5f  (n=%d символів)", mae, rmse, total);
        return CipherResult.success(out, steps);
    }

    // ════════════════════════════════════════════════════════════════
    // УТИЛІТИ
    // ════════════════════════════════════════════════════════════════

    private int[] parsePermForLength(String permStr, int len) {
        // якщо задано конкретну перестановку для цієї довжини — беремо, інакше реверс
        if (permStr != null && !permStr.isBlank()) {
            String[] parts = permStr.trim().split("[,;\\s]+");
            if (parts.length == len) {
                int[] p = new int[len];
                try {
                    for (int i = 0; i < len; i++) p[i] = Integer.parseInt(parts[i]);
                    return p;
                } catch (NumberFormatException ignored) { }
            }
        }
        // дефолт: реверс (наочна перестановка)
        int[] p = new int[len];
        for (int i = 0; i < len; i++) p[i] = len - i;
        return p;
    }

    private int[] parseOrder(String orderStr, int cols) {
        if (orderStr != null && !orderStr.isBlank()) {
            String[] parts = orderStr.trim().split("[,;\\s]+");
            if (parts.length == cols) {
                int[] o = new int[cols];
                try {
                    for (int i = 0; i < cols; i++) o[i] = Integer.parseInt(parts[i]);
                    return o;
                } catch (NumberFormatException ignored) { }
            }
        }
        int[] o = new int[cols];
        for (int i = 0; i < cols; i++) o[i] = i + 1;
        return o;
    }

    private List<String> allPermutations(String s) {
        List<String> res = new ArrayList<>();
        permute(s.toCharArray(), 0, res);
        return res;
    }

    private void permute(char[] a, int k, List<String> res) {
        if (k == a.length) { res.add(new String(a)); return; }
        for (int i = k; i < a.length; i++) {
            char t = a[k]; a[k] = a[i]; a[i] = t;
            permute(a, k + 1, res);
            t = a[k]; a[k] = a[i]; a[i] = t;
        }
    }

    private List<int[]> permutationsOfIndices(int n) {
        List<int[]> res = new ArrayList<>();
        int[] idx = new int[n];
        for (int i = 0; i < n; i++) idx[i] = i;
        permuteIdx(idx, 0, res);
        return res;
    }

    private void permuteIdx(int[] a, int k, List<int[]> res) {
        if (k == a.length) { res.add(a.clone()); return; }
        for (int i = k; i < a.length; i++) {
            int t = a[k]; a[k] = a[i]; a[i] = t;
            permuteIdx(a, k + 1, res);
            t = a[k]; a[k] = a[i]; a[i] = t;
        }
    }

    /** Оцінка правдоподібності тексту за реальними частотами біграм укр. мови. */
    private double bigramScore(String text) {
        double score = 0;
        for (int i = 0; i < text.length() - 1; i++) {
            String bg = "" + text.charAt(i) + text.charAt(i + 1);
            // спочатку шукаємо реальну частоту біграми
            Double freq = UKR_BIGRAM.get(bg);
            if (freq != null && freq > 0) {
                score += Math.log10(freq);
            } else {
                // якщо біграма не знайдена — використовуємо добуток уніграм як fallback
                double fa = UKR_FREQ.getOrDefault(text.charAt(i), 0.001);
                double fb = UKR_FREQ.getOrDefault(text.charAt(i + 1), 0.001);
                score += Math.log10(fa * fb + 1e-9);
            }
        }
        return score;
    }

    private long factorial(int n) {
        long f = 1;
        for (int i = 2; i <= n; i++) f *= i;
        return f;
    }

    private int[] toOneBased(int[] a) {
        if (a == null) return new int[0];
        int[] r = new int[a.length];
        for (int i = 0; i < a.length; i++) r[i] = a[i] + 1;
        return r;
    }
}
