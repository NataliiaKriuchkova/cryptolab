// src/main/java/ua/edu/cryptolab/service/cipher/LfsrService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.ArrayList;
import java.util.List;

/**
 * LFSR (Linear Feedback Shift Register) — Регістр зсуву з лінійним зворотним зв'язком.
 * Лабораторна робота №4, Варіант 6.
 *
 * Варіант 6: поліном x¹² + x⁶ + x⁴ + x + 1
 * Зв'язки (позиції зворотного зв'язку, нумерація з 0): біти 12, 6, 4, 1, 0
 * Нові вхідний біт: b_new = b[11] ⊕ b[5] ⊕ b[3] ⊕ b[0] (нумерація з 0 від старшого до молодшого)
 *
 * Алгоритм на кожному кроці:
 *   1. Виводити молодший (правий) біт регістру — це біт гами
 *   2. Обчислити новий вхідний біт = XOR вибраних позицій
 *   3. Зсунути регістр вправо на 1 позицію
 *   4. Вставити новий біт у крайню ліву (старшу) позицію
 *
 * Шифрування / дешифрування (симетрично): C_i = P_i XOR gamma_i (по байтах)
 *
 * Режими (request.mode):
 *   "encrypt" — шифрування тексту
 *   "decrypt" — дешифрування тексту
 *   "analyze" — дослідження РСЛЗЗ (пункт 2 завдання)
 */
@Service("lfsrService")
public class LfsrService implements CipherService {

    // ── Варіант 6: x¹² + x⁶ + x⁴ + x + 1 ──────────────────────────────────
    // Ступені полінома крім x^0 і x^n: 12, 6, 4, 1
    // В регістрі довжиною n=12 позиції нумеруються [0..11] від старшого до молодшого.
    // Новий вхідний біт: b[11] ⊕ b[5] ⊕ b[3] ⊕ b[0]
    // (позиції = n - ступінь: 12-1=11, 12-6=6→5 некоректно; детальніше нижче)
    //
    // Поліном: x^12 + x^6 + x^4 + x^1 + 1
    // Регістр: [b11, b10, b9, b8, b7, b6, b5, b4, b3, b2, b1, b0]  (b11=старший, b0=молодший)
    // Вхідний біт рахується як XOR позицій, що відповідають ненульовим коефіцієнтам КРІМ x^0 і x^n:
    //   ступінь 1  → позиція b1  (індекс 1 з правого краю, тобто index 1)
    //   ступінь 4  → позиція b4  (індекс 4 з правого краю)
    //   ступінь 6  → позиція b6  (індекс 6 з правого краю)
    //   ступінь 12 → позиція b11 (старший біт, виходить за межі, тому: новий=XOR зв'язків)
    //
    // Стандартна конвенція (Галуа ЛРЗЗ): нумерація зліва направо b[0]..b[n-1]:
    //   новий вхідний біт b_in = b[n-1] ⊕ b[n-1-5] ⊕ b[n-1-3] ⊕ b[n-1-11]
    //   = b[11] ⊕ b[6] ⊕ b[8] ... (плутанина через різні конвенції)
    //
    // Використовуємо просту зрозумілу конвенцію: масив int[] reg[0..n-1],
    // reg[0] = найстарший (лівий) біт, reg[n-1] = молодший (правий, вихідний).
    // Зворотній зв'язок за ступенями полінома:
    //   b_new = reg[n - 6] XOR reg[n - 4] XOR reg[n - 1] XOR reg[n - 12+1-1] ...
    //
    // Найпростіша і однозначна інтерпретація: тапи = ступені - 1 у 0-індексації зліва:
    //   x^12 → tap = індекс 0 (найстарший, це і є вихід зворотного зв'язку)
    //   x^6  → tap = 12 - 6 = 6
    //   x^4  → tap = 12 - 4 = 8
    //   x^1  → tap = 12 - 1 = 11  (молодший, він же вихідний)
    //
    // b_new = reg[0] XOR reg[6] XOR reg[8] XOR reg[11]
    // Цей новий біт вставляємо зліва після зсуву вправо.

    private static final int REGISTER_LENGTH = 12; // n=12 (ступінь полінома)

    // Індекси тапів (0-based, зліва направо): з полінома x^12 + x^6 + x^4 + x^1 + 1
    // Тап для x^k → індекс = 12 - k  (але x^12 → використовуємо reg[0], x^0 → константа 1)
    private static final int[] TAPS = {0, 6, 8, 11};
    // 12-12=0, 12-6=6, 12-4=8, 12-1=11

    // Для відображення у теоретичній довідці
    private static final String POLYNOMIAL = "x¹² + x⁶ + x⁴ + x + 1";
    private static final String FEEDBACK_FORMULA = "b_new = reg[0] ⊕ reg[6] ⊕ reg[8] ⊕ reg[11]";

    @Override
    public String getName() { return "РСЛЗЗ (LFSR) — Варіант 6"; }

    @Override
    public String getDescription() {
        return "Регістр зсуву з лінійним зворотним зв'язком. Поліном: " + POLYNOMIAL;
    }

    @Override
    public String validate(CipherRequest request) {
        String state = request.getInputText();
        if (state == null || state.isBlank())
            return "Введіть початковий стан регістру (бінарний рядок)";
        String cleaned = state.trim().replaceAll("[^01]", "");
        if (cleaned.isEmpty())
            return "Початковий стан повинен містити тільки 0 та 1";
        if (cleaned.length() > REGISTER_LENGTH)
            return "Початковий стан не повинен перевищувати " + REGISTER_LENGTH + " біт";
        if (cleaned.equals("0".repeat(cleaned.length())))
            return "Початковий стан регістру не може бути всіма нулями (нульовий стан)";
        return null;
    }

    // ==================================================
    // ENCRYPT — пункт 1 завдання
    // ==================================================

    @Override
    public CipherResult encrypt(CipherRequest request) {
        return crypt(request, "ШИФРУВАННЯ");
    }

    // ==================================================
    // DECRYPT — пункт 3 завдання (симетричний XOR)
    // ==================================================

    @Override
    public CipherResult decrypt(CipherRequest request) {
        return crypt(request, "ДЕШИФРУВАННЯ");
    }

    // ==================================================
    // ANALYZE — пункт 2 завдання (зі *)
    // ==================================================

    public CipherResult analyze(CipherRequest request) {
        // Витягуємо початковий стан
        String stateStr = request.getInputText();
        if (stateStr == null || stateStr.isBlank())
            return CipherResult.error("Введіть початковий стан регістру");

        int[] reg = parseState(stateStr.trim());
        if (reg == null)
            return CipherResult.error("Початковий стан повинен містити тільки 0 та 1");

        int n = REGISTER_LENGTH;
        List<String> steps = new ArrayList<>();

        steps.add("══ ДОСЛІДЖЕННЯ РСЛЗЗ ══");
        steps.add("Поліном зв'язків: " + POLYNOMIAL);
        steps.add("Формула: " + FEEDBACK_FORMULA);
        steps.add("Початковий стан: " + stateToString(reg));
        steps.add("─".repeat(60));

        // ── Генерація послідовності до знаходження циклу ────────────
        steps.add("КРОК 1 — Генерація послідовності та визначення періоду:");
        steps.add("");
        steps.add(String.format("%-5s %-16s %-10s %-12s", "Крок", "Стан регістру", "Вих.біт", "Вх.біт (new)"));
        steps.add("─".repeat(60));

        int[] initState = reg.clone();
        int maxSteps = (1 << Math.min(n, 20)) + 5; // не більше 2^n + запас
        List<String> gammaBits = new ArrayList<>();
        int period = -1;
        int[] currentReg = reg.clone();

        for (int step = 0; step < maxSteps; step++) {
            int outputBit = currentReg[n - 1]; // молодший правий
            int newBit = computeNewBit(currentReg);
            String stateStr2 = stateToString(currentReg);

            if (step < 50) { // показуємо перші 50 рядків у таблиці
                steps.add(String.format("%-5d %-16s %-10d %-12d",
                        step, stateStr2, outputBit, newBit));
            } else if (step == 50) {
                steps.add("... (показано перші 50 кроків)");
            }

            gammaBits.add(String.valueOf(outputBit));
            shiftRight(currentReg, newBit);

            // Перевірка повернення до початкового стану → знайшли період
            if (statesEqual(currentReg, initState)) {
                period = step + 1;
                break;
            }
        }

        steps.add("─".repeat(60));

        // ── Результат пошуку периоду ─────────────────────────────────
        steps.add("КРОК 2 — Визначення періоду:");
        if (period > 0) {
            int maxPeriod = (1 << n) - 1; // 2^n - 1
            steps.add("Знайдений період T = " + period);
            steps.add("Максимально можливий період: 2^" + n + " - 1 = " + maxPeriod);
            if (period == maxPeriod) {
                steps.add("✓ РСЛЗЗ має МАКСИМАЛЬНИЙ період (M-послідовність)!");
                steps.add("  Поліном є примітивним над GF(2).");
            } else {
                steps.add("⚠ Період не максимальний. Поліном може бути не примітивним.");
            }
        } else {
            steps.add("⚠ Період не знайдений за " + maxSteps + " кроків.");
        }
        steps.add("─".repeat(60));

        // ── Генерована послідовність ─────────────────────────────────
        String gammaStr = String.join("", gammaBits);
        int actualLen = period > 0 ? period : gammaBits.size();
        String seqDisplay = gammaStr.substring(0, Math.min(actualLen, 64));

        steps.add("КРОК 3 — Згенерована послідовність (перші " + Math.min(actualLen, 64) + " біт):");
        steps.add(seqDisplay + (actualLen > 64 ? "..." : ""));
        steps.add("Довжина відображеної послідовності: " + Math.min(actualLen, 64) + " біт");
        steps.add("─".repeat(60));

        // ── Аналіз властивостей (тільки для одного повного циклу) ───
        String onePeriod = period > 0 ? gammaStr.substring(0, period) : gammaStr;
        int periodLen = onePeriod.length();

        steps.add("КРОК 4 — Аналіз властивостей послідовності (один повний період):");
        steps.add("");

        // Збалансованість — кількість 0 і 1
        long ones = onePeriod.chars().filter(c -> c == '1').count();
        long zeros = periodLen - ones;
        steps.add("4.1 ЗБАЛАНСОВАНІСТЬ:");
        steps.add("    Одиниць: " + ones + "  |  Нулів: " + zeros + "  |  Всього: " + periodLen);
        double balance = (double) ones / periodLen;
        steps.add(String.format("    Частка одиниць: %.4f (ідеально = 0.5)", balance));
        if (period > 0 && ones == zeros + 1) {
            steps.add("    ✓ Збалансована (одиниць на 1 більше ніж нулів — властивість M-послідовності)");
        } else if (Math.abs(balance - 0.5) < 0.05) {
            steps.add("    ✓ Практично збалансована");
        } else {
            steps.add("    ⚠ Незбалансована (відхилення від 0.5 = " +
                    String.format("%.4f", Math.abs(balance - 0.5)) + ")");
        }
        steps.add("");

        // Серії (run properties) — властивість циклічності
        steps.add("4.2 СЕРІЇ (циклічність):");
        int[] runCounts = new int[Math.min(periodLen + 1, 20)]; // runCounts[k] = кількість серій довжини k
        int runLen = 1;
        int totalRuns = 1;
        for (int i = 1; i < periodLen; i++) {
            if (onePeriod.charAt(i) == onePeriod.charAt(i - 1)) {
                runLen++;
            } else {
                if (runLen < runCounts.length) runCounts[runLen]++;
                totalRuns++;
                runLen = 1;
            }
        }
        if (runLen < runCounts.length) runCounts[runLen]++;

        steps.add("    Загальна кількість серій: " + totalRuns);
        StringBuilder runsInfo = new StringBuilder("    Довжини серій: ");
        for (int k = 1; k < runCounts.length; k++) {
            if (runCounts[k] > 0) runsInfo.append("довж.").append(k).append("=").append(runCounts[k]).append("  ");
        }
        steps.add(runsInfo.toString().trim());

        // Для M-послідовності: серій довжини k рівно 2^(n-k-1) (для k < n)
        if (period > 0 && period == (1 << n) - 1) {
            steps.add("    Очікувані серії M-послідовності:");
            for (int k = 1; k <= Math.min(n - 1, 6); k++) {
                int expected = Math.max(1, 1 << (n - k - 1));
                steps.add("      довжина " + k + ": очікується " + expected + ", фактично " + runCounts[k]);
            }
        }
        steps.add("");

        // Автокореляція — властивість 2-рівневої кореляції
        steps.add("4.3 АВТОКОРЕЛЯЦІЯ (перші 10 зсувів):");
        steps.add("    Для M-послідовності: R(0)=1, R(τ)=-1/T при τ≠0");
        steps.add(String.format("    %-8s %-12s %-10s", "Зсув τ", "C(τ)", "Нормована"));
        steps.add("    " + "─".repeat(35));

        int[] seq = new int[periodLen];
        for (int i = 0; i < periodLen; i++) seq[i] = onePeriod.charAt(i) == '1' ? 1 : -1;

        for (int tau = 0; tau <= Math.min(9, periodLen - 1); tau++) {
            int corr = 0;
            for (int i = 0; i < periodLen; i++) {
                corr += seq[i] * seq[(i + tau) % periodLen];
            }
            double normCorr = (double) corr / periodLen;
            String mark = (tau == 0) ? "← R(0)=1 ✓" :
                    (Math.abs(corr + 1) < 2 ? "← R≈-1/T ✓" : "");
            steps.add(String.format("    %-8d %-12d %-10.4f %s", tau, corr, normCorr, mark));
        }
        steps.add("─".repeat(60));

        // ── Рівномірність (критерій χ²) ─────────────────────────────
        steps.add("КРОК 5 — Перевірка рівномірності (критерій χ²):");
        steps.add("");

        // Ділимо послідовність на блоки по 4 біти → 16 можливих значень
        int blockSize = 4;
        int[] freq = new int[1 << blockSize]; // 16 можливих значень
        int blocks = periodLen / blockSize;

        if (blocks > 0) {
            for (int i = 0; i < blocks; i++) {
                int val = 0;
                for (int j = 0; j < blockSize; j++) {
                    val = (val << 1) | (onePeriod.charAt(i * blockSize + j) - '0');
                }
                freq[val]++;
            }

            double expectedFreq = (double) blocks / (1 << blockSize);
            double chi2 = 0;
            for (int v = 0; v < (1 << blockSize); v++) {
                chi2 += Math.pow(freq[v] - expectedFreq, 2) / expectedFreq;
            }

            steps.add("    Блоків по " + blockSize + " біти: " + blocks);
            steps.add(String.format("    Очікувана частота кожного значення: %.2f", expectedFreq));
            steps.add(String.format("    Критерій χ² = %.4f", chi2));
            // Критичне значення χ² для 15 ступенів свободи та p=0.05: 24.996
            double chi2Critical = 24.996;
            steps.add("    Критичне значення χ²(15, 0.05) = " + chi2Critical);
            if (chi2 <= chi2Critical) {
                steps.add("    ✓ χ² ≤ χ²_крит → послідовність РІВНОМІРНА (гіпотеза не відхиляється)");
            } else {
                steps.add("    ⚠ χ² > χ²_крит → послідовність може бути нерівномірною");
            }
        } else {
            steps.add("    ⚠ Недостатньо даних для аналізу (потрібно мінімум " + blockSize + " біт)");
        }

        steps.add("─".repeat(60));

        // ── Підсумок ──────────────────────────────────────────────────
        steps.add("ПІДСУМОК:");
        steps.add("  Поліном: " + POLYNOMIAL);
        steps.add("  Довжина регістру: " + n + " біт");
        steps.add("  Початковий стан: " + stateToString(initState));
        steps.add("  Знайдений період: " + (period > 0 ? period : "не знайдено"));
        steps.add("  Максимально можливий: " + ((1 << n) - 1));

        // Результат для виводу — перші 64 біти гами
        String resultGamma = gammaStr.substring(0, Math.min(64, gammaStr.length()));
        return CipherResult.success(resultGamma, steps);
    }

    // ==================================================
    // GENERATE GAMMA — тільки генерація бітів гами
    // ==================================================

    public CipherResult generateGamma(String initialState, int bitsCount) {
        int[] reg = parseState(initialState.trim());
        if (reg == null) return CipherResult.error("Некоректний початковий стан");

        List<String> steps = new ArrayList<>();
        steps.add("Генерація гами: " + bitsCount + " біт");
        steps.add("Початковий стан: " + stateToString(reg));
        steps.add("─".repeat(50));

        StringBuilder gammaBits = new StringBuilder();
        steps.add(String.format("%-5s %-16s %-10s %-12s", "Крок", "Стан регістру", "Вих.біт", "Вх.біт"));
        steps.add("─".repeat(50));

        for (int i = 0; i < bitsCount; i++) {
            int outputBit = reg[REGISTER_LENGTH - 1];
            int newBit = computeNewBit(reg);
            steps.add(String.format("%-5d %-16s %-10d %-12d",
                    i, stateToString(reg), outputBit, newBit));
            gammaBits.append(outputBit);
            shiftRight(reg, newBit);
        }

        steps.add("─".repeat(50));
        steps.add("Гама (біти): " + gammaBits);
        return CipherResult.success(gammaBits.toString(), steps);
    }

    // ==================================================
    // PRIVATE — шифрування/дешифрування
    // ==================================================

    private CipherResult crypt(CipherRequest request, String opName) {
        // Початковий стан регістру
        String stateStr = request.getKey();
        if (stateStr == null || stateStr.isBlank())
            return CipherResult.error("Введіть початковий стан РСЛЗЗ");

        int[] reg = parseState(stateStr.trim());
        if (reg == null)
            return CipherResult.error("Початковий стан повинен містити тільки 0 та 1 (рядок довжиною до " + REGISTER_LENGTH + ")");

        if (statesAllZero(reg))
            return CipherResult.error("Початковий стан регістру не може бути всіма нулями");

        // Текст
        String text = request.getInputText();
        if (text == null || text.isBlank())
            return CipherResult.error("Текст для " + (opName.equals("ШИФРУВАННЯ") ? "шифрування" : "дешифрування") + " порожній");

        boolean isDecrypt = "ДЕШИФРУВАННЯ".equals(opName);

        // ── При дешифруванні вхід — HEX-рядок (результат шифрування).
        //    При шифруванні — звичайний текст UTF-8.
        byte[] inputBytes;
        if (isDecrypt) {
            // Парсимо HEX рядок виду "B3 8C 4E ..." у байти
            byte[] parsed = parseHex(text.trim());
            if (parsed == null)
                return CipherResult.error(
                        "При дешифруванні вхід повинен бути HEX-рядком (напр. «B3 8C 4E ...»). " +
                                "Вставте результат шифрування або завантажте збережений файл.");
            inputBytes = parsed;
        } else {
            inputBytes = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }

        List<String> steps = new ArrayList<>();
        steps.add("══ " + opName + " ЗА ДОПОМОГОЮ РСЛЗЗ ══");
        steps.add("Поліном: " + POLYNOMIAL);
        steps.add("Формула зворотного зв'язку: " + FEEDBACK_FORMULA);
        steps.add("Початковий стан: " + stateToString(reg));
        steps.add("Довжина тексту: " + inputBytes.length + " байт");
        steps.add("─".repeat(70));

        // ── Генерація гами (по байтах: 8 бітів на байт) ─────────────
        steps.add("КРОК 1 — Генерація гами РСЛЗЗ (по байтах):");
        steps.add("");

        byte[] gammBytes = new byte[inputBytes.length];
        int[] workReg = reg.clone();
        List<String> gammaHex = new ArrayList<>();

        // Генеруємо стільки байт, скільки потрібно
        for (int b = 0; b < inputBytes.length; b++) {
            int gammaByte = 0;
            for (int bit = 7; bit >= 0; bit--) { // MSB first
                int outputBit = workReg[REGISTER_LENGTH - 1];
                int newBit = computeNewBit(workReg);
                shiftRight(workReg, newBit);
                gammaByte |= (outputBit << bit);
            }
            gammBytes[b] = (byte) gammaByte;
            gammaHex.add(String.format("%02X", gammaByte & 0xFF));
        }

        steps.add("Гама (HEX): " + String.join(" ", gammaHex));
        steps.add("");

        // ── XOR тексту з гамою ───────────────────────────────────────
        steps.add("КРОК 2 — XOR тексту з гамою (по байтах):");
        steps.add("");
        steps.add(String.format("%-5s %-12s %-12s %-12s %-12s %-12s",
                "Байт", "Вхід(HEX)", "Вхід(BIN)", "Гама(BIN)", "XOR(BIN)", "Вихід(HEX)"));
        steps.add("─".repeat(70));

        byte[] outputBytes = new byte[inputBytes.length];
        // Показуємо перші 20 байт детально
        int showLimit = Math.min(inputBytes.length, 20);

        for (int i = 0; i < inputBytes.length; i++) {
            int inByte  = inputBytes[i] & 0xFF;
            int gamByte = gammBytes[i] & 0xFF;
            int outByte = inByte ^ gamByte;
            outputBytes[i] = (byte) outByte;

            if (i < showLimit) {
                steps.add(String.format("%-5d %-12s %-12s %-12s %-12s %-12s",
                        i,
                        String.format("%02X", inByte),
                        String.format("%8s", Integer.toBinaryString(inByte)).replace(' ', '0'),
                        String.format("%8s", Integer.toBinaryString(gamByte)).replace(' ', '0'),
                        String.format("%8s", Integer.toBinaryString(outByte)).replace(' ', '0'),
                        String.format("%02X", outByte)));
            }
        }
        if (inputBytes.length > showLimit)
            steps.add("... (показано перші " + showLimit + " байт з " + inputBytes.length + ")");

        steps.add("─".repeat(70));

        // ── Форматування результату ──────────────────────────────────
        StringBuilder binInput  = new StringBuilder();
        StringBuilder binOutput = new StringBuilder();
        StringBuilder hexInput  = new StringBuilder();
        StringBuilder hexOutput = new StringBuilder();

        for (int i = 0; i < inputBytes.length; i++) {
            int ib = inputBytes[i] & 0xFF;
            int ob = outputBytes[i] & 0xFF;
            binInput.append(String.format("%8s", Integer.toBinaryString(ib)).replace(' ', '0')).append(' ');
            binOutput.append(String.format("%8s", Integer.toBinaryString(ob)).replace(' ', '0')).append(' ');
            hexInput.append(String.format("%02X ", ib));
            hexOutput.append(String.format("%02X ", ob));
        }

        steps.add("КРОК 3 — Текст у різних форматах:");
        steps.add("");

        if (isDecrypt) {
            // Вхід — HEX зашифрованих байт; результат — розшифрований UTF-8 текст
            String decryptedText = new String(outputBytes, java.nio.charset.StandardCharsets.UTF_8);
            steps.add("── ВХІДНИЙ ТЕКСТ (зашифрований) ──");
            steps.add("HEX:        " + hexInput.toString().trim());
            steps.add("BIN:        " + binInput.toString().trim());
            steps.add("");
            steps.add("── РЕЗУЛЬТАТ (розшифрований) ──");
            steps.add("Символьний: " + decryptedText);
            steps.add("HEX:        " + hexOutput.toString().trim());
            steps.add("BIN:        " + binOutput.toString().trim());
            steps.add("─".repeat(70));
            steps.add("Підсумок: " + opName + " завершено. " + inputBytes.length + " байт оброблено.");
            // Результат для відображення у полі — розшифрований текст
            return CipherResult.success(decryptedText, steps);
        } else {
            // Шифрування: вхід — UTF-8 текст; результат — HEX
            steps.add("── ВХІДНИЙ ТЕКСТ ──");
            steps.add("Символьний: " + text);
            steps.add("HEX:        " + hexInput.toString().trim());
            steps.add("BIN:        " + binInput.toString().trim());
            steps.add("");
            steps.add("── РЕЗУЛЬТАТ (зашифрований) ──");
            steps.add("HEX:        " + hexOutput.toString().trim());
            steps.add("BIN:        " + binOutput.toString().trim());
            steps.add("─".repeat(70));
            steps.add("Підсумок: " + opName + " завершено. " + inputBytes.length + " байт оброблено.");
            // Результат для відображення у полі — HEX
            return CipherResult.success(hexOutput.toString().trim(), steps);
        }
    }

    // ==================================================
    // LFSR CORE OPERATIONS
    // ==================================================

    /**
     * Обчислює новий вхідний (лівий) біт за поліномом варіанту 6.
     * Регістр: reg[0]=старший, reg[n-1]=молодший.
     * Тапи (індекси зворотного зв'язку): {0, 6, 8, 11}
     */
    int computeNewBit(int[] reg) {
        int result = 0;
        for (int tap : TAPS) {
            result ^= reg[tap];
        }
        return result;
    }

    /**
     * Зсуває регістр вправо на 1 позицію і вставляє newBit зліва.
     */
    void shiftRight(int[] reg, int newBit) {
        int n = reg.length;
        // Зсув: кожен елемент зсувається на одну позицію вправо
        System.arraycopy(reg, 0, reg, 1, n - 1);
        reg[0] = newBit;
    }

    // ==================================================
    // HELPERS
    // ==================================================

    /**
     * Парсить рядок з '0' і '1' у масив int[REGISTER_LENGTH].
     * Доповнює нулями зліва якщо рядок коротший.
     * Повертає null якщо рядок містить некоректні символи.
     */
    int[] parseState(String s) {
        String cleaned = s.replaceAll("[^01]", "");
        if (cleaned.isEmpty() || cleaned.length() > REGISTER_LENGTH) return null;

        int[] reg = new int[REGISTER_LENGTH];
        // Вирівнювання: якщо рядок коротший — доповнюємо нулями зліва
        int offset = REGISTER_LENGTH - cleaned.length();
        for (int i = 0; i < cleaned.length(); i++) {
            reg[offset + i] = cleaned.charAt(i) - '0';
        }
        return reg;
    }

    private String stateToString(int[] reg) {
        StringBuilder sb = new StringBuilder();
        for (int b : reg) sb.append(b);
        return sb.toString();
    }

    private boolean statesEqual(int[] a, int[] b) {
        if (a.length != b.length) return false;
        for (int i = 0; i < a.length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    private boolean statesAllZero(int[] reg) {
        for (int b : reg) if (b != 0) return false;
        return true;
    }

    // ==================================================
    // ACCESSORS для HTML
    // ==================================================

    public int getRegisterLength() { return REGISTER_LENGTH; }
    public String getPolynomial()  { return POLYNOMIAL; }
    public String getFeedbackFormula() { return FEEDBACK_FORMULA; }
    public int[] getTaps() { return TAPS; }
    /**
     * Парсить HEX-рядок виду "B3 8C 4E ..." або "B38C4E..." у масив байт.
     * Повертає null якщо рядок не є валідним HEX.
     */
    private byte[] parseHex(String hex) {
        String clean = hex.replaceAll("\\s+", "").toUpperCase();
        if (clean.isEmpty()) return null;
        if (clean.length() % 2 != 0) return null;
        if (!clean.matches("[0-9A-F]+")) return null;
        byte[] result = new byte[clean.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }


}