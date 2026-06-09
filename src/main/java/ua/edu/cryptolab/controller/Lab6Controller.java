package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.asymmetric.KnapsackService;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

/**
 * Lab6Controller — Knapsack cipher, Лабораторна робота №6.
 *
 * GET  /lab6            — порожня сторінка
 * POST /lab6/generate   — генерація ключів
 * POST /lab6/encrypt    — шифрування
 * POST /lab6/decrypt    — дешифрування
 *
 * ВАЖЛИВО: форма використовує enctype="multipart/form-data" (через file upload).
 * Spring Boot з multipart читає текстові параметри як ISO-8859-1, тому
 * для коректного відображення кирилиці треба re-encode:
 *   bytes = param.getBytes(ISO_8859_1) → new String(bytes, UTF_8)
 * Після цього getBytes("windows-1251") у сервісі дає коректні байти.
 */
@Controller
@RequestMapping("/lab6")
@RequiredArgsConstructor
public class Lab6Controller extends BaseLabController {

    private final KnapsackService knapsackService;

    private static final Charset WIN1251 = Charset.forName("windows-1251");

    // ── GET ─────────────────────────────────────────────────────────
    @GetMapping
    public String showPage(Model model) {
        CipherRequest req = emptyRequest();
        req.setKey(String.valueOf(KnapsackService.DEFAULT_D0));
        req.setKey2(KnapsackService.DEFAULT_HMIN + "-" + KnapsackService.DEFAULT_HMAX);
        populateModel(model, "lab6", req, null);
        return "lab6/index";
    }

    // ── POST /generate ──────────────────────────────────────────────
    @PostMapping("/generate")
    public String generate(
            @RequestParam(defaultValue = "64")  long d0,
            @RequestParam(defaultValue = "50")  int  hMin,
            @RequestParam(defaultValue = "100") int  hMax,
            Model model) {

        if (hMin >= hMax) hMax = hMin + 1;
        CipherResult result = knapsackService.generateKeys(d0, hMin, hMax);
        populateModel(model, "lab6", buildKeyRequest(d0, hMin, hMax), result);
        return "lab6/index";
    }

    // ── POST /encrypt ────────────────────────────────────────────────
    @PostMapping("/encrypt")
    public String encrypt(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(required = false)  MultipartFile textFile,
            @RequestParam(defaultValue = "") String eKey,
            @RequestParam(defaultValue = "") String mParam,
            @RequestParam(defaultValue = "") String nParam,
            Model model) {

        String text;
        if (textFile != null && !textFile.isEmpty()) {
            // Файл: пробуємо UTF-8, потім Windows-1251
            try {
                byte[] bytes = textFile.getBytes();
                text = decodeFileBytes(bytes);
            } catch (IOException ex) {
                populateModel(model, "lab6",
                        buildCipherRequest("", "", eKey, mParam, nParam, "encrypt"),
                        CipherResult.error("Помилка читання файлу: " + ex.getMessage()));
                return "lab6/index";
            }
        } else {
            // Textarea: multipart передає UTF-8 байти як ISO-8859-1 символи → виправляємо
            text = fixMultipartEncoding(inputText);
        }

        CipherResult result = knapsackService.encrypt(text, eKey, mParam, nParam);
        populateModel(model, "lab6",
                buildCipherRequest(text, "", eKey, mParam, nParam, "encrypt"), result);
        return "lab6/index";
    }

    // ── POST /decrypt ────────────────────────────────────────────────
    @PostMapping("/decrypt")
    public String decrypt(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(required = false)  MultipartFile textFile,
            @RequestParam(defaultValue = "") String dKey,
            @RequestParam(defaultValue = "") String mParam,
            @RequestParam(defaultValue = "") String nParam,
            @RequestParam(required = false)  MultipartFile keyFile,
            Model model) {

        // Шифротекст (числа — ASCII, re-encoding не потрібен)
        String text = inputText;
        if (textFile != null && !textFile.isEmpty()) {
            try {
                text = new String(textFile.getBytes(), StandardCharsets.UTF_8);
            } catch (IOException ex) {
                populateModel(model, "lab6",
                        buildCipherRequest(text, dKey, "", mParam, nParam, "decrypt"),
                        CipherResult.error("Помилка читання файлу: " + ex.getMessage()));
                return "lab6/index";
            }
        }

        // Файл з приватним ключем (формат: d={...}\nm=...\nn=...)
        if (keyFile != null && !keyFile.isEmpty()) {
            try {
                String keyContent = new String(keyFile.getBytes(), StandardCharsets.UTF_8).trim();
                for (String line : keyContent.split("\\r?\\n")) {
                    if (line.startsWith("d=")) dKey   = line.substring(2).trim();
                    if (line.startsWith("m=")) mParam = line.substring(2).trim();
                    if (line.startsWith("n=")) nParam = line.substring(2).trim();
                }
            } catch (IOException ex) {
                populateModel(model, "lab6",
                        buildCipherRequest(text, dKey, "", mParam, nParam, "decrypt"),
                        CipherResult.error("Помилка читання файлу ключа: " + ex.getMessage()));
                return "lab6/index";
            }
        }

        CipherResult result = knapsackService.decrypt(text, dKey, mParam, nParam);
        populateModel(model, "lab6",
                buildCipherRequest(text, dKey, "", mParam, nParam, "decrypt"), result);
        return "lab6/index";
    }

    // ════════════════════════════════════════════════════════════════
    // ENCODING HELPERS
    // ════════════════════════════════════════════════════════════════

    /**
     * Виправляє кодування параметра з multipart форми.
     *
     * Залежно від версії Spring Boot та наявності CharacterEncodingFilter,
     * multipart параметри можуть приходити вже як коректний UTF-8 або як
     * ISO-8859-1 із UTF-8 байтами всередині.
     *
     * Стратегія:
     *   1. Якщо рядок вже містить коректну кирилицю (U+0400–U+04FF) — повертаємо як є.
     *   2. Інакше — пробуємо ISO-8859-1 → UTF-8 (старий Spring-спосіб).
     *   3. Якщо після конвертації з'явилась кирилиця — беремо результат.
     *   4. Інакше — повертаємо оригінал (латиниця чи цифри не потребують виправлення).
     */
    private String fixMultipartEncoding(String s) {
        if (s == null) return "";
        // Перевіряємо чи є вже коректна кирилиця (U+0400–U+04FF)
        boolean alreadyCyrillic = s.chars().anyMatch(c -> c >= 0x0400 && c <= 0x04FF);
        if (alreadyCyrillic) return s;  // Spring вже декодував правильно
        try {
            byte[] rawBytes = s.getBytes(StandardCharsets.ISO_8859_1);
            String fixed = new String(rawBytes, StandardCharsets.UTF_8);
            boolean fixedHasCyrillic = fixed.chars().anyMatch(c -> c >= 0x0400 && c <= 0x04FF);
            return fixedHasCyrillic ? fixed : s;
        } catch (Exception e) {
            return s;
        }
    }

    /**
     * Декодує байти завантаженого файлу.
     * Спочатку пробує UTF-8, потім Windows-1251.
     */
    private String decodeFileBytes(byte[] bytes) {
        // Пробуємо UTF-8
        try {
            String s = new String(bytes, StandardCharsets.UTF_8);
            // Перевіряємо що декодування вдалось (немає replacement chars)
            byte[] back = s.getBytes(StandardCharsets.UTF_8);
            if (back.length == bytes.length) return s;
        } catch (Exception ignored) {}
        // Fallback: Windows-1251
        return new String(bytes, WIN1251);
    }

    // ════════════════════════════════════════════════════════════════
    // HELPERS
    // ════════════════════════════════════════════════════════════════

    private CipherRequest buildKeyRequest(long d0, int hMin, int hMax) {
        CipherRequest req = new CipherRequest();
        req.setKey(String.valueOf(d0));
        req.setKey2(hMin + "-" + hMax);
        req.setOperation("generate");
        req.setMode("generate");
        return req;
    }

    private CipherRequest buildCipherRequest(String text, String dKey, String eKey,
                                             String m, String n, String op) {
        CipherRequest req = new CipherRequest();
        req.setInputText(text);
        req.setKey(dKey.isEmpty() ? eKey : dKey);
        req.setKey2(m);
        req.setKey3(n);
        req.setOperation(op);
        req.setMode("cipher");
        return req;
    }
}
