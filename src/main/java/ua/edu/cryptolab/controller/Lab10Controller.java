// src/main/java/ua/edu/cryptolab/controller/Lab10Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.cryptanalysis.CryptanalysisService;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Lab10Controller — Основи криптоаналізу, Лаб. №10 (варіант 6).
 *
 * Розділ 1 (проста заміна):  /lab10/sub-encrypt, /lab10/sub-analyze
 * Розділ 2 (пересування):    /lab10/trans-encrypt, /lab10/trans-analyze
 * Розділ 3 (табличне):       /lab10/table-encrypt, /lab10/table-analyze
 * Завдання * (похибка):      /lab10/freq-error
 */
@Controller
@RequestMapping("/lab10")
@RequiredArgsConstructor
public class Lab10Controller extends BaseLabController {

    private final CryptanalysisService service;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab10", emptyRequest(), null);
        return "lab10/index";
    }

    // ── Розділ 1: проста заміна ──────────────────────────────────────
    @PostMapping("/sub-encrypt")
    public String subEncrypt(@RequestParam(defaultValue = "") String inputText,
                             @RequestParam(required = false) MultipartFile textFile,
                             @RequestParam(defaultValue = "10") int base,
                             Model model) {
        String text = readText(inputText, textFile);
        CipherResult r = service.substitutionEncrypt(text, base);
        populateModel(model, "lab10", req("sub", "encrypt", text), r);
        return "lab10/index";
    }

    @PostMapping("/sub-analyze")
    public String subAnalyze(@RequestParam(defaultValue = "") String inputText,
                             @RequestParam(defaultValue = "") String manualMap,
                             Model model) {
        CipherResult r = service.substitutionAnalyze(inputText, manualMap);
        populateModel(model, "lab10", req("sub", "analyze", inputText), r);
        return "lab10/index";
    }

    // ── Розділ 2: просте пересування ─────────────────────────────────
    @PostMapping("/trans-gen-test")
    public String transGenTest(Model model) {
        String testMsg = service.generateTestMessageVariant6();
        CipherRequest req = new CipherRequest();
        req.setInputText(testMsg);
        req.setKey("trans");
        req.setMode("gen-test");
        req.setOperation("gen-test");
        populateModel(model, "lab10", req, CipherResult.success(testMsg,
                java.util.Arrays.asList("Генеровано тестове повідомлення для варіанту 6")));
        return "lab10/index";
    }

    @PostMapping("/trans-encrypt")
    public String transEncrypt(@RequestParam(defaultValue = "") String inputText,
                               @RequestParam(defaultValue = "") String perm,
                               Model model) {
        CipherResult r = service.transpositionEncrypt(inputText, perm);
        populateModel(model, "lab10", req("trans", "encrypt", inputText), r);
        return "lab10/index";
    }

    @PostMapping("/trans-analyze")
    public String transAnalyze(@RequestParam(defaultValue = "") String inputText,
                               Model model) {
        CipherResult r = service.transpositionAnalyze(inputText, "");
        populateModel(model, "lab10", req("trans", "analyze", inputText), r);
        return "lab10/index";
    }

    // ── Розділ 3: табличне пересування ───────────────────────────────
    @PostMapping("/table-encrypt")
    public String tableEncrypt(@RequestParam(defaultValue = "") String inputText,
                               @RequestParam(defaultValue = "7") int cols,
                               @RequestParam(defaultValue = "") String order,
                               Model model) {
        CipherResult r = service.tableEncrypt(inputText, cols, order);
        populateModel(model, "lab10", req("table", "encrypt", inputText), r);
        return "lab10/index";
    }

    @PostMapping("/table-analyze")
    public String tableAnalyze(@RequestParam(defaultValue = "") String inputText,
                               @RequestParam(defaultValue = "7") int cols,
                               Model model) {
        CipherResult r = service.tableAnalyze(inputText, cols);
        populateModel(model, "lab10", req("table", "analyze", inputText), r);
        return "lab10/index";
    }

    // ── Завдання * : похибка частот ──────────────────────────────────
    @PostMapping("/freq-error")
    public String freqError(@RequestParam(defaultValue = "") String inputText,
                            @RequestParam(defaultValue = "eng") String lang,
                            @RequestParam(defaultValue = "sub") String section,
                            Model model) {
        CipherResult r = service.frequencyError(inputText, lang);
        populateModel(model, "lab10", req(section, "freq", inputText), r);
        return "lab10/index";
    }

    // ── Helpers ──────────────────────────────────────────────────────
    private String readText(String inputText, MultipartFile file) {
        if (file != null && !file.isEmpty()) {
            try { return new String(file.getBytes(), StandardCharsets.UTF_8); }
            catch (IOException ignored) { }
        }
        return inputText;
    }

    private CipherRequest req(String section, String op, String text) {
        CipherRequest r = new CipherRequest();
        r.setInputText(text);
        r.setKey(section);        // розділ: sub | trans | table
        r.setMode(op);            // encrypt | analyze | freq
        r.setOperation(op);
        return r;
    }
}
