// src/main/java/ua/edu/cryptolab/controller/Lab8Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.hash.HashService;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Lab8Controller — Хешування, Лабораторна робота №8 (варіант 6).
 *
 * GET  /lab8           — сторінка
 * POST /lab8/hash      — обчислення хешу обраним методом
 * POST /lab8/verify    — перевірка цілісності (оригінал vs отримане)
 *
 * Параметри варіанту 6 за замовчуванням: blocks=7, m=29, P=2, Q=8, addr=5.
 */
@Controller
@RequestMapping("/lab8")
@RequiredArgsConstructor
public class Lab8Controller extends BaseLabController {

    private final HashService hashService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab8", emptyRequest(), null);
        return "lab8/index";
    }

    @PostMapping("/hash")
    public String hash(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(required = false)  MultipartFile textFile,
            @RequestParam(defaultValue = "xor") String method,
            @RequestParam(defaultValue = "7")  int blocks,
            @RequestParam(defaultValue = "29") long mod,
            @RequestParam(defaultValue = "2")  int p,
            @RequestParam(defaultValue = "8")  int q,
            @RequestParam(defaultValue = "5")  int addrSize,
            Model model) {

        String text = inputText;
        if (textFile != null && !textFile.isEmpty()) {
            try {
                text = new String(textFile.getBytes(), StandardCharsets.UTF_8);
            } catch (IOException ex) {
                populateModel(model, "lab8",
                        buildRequest(text, method, "hash"),
                        CipherResult.error("Помилка читання файлу: " + ex.getMessage()));
                return "lab8/index";
            }
        }

        CipherResult result = hashService.hashBy(method, text, blocks, mod, p, q, addrSize);
        populateModel(model, "lab8", buildRequest(text, method, "hash"), result);
        return "lab8/index";
    }

    @PostMapping("/verify")
    public String verify(
            @RequestParam(defaultValue = "") String originalText,
            @RequestParam(defaultValue = "") String suspectText,
            @RequestParam(defaultValue = "xor") String method,
            @RequestParam(defaultValue = "7")  int blocks,
            @RequestParam(defaultValue = "29") long mod,
            @RequestParam(defaultValue = "2")  int p,
            @RequestParam(defaultValue = "8")  int q,
            @RequestParam(defaultValue = "5")  int addrSize,
            Model model) {

        CipherResult result = hashService.verifyIntegrity(
                originalText, suspectText, method, blocks, mod, p, q, addrSize);

        CipherRequest req = buildRequest(originalText, method, "verify");
        req.setKey2(suspectText);
        populateModel(model, "lab8", req, result);
        return "lab8/index";
    }

    // ── Helpers ──────────────────────────────────────────────────────
    private CipherRequest buildRequest(String text, String method, String mode) {
        CipherRequest req = new CipherRequest();
        req.setInputText(text);
        req.setKey(method);        // у key зберігаємо обраний метод
        req.setMode(mode);         // "hash" або "verify"
        req.setOperation("hash");
        return req;
    }
}
