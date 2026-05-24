// src/main/java/ua/edu/cryptolab/controller/Lab4Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.cipher.LfsrService;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Lab4Controller — РСЛЗЗ (LFSR), Лабораторна робота №4.
 *
 * GET  /lab4           — порожня сторінка
 * POST /lab4/process   — шифрування / дешифрування (textarea або файл)
 * POST /lab4/analyze   — дослідження РСЛЗЗ (пункт 2, зі *)
 */
@Controller
@RequestMapping("/lab4")
@RequiredArgsConstructor
public class Lab4Controller extends BaseLabController {

    private final LfsrService lfsrService;

    // ==================================================
    // GET — порожня сторінка
    // ==================================================

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab4", emptyRequest(), null);
        return "lab4/index";
    }

    // ==================================================
    // POST /process — шифрування / дешифрування
    // Підтримує як textarea (inputText), так і файл (textFile).
    // ==================================================

    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "")  String inputText,
            @RequestParam(required = false)   MultipartFile textFile,
            @RequestParam(defaultValue = "")  String initialState,
            @RequestParam(required = false)   MultipartFile stateFile,
            @RequestParam(defaultValue = "encrypt") String operation,
            Model model) {

        // ── Читаємо текст: файл пріоритетніший за textarea ───────────
        String text = inputText;
        if (textFile != null && !textFile.isEmpty()) {
            try {
                text = new String(textFile.getBytes(), StandardCharsets.UTF_8);
            } catch (IOException e) {
                populateModel(model, "lab4", emptyRequest(),
                        CipherResult.error("Помилка читання файлу тексту: " + e.getMessage()));
                return "lab4/index";
            }
        }

        // ── Читаємо стан: файл пріоритетніший за поле ────────────────
        String state = initialState.trim();
        if (stateFile != null && !stateFile.isEmpty()) {
            try {
                state = new String(stateFile.getBytes(), StandardCharsets.UTF_8).trim();
            } catch (IOException e) {
                populateModel(model, "lab4", emptyRequest(),
                        CipherResult.error("Помилка читання файлу стану РСЛЗЗ: " + e.getMessage()));
                return "lab4/index";
            }
        }

        CipherRequest request = new CipherRequest();
        request.setInputText(text);
        request.setKey(state);
        request.setOperation(operation);
        request.setMode("cipher");

        CipherResult result = "encrypt".equals(operation)
                ? lfsrService.encrypt(request)
                : lfsrService.decrypt(request);

        populateModel(model, "lab4", request, result);
        return "lab4/index";
    }

    // ==================================================
    // POST /analyze — дослідження РСЛЗЗ (пункт 2)
    // ==================================================

    @PostMapping("/analyze")
    public String analyze(
            @RequestParam(defaultValue = "") String initialState,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(initialState);
        request.setKey(initialState);
        request.setOperation("analyze");
        request.setMode("analyze");

        CipherResult result = lfsrService.analyze(request);

        populateModel(model, "lab4", request, result);
        return "lab4/index";
    }
}
