// src/main/java/ua/edu/cryptolab/controller/Lab7Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.asymmetric.ElGamalService;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Lab7Controller — El-Gamal, Лабораторна робота №7.
 *
 * GET  /lab7            — порожня сторінка
 * POST /lab7/generate   — генерація ключів
 * POST /lab7/encrypt    — шифрування
 * POST /lab7/decrypt    — дешифрування
 * GET  /lab7/generate-k — AJAX генерація випадкового k
 */
@Controller
@RequestMapping("/lab7")
@RequiredArgsConstructor
public class Lab7Controller extends BaseLabController {

    private final ElGamalService elGamalService;

    @GetMapping
    public String showPage(Model model) {
        CipherRequest req = emptyRequest();
        req.setKey(String.valueOf(ElGamalService.DEFAULT_P));
        populateModel(model, "lab7", req, null);
        return "lab7/index";
    }

    @PostMapping("/generate")
    public String generate(
            @RequestParam(defaultValue = "31") long p,
            Model model) {

        CipherResult result = elGamalService.generateKeys(p);
        CipherRequest req = new CipherRequest();
        req.setKey(String.valueOf(p));
        req.setOperation("generate");
        req.setMode("generate");
        populateModel(model, "lab7", req, result);
        return "lab7/index";
    }

    @PostMapping("/encrypt")
    public String encrypt(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(required = false)  MultipartFile textFile,
            @RequestParam(defaultValue = "") String yParam,
            @RequestParam(defaultValue = "") String gParam,
            @RequestParam(defaultValue = "31") String pParam,
            @RequestParam(defaultValue = "19") String kParam,
            Model model) {

        String text = inputText;
        if (textFile != null && !textFile.isEmpty()) {
            try {
                text = new String(textFile.getBytes(), StandardCharsets.UTF_8);
            } catch (IOException ex) {
                populateModel(model, "lab7",
                        buildEncryptRequest(text, yParam, gParam, pParam, kParam),
                        CipherResult.error("Помилка читання файлу: " + ex.getMessage()));
                return "lab7/index";
            }
        }

        CipherResult result = elGamalService.encrypt(text, yParam, gParam, pParam, kParam);
        populateModel(model, "lab7",
                buildEncryptRequest(text, yParam, gParam, pParam, kParam), result);
        return "lab7/index";
    }

    @PostMapping("/decrypt")
    public String decrypt(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(required = false)  MultipartFile textFile,
            @RequestParam(defaultValue = "") String xParam,
            @RequestParam(defaultValue = "") String gParam,
            @RequestParam(defaultValue = "31") String pParam,
            @RequestParam(required = false)  MultipartFile keyFile,
            Model model) {

        String text = inputText;
        if (textFile != null && !textFile.isEmpty()) {
            try {
                text = new String(textFile.getBytes(), StandardCharsets.UTF_8);
            } catch (IOException ex) {
                populateModel(model, "lab7",
                        buildDecryptRequest(text, xParam, gParam, pParam),
                        CipherResult.error("Помилка читання файлу: " + ex.getMessage()));
                return "lab7/index";
            }
        }

        // Файл з приватним ключем: x=...\ng=...\np=...
        if (keyFile != null && !keyFile.isEmpty()) {
            try {
                String kc = new String(keyFile.getBytes(), StandardCharsets.UTF_8).trim();
                for (String line : kc.split("\\r?\\n")) {
                    if (line.startsWith("x=")) xParam = line.substring(2).trim();
                    if (line.startsWith("g=")) gParam = line.substring(2).trim();
                    if (line.startsWith("p=")) pParam = line.substring(2).trim();
                }
            } catch (IOException ex) {
                populateModel(model, "lab7",
                        buildDecryptRequest(text, xParam, gParam, pParam),
                        CipherResult.error("Помилка читання файлу ключа: " + ex.getMessage()));
                return "lab7/index";
            }
        }

        CipherResult result = elGamalService.decrypt(text, xParam, gParam, pParam);
        populateModel(model, "lab7",
                buildDecryptRequest(text, xParam, gParam, pParam), result);
        return "lab7/index";
    }

    @GetMapping("/generate-k")
    @ResponseBody
    public String generateK(@RequestParam(defaultValue = "31") long p) {
        return String.valueOf(elGamalService.generateK(p));
    }

    // ── Helpers ──────────────────────────────────────────────────────
    private CipherRequest buildEncryptRequest(String text, String y,
                                              String g, String p, String k) {
        CipherRequest req = new CipherRequest();
        req.setInputText(text);
        req.setKey(y);
        req.setKey2(g);
        req.setKey3(p);
        req.setOperation("encrypt");
        req.setMode("cipher");
        return req;
    }

    private CipherRequest buildDecryptRequest(String text, String x,
                                              String g, String p) {
        CipherRequest req = new CipherRequest();
        req.setInputText(text);
        req.setKey(x);
        req.setKey2(g);
        req.setKey3(p);
        req.setOperation("decrypt");
        req.setMode("cipher");
        return req;
    }
}
