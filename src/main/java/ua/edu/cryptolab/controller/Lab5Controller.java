// src/main/java/ua/edu/cryptolab/controller/Lab5Controller.java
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
import ua.edu.cryptolab.service.asymmetric.RsaService;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Lab5Controller — RSA, Лабораторна робота №5.
 *
 * GET  /lab5             — порожня сторінка
 * POST /lab5/encrypt     — шифрування (textarea або файл)
 * POST /lab5/decrypt     — дешифрування (textarea або файл)
 * GET  /lab5/generate-e  — генерація випадкового e (JSON)
 */
@Controller
@RequestMapping("/lab5")
@RequiredArgsConstructor
public class Lab5Controller extends BaseLabController {

    private final RsaService rsaService;

    // ── GET: порожня сторінка ────────────────────────────────────────
    @GetMapping
    public String showPage(Model model) {
        CipherRequest req = emptyRequest();
        req.setKey(String.valueOf(RsaService.DEFAULT_P));   // p
        req.setKey2(String.valueOf(RsaService.DEFAULT_Q));  // q
        populateModel(model, "lab5", req, null);
        return "lab5/index";
    }

    // ── POST /encrypt ────────────────────────────────────────────────
    @PostMapping("/encrypt")
    public String encrypt(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(required = false)  MultipartFile textFile,
            @RequestParam(defaultValue = "13") String p,
            @RequestParam(defaultValue = "67") String q,
            @RequestParam(defaultValue = "")   String e,
            Model model) {

        // Файл пріоритетніший за textarea
        String text = inputText;
        if (textFile != null && !textFile.isEmpty()) {
            try {
                text = new String(textFile.getBytes(), StandardCharsets.UTF_8);
            } catch (IOException ex) {
                populateModel(model, "lab5", buildRequest(text, p, q, e, "encrypt"),
                        CipherResult.error("Помилка читання файлу: " + ex.getMessage()));
                return "lab5/index";
            }
        }

        CipherResult result = rsaService.encrypt(text, p, q, e);

        CipherRequest req = buildRequest(text, p, q, e, "encrypt");
        populateModel(model, "lab5", req, result);
        return "lab5/index";
    }

    // ── POST /decrypt ────────────────────────────────────────────────
    @PostMapping("/decrypt")
    public String decrypt(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(required = false)  MultipartFile textFile,
            @RequestParam(defaultValue = "") String n,
            @RequestParam(defaultValue = "")    String d,
            Model model) {

        // Файл з шифротекстом
        String text = inputText;
        if (textFile != null && !textFile.isEmpty()) {
            try {
                text = new String(textFile.getBytes(), StandardCharsets.UTF_8);
            } catch (IOException ex) {
                populateModel(model, "lab5", buildDecryptRequest(text, n, d),
                        CipherResult.error("Помилка читання файлу: " + ex.getMessage()));
                return "lab5/index";
            }
        }

        // n і d завжди приходять із форми (заповнені або вручну, або через JS після завантаження файлу)
        CipherResult result = rsaService.decrypt(text, n, d);

        CipherRequest req = buildDecryptRequest(text, n, d);
        populateModel(model, "lab5", req, result);
        return "lab5/index";
    }

    // ── GET /generate-e?phi=792 ──────────────────────────────────────
    @GetMapping("/generate-e")
    @ResponseBody
    public String generateE(@RequestParam(defaultValue = "792") long phi) {
        return String.valueOf(rsaService.generateE(phi));
    }

    // ── POST /download-key ───────────────────────────────────────────
    @PostMapping("/download-key")
    public ResponseEntity<byte[]> downloadKey(
            @RequestParam String content,
            @RequestParam(defaultValue = "rsa_key") String filename) {

        String ts = LocalDateTime.now()
                .format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"));
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + filename + "_" + ts + ".txt\"")
                .contentType(MediaType.TEXT_PLAIN)
                .body(bytes);
    }

    // ── Helpers ──────────────────────────────────────────────────────
    private CipherRequest buildRequest(String text, String p, String q,
                                       String e, String op) {
        CipherRequest req = new CipherRequest();
        req.setInputText(text);
        req.setKey(p);
        req.setKey2(q);
        req.setKey3(e);
        req.setOperation(op);
        req.setMode("cipher");
        return req;
    }

    private CipherRequest buildDecryptRequest(String text, String n, String d) {
        CipherRequest req = new CipherRequest();
        req.setInputText(text);
        req.setKey(n);
        req.setKey2(d);
        req.setOperation("decrypt");
        req.setMode("cipher");
        return req;
    }
}
