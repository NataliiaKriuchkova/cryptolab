// src/main/java/ua/edu/cryptolab/controller/Lab9Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.signature.SignatureService;

/**
 * Lab9Controller — Електронний цифровий підпис (RSA + Ель-Гамаль), Лаб. №9 (варіант 6).
 *
 * GET  /lab9                — сторінка
 * POST /lab9/rsa-sign       — формування RSA-підпису
 * POST /lab9/rsa-verify     — перевірка RSA-підпису
 * POST /lab9/elgamal-sign   — формування підпису Ель-Гамаля
 * POST /lab9/elgamal-verify — перевірка підпису Ель-Гамаля
 *
 * Параметри варіанту 6 за замовчуванням:
 *   RSA: n=145, e=43.   Ель-Гамаль: p=23, g=5, x=19, k=5, m=11.
 */
@Controller
@RequestMapping("/lab9")
@RequiredArgsConstructor
public class Lab9Controller extends BaseLabController {

    private final SignatureService signatureService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab9", emptyRequest(), null);
        return "lab9/index";
    }

    // ── RSA ──────────────────────────────────────────────────────────
    @PostMapping("/rsa-sign")
    public String rsaSign(
            @RequestParam(defaultValue = "") String m,
            @RequestParam(defaultValue = "43")  String e,
            @RequestParam(defaultValue = "") String p,
            @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "145") String n,
            Model model) {
        CipherResult result = signatureService.rsaSign(m, e, p, q, n);
        populateModel(model, "lab9", req("rsa-sign"), result);
        return "lab9/index";
    }

    @PostMapping("/rsa-verify")
    public String rsaVerify(
            @RequestParam(defaultValue = "") String m,
            @RequestParam(defaultValue = "") String s,
            @RequestParam(defaultValue = "43")  String e,
            @RequestParam(defaultValue = "145") String n,
            Model model) {
        CipherResult result = signatureService.rsaVerify(m, s, e, n);
        populateModel(model, "lab9", req("rsa-verify"), result);
        return "lab9/index";
    }

    // ── Ель-Гамаль ───────────────────────────────────────────────────
    @PostMapping("/elgamal-sign")
    public String elGamalSign(
            @RequestParam(defaultValue = "11") String m,
            @RequestParam(defaultValue = "23") String p,
            @RequestParam(defaultValue = "5")  String g,
            @RequestParam(defaultValue = "19") String x,
            @RequestParam(defaultValue = "5")  String k,
            Model model) {
        CipherResult result = signatureService.elGamalSign(m, p, g, x, k);
        populateModel(model, "lab9", req("elgamal-sign"), result);
        return "lab9/index";
    }

    @PostMapping("/elgamal-verify")
    public String elGamalVerify(
            @RequestParam(defaultValue = "11") String m,
            @RequestParam(defaultValue = "")   String a,
            @RequestParam(defaultValue = "")   String b,
            @RequestParam(defaultValue = "")   String y,
            @RequestParam(defaultValue = "23") String p,
            @RequestParam(defaultValue = "5")  String g,
            Model model) {
        CipherResult result = signatureService.elGamalVerify(m, a, b, y, p, g);
        populateModel(model, "lab9", req("elgamal-verify"), result);
        return "lab9/index";
    }

    // ── Helper ────────────────────────────────────────────────────────
    private CipherRequest req(String mode) {
        CipherRequest r = new CipherRequest();
        r.setMode(mode);          // визначає активну вкладку/секцію у шаблоні
        r.setOperation("sign");
        return r;
    }
}
