// src/main/java/ua/edu/cryptolab/controller/Lab3Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.cipher.GammaCipherService;
import ua.edu.cryptolab.service.cipher.InverseCongruentialGeneratorService;

@Controller
@RequestMapping("/lab3")
@RequiredArgsConstructor
public class Lab3Controller extends BaseLabController {

    private final GammaCipherService gammaCipherService;
    private final InverseCongruentialGeneratorService icgService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab3", emptyRequest(), null);
        return "lab3/index";
    }

    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(defaultValue = "") String key,
            @RequestParam(defaultValue = "") String key2,
            @RequestParam(defaultValue = "encrypt") String operation,
            @RequestParam(defaultValue = "gamma") String mode,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(inputText);
        request.setKey(key);
        request.setKey2(key2);
        request.setOperation(operation);
        request.setMode(mode);

        CipherResult result = switch (mode) {

            // ── Завдання 1: XOR-шифрування гамою ─────────────────
            case "gamma" -> "encrypt".equals(operation)
                    ? gammaCipherService.encrypt(request)
                    : gammaCipherService.decrypt(request);

            // ── Завдання 2: Інверсний конгруентний генератор ──────
            case "icg" -> icgService.generate(request);

            default -> CipherResult.error("Невідомий режим: " + mode);
        };

        populateModel(model, "lab3", request, result);
        return "lab3/index";
    }
}
