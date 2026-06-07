// src/main/java/ua/edu/cryptolab/controller/Lab2Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.cipher.CaesarCipherService;
import ua.edu.cryptolab.service.cipher.HillCipherService;
import ua.edu.cryptolab.service.cipher.VariantCipherService;

@Controller
@RequestMapping("/lab2")
@RequiredArgsConstructor
public class Lab2Controller extends BaseLabController {

    private final CaesarCipherService caesarCipherService;
    private final HillCipherService   hillCipherService;
    private final VariantCipherService variantCipherService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab2", emptyRequest(), null);
        return "lab2/index";
    }

    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(defaultValue = "") String key,
            @RequestParam(defaultValue = "") String key2,  // row identifiers (variant)
            @RequestParam(defaultValue = "") String key3,  // col identifiers (variant)
            @RequestParam(defaultValue = "encrypt") String operation,
            @RequestParam(defaultValue = "caesar") String mode,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(inputText);
        request.setKey(key);
        request.setKey2(key2);
        request.setKey3(key3);
        request.setOperation(operation);
        request.setMode(mode);

        CipherResult result = switch (mode) {

            // ── Caesar Cipher ──────────────────────────────────────
            case "caesar" -> "encrypt".equals(operation)
                    ? caesarCipherService.encrypt(request)
                    : caesarCipherService.decrypt(request);

            // ── Hill Cipher ───────────────────────────────────────
            case "hill" -> "encrypt".equals(operation)
                    ? hillCipherService.encrypt(request)
                    : hillCipherService.decrypt(request);

            // ── Variant Ciphers ──────────────────────────────────
            case "variant" -> "encrypt".equals(operation)
                    ? variantCipherService.encrypt(request)
                    : variantCipherService.decrypt(request);

            default -> CipherResult.error("Невідомий режим: " + mode);
        };

        populateModel(model, "lab2", request, result);
        return "lab2/index";
    }
}
