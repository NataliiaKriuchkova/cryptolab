// src/main/java/ua/edu/cryptolab/controller/Lab7Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.asymmetric.RsaService;

@Controller
@RequestMapping("/lab7")
@RequiredArgsConstructor
public class Lab7Controller extends BaseLabController {

    private final RsaService rsaService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab7", emptyRequest(), null);
        return "lab7/index";
    }

    @PostMapping("/keygen")
    public String generateKeys(
            @RequestParam(defaultValue = "7")  String p,
            @RequestParam(defaultValue = "11") String q,
            @RequestParam(defaultValue = "13") String e,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(p);
        request.setKey(q);
        request.setKey2(e);
        request.setMode("keygen");

        CipherResult result = rsaService.generateKeys(p, q, e);

        populateModel(model, "lab7", request, result);
        return "lab7/index";
    }

    @PostMapping("/encrypt")
    public String encrypt(
            @RequestParam(defaultValue = "") String message,
            @RequestParam(defaultValue = "") String eKey,
            @RequestParam(defaultValue = "") String nKey,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(message);
        request.setKey(eKey);
        request.setKey2(nKey);
        request.setOperation("encrypt");

        CipherResult result = rsaService.encrypt(message, eKey, nKey);

        populateModel(model, "lab7", request, result);
        return "lab7/index";
    }

    @PostMapping("/decrypt")
    public String decrypt(
            @RequestParam(defaultValue = "") String ciphertext,
            @RequestParam(defaultValue = "") String dKey,
            @RequestParam(defaultValue = "") String nKey,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(ciphertext);
        request.setKey(dKey);
        request.setKey2(nKey);
        request.setOperation("decrypt");

        CipherResult result = rsaService.decrypt(ciphertext, dKey, nKey);

        populateModel(model, "lab7", request, result);
        return "lab7/index";
    }
}
