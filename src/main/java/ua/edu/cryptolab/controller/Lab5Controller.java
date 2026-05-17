// src/main/java/ua/edu/cryptolab/controller/Lab5Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.StubCipherService;

@Controller
@RequestMapping("/lab5")
@RequiredArgsConstructor
public class Lab5Controller extends BaseLabController {

    private final StubCipherService stubService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab5", emptyRequest(), null);
        return "lab5/index";
    }

    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(defaultValue = "") String key,
            @RequestParam(defaultValue = "encrypt") String operation,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(inputText);
        request.setKey(key);
        request.setOperation(operation);

        CipherResult result = stubService.stub(inputText, "Шифр гамування");

        populateModel(model, "lab5", request, result);
        return "lab5/index";
    }
}
