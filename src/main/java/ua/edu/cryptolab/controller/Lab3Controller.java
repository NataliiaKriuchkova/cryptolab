// src/main/java/ua/edu/cryptolab/controller/Lab3Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.StubCipherService;

@Controller
@RequestMapping("/lab3")
@RequiredArgsConstructor
public class Lab3Controller extends BaseLabController {

    private final StubCipherService stubService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab3", emptyRequest(), null);
        return "lab3/index";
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

        CipherResult result = stubService.stub(inputText, "Шифр Плейфера");

        populateModel(model, "lab3", request, result);
        return "lab3/index";
    }
}
