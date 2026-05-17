// src/main/java/ua/edu/cryptolab/controller/Lab4Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.StubCipherService;

@Controller
@RequestMapping("/lab4")
@RequiredArgsConstructor
public class Lab4Controller extends BaseLabController {

    private final StubCipherService stubService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab4", emptyRequest(), null);
        return "lab4/index";
    }

    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(defaultValue = "") String key,
            @RequestParam(defaultValue = "2")       String matrixSize,
            @RequestParam(defaultValue = "encrypt") String operation,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(inputText);
        request.setKey(key);
        request.setKey2(matrixSize);
        request.setOperation(operation);

        CipherResult result = stubService.stub(inputText, "Шифр Хілла");

        populateModel(model, "lab4", request, result);
        return "lab4/index";
    }
}
