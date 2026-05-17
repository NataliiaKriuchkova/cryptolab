// src/main/java/ua/edu/cryptolab/controller/Lab8Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.StubCipherService;

@Controller
@RequestMapping("/lab8")
@RequiredArgsConstructor
public class Lab8Controller extends BaseLabController {

    private final StubCipherService stubService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab8", emptyRequest(), null);
        return "lab8/index";
    }

    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "") String message,
            @RequestParam(defaultValue = "11") String p,
            @RequestParam(defaultValue = "2")  String g,
            @RequestParam(defaultValue = "8")  String x,
            @RequestParam(defaultValue = "encrypt") String operation,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(message);
        request.setKey(p + "," + g + "," + x);
        request.setOperation(operation);

        CipherResult result = stubService.stub(
                message.isBlank() ? "10" : message, "Ель-Гамаль");

        populateModel(model, "lab8", request, result);
        return "lab8/index";
    }
}
