// src/main/java/ua/edu/cryptolab/controller/Lab10Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.StubCipherService;

@Controller
@RequestMapping("/lab10")
@RequiredArgsConstructor
public class Lab10Controller extends BaseLabController {

    private final StubCipherService stubService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab10", emptyRequest(), null);
        return "lab10/index";
    }

    @PostMapping("/sign")
    public String sign(
            @RequestParam(defaultValue = "") String message,
            @RequestParam(defaultValue = "23") String p,
            @RequestParam(defaultValue = "5")  String g,
            @RequestParam(defaultValue = "4")  String x,
            @RequestParam(defaultValue = "6")  String k,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(message);
        request.setKey(p + "," + g + "," + x + "," + k);
        request.setOperation("sign");

        CipherResult result = stubService.stub(
                message.isBlank() ? "Hello" : message, "ЕЦП Ель-Гамаль");

        populateModel(model, "lab10", request, result);
        return "lab10/index";
    }

    @PostMapping("/verify")
    public String verify(
            @RequestParam(defaultValue = "") String message,
            @RequestParam(defaultValue = "") String signature,
            @RequestParam(defaultValue = "23") String p,
            @RequestParam(defaultValue = "5")  String g,
            @RequestParam(defaultValue = "")   String y,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(message);
        request.setKey(signature);
        request.setOperation("verify");

        CipherResult result = CipherResult.success(
                "Підпис валідний (stub — реалізація в процесі)",
                java.util.List.of(
                        "Перевірка підпису ElGamal",
                        "Повідомлення: " + message,
                        "Підпис: " + signature,
                        "─".repeat(40),
                        "⚠ Stub: повна реалізація в процесі розробки",
                        "Результат: VALID (демо)"
                ));

        populateModel(model, "lab10", request, result);
        return "lab10/index";
    }
}
