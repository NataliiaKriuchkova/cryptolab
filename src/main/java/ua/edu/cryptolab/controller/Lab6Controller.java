// src/main/java/ua/edu/cryptolab/controller/Lab6Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.StubCipherService;

@Controller
@RequestMapping("/lab6")
@RequiredArgsConstructor
public class Lab6Controller extends BaseLabController {

    private final StubCipherService stubService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab6", emptyRequest(), null);
        return "lab6/index";
    }

    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "") String initialState,
            @RequestParam(defaultValue = "") String polynomial,
            @RequestParam(defaultValue = "8") String outputBits,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(initialState);
        request.setKey(polynomial);
        request.setKey2(outputBits);

        CipherResult result = stubService.stub(
                initialState.isBlank() ? "1010" : initialState, "РСЛЗЗ (LFSR)");

        populateModel(model, "lab6", request, result);
        return "lab6/index";
    }
}
