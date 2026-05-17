// src/main/java/ua/edu/cryptolab/controller/Lab9Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.StubCipherService;

import java.util.ArrayList;
import java.util.List;

@Controller
@RequestMapping("/lab9")
@RequiredArgsConstructor
public class Lab9Controller extends BaseLabController {

    private final StubCipherService stubService;

    @GetMapping
    public String showPage(Model model) {
        populateModel(model, "lab9", emptyRequest(), null);
        return "lab9/index";
    }

    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "") String inputText,
            @RequestParam(defaultValue = "last_second") String variant,
            Model model) {

        CipherRequest request = new CipherRequest();
        request.setInputText(inputText);
        request.setKey(variant);

        CipherResult result = computeChecksum(inputText, variant);

        populateModel(model, "lab9", request, result);
        return "lab9/index";
    }

    /**
     * Варіант 6: "Остання та передостання" цифри + XOR
     * Метод середніх квадратів
     */
    private CipherResult computeChecksum(String text, String variant) {
        if (text.isBlank()) return CipherResult.error("Введіть текст");

        List<String> steps = new ArrayList<>();
        steps.add("Метод хешування: Метод середніх квадратів");
        steps.add("Варіант 6: Остання та передостання цифри + XOR");
        steps.add("─".repeat(45));

        StringBuilder hashResult = new StringBuilder();

        for (char ch : text.toCharArray()) {
            int val = (int) ch;
            long squared = (long) val * val;
            String sqStr = String.valueOf(squared);

            // Варіант 6: остання та передостання цифри
            int last = Character.getNumericValue(sqStr.charAt(sqStr.length() - 1));
            int secondLast = sqStr.length() > 1
                    ? Character.getNumericValue(sqStr.charAt(sqStr.length() - 2))
                    : 0;

            int combined = last ^ secondLast; // XOR — варіант 6

            steps.add(String.format(
                    "'%c' → ASCII=%d → %d² = %d → остання=%d, передостання=%d → XOR=%d",
                    ch, val, val, squared, last, secondLast, combined));

            hashResult.append(combined);
        }

        steps.add("─".repeat(45));
        steps.add("Хеш: " + hashResult);

        return CipherResult.success(hashResult.toString(), steps);
    }
}
