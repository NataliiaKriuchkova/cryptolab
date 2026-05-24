// src/main/java/ua/edu/cryptolab/controller/Lab1Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.cipher.BlockTranspositionCipherService;
import ua.edu.cryptolab.service.cipher.EquivalentPermutationCipherService;
import ua.edu.cryptolab.service.cipher.VerticalTranspositionCipherService;

@Controller
@RequestMapping("/lab1")
@RequiredArgsConstructor
public class Lab1Controller extends BaseLabController {

    private final BlockTranspositionCipherService
            blockTranspositionCipherService;

    private final VerticalTranspositionCipherService
            verticalTranspositionCipherService;

    /**
     * ==================================================
     * Equivalent Permutation Cipher Service (ЕП)
     * ==================================================
     */
    private final EquivalentPermutationCipherService
            equivalentPermutationCipherService;

    @GetMapping
    public String showPage(Model model) {

        populateModel(
                model,
                "lab1",
                emptyRequest(),
                null
        );

        return "lab1/index";
    }

    @PostMapping("/process")
    public String process(

            @RequestParam(defaultValue = "")
            String inputText,

            @RequestParam(defaultValue = "")
            String key,

            @RequestParam(defaultValue = "")
            String key2,

            @RequestParam(defaultValue = "encrypt")
            String operation,

            @RequestParam(defaultValue = "block")
            String mode,

            Model model) {

        CipherRequest request =
                new CipherRequest();

        request.setInputText(inputText);
        request.setKey(key);
        request.setKey2(key2);
        request.setOperation(operation);
        request.setMode(mode);

        CipherResult result;

        // ==================================================
        // BLOCK TRANSPOSITION
        // ==================================================

        if ("block".equals(mode)) {

            result = "encrypt".equals(operation)

                    ? blockTranspositionCipherService
                    .encrypt(request)

                    : blockTranspositionCipherService
                    .decrypt(request);

            // ==================================================
            // VERTICAL TRANSPOSITION
            // ==================================================

        } else if ("vertical".equals(mode)) {

            result = "encrypt".equals(operation)

                    ? verticalTranspositionCipherService
                    .encrypt(request)

                    : verticalTranspositionCipherService
                    .decrypt(request);

            // ==================================================
            // EQUIVALENT PERMUTATION (ЕП)
            // ==================================================

        } else if ("equivalent".equals(mode)) {

            result = "encrypt".equals(operation)

                    ? equivalentPermutationCipherService
                    .encrypt(request)

                    : equivalentPermutationCipherService
                    .decrypt(request);

            // ==================================================
            // UNKNOWN MODE
            // ==================================================

        } else {

            result = CipherResult.error(
                    "Невідомий режим шифрування"
            );
        }

        populateModel(
                model,
                "lab1",
                request,
                result
        );

        return "lab1/index";
    }
}
