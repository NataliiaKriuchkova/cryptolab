package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.cipher.CaesarCipherService;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

@Controller
@RequestMapping("/lab2")
@RequiredArgsConstructor
public class Lab2Controller {

    private final CaesarCipherService caesarCipherService;

    // ── GET /lab2 — порожня форма ──────────────────────────────────────────
    @GetMapping
    public String showPage(Model model) {
        model.addAttribute("activePage", "lab2");
        model.addAttribute("labs", HomeController.getLabList());
        // request = null → шаблон показує порожню форму
        model.addAttribute("request", null);
        model.addAttribute("result", null);
        return "lab2/index";
    }

    // ── POST /lab2/process — шифрування/дешифрування ──────────────────────
    @PostMapping("/process")
    public String process(
            @RequestParam(defaultValue = "")        String inputText,
            @RequestParam(defaultValue = "3")       String key,
            @RequestParam(defaultValue = "encrypt") String operation,
            Model model) {

        // Збираємо об'єкт запиту (для збереження значень у формі)
        CipherRequest request = new CipherRequest();
        request.setInputText(inputText);
        request.setKey(key);
        request.setOperation(operation);

        CipherResult result = "encrypt".equals(operation)
                ? caesarCipherService.encrypt(request)
                : caesarCipherService.decrypt(request);

        model.addAttribute("activePage", "lab2");
        model.addAttribute("labs", HomeController.getLabList());
        model.addAttribute("request", request);
        model.addAttribute("result", result);
        return "lab2/index";
    }

    // ── POST /lab2/upload — завантаження .txt файлу ───────────────────────
    @PostMapping("/upload")
    public String uploadFile(
            @RequestParam("file")                   MultipartFile file,
            @RequestParam(defaultValue = "3")       String key,
            @RequestParam(defaultValue = "encrypt") String operation,
            Model model) throws IOException {

        CipherRequest request = new CipherRequest();
        request.setKey(key);
        request.setOperation(operation);

        if (!file.isEmpty()) {
            String content = new String(file.getBytes(), StandardCharsets.UTF_8);
            request.setInputText(content);
        }

        model.addAttribute("activePage", "lab2");
        model.addAttribute("labs", HomeController.getLabList());
        model.addAttribute("request", request);
        model.addAttribute("result", null);
        model.addAttribute("uploadSuccess",
                "Файл завантажено: " + file.getOriginalFilename() +
                        " (" + file.getSize() + " байт)");
        return "lab2/index";
    }
}
