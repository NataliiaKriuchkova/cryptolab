package ua.edu.cryptolab.controller;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import ua.edu.cryptolab.model.LabInfo;

import java.util.List;

@Controller
public class HomeController {

    @GetMapping("/")
    public String home(Model model) {
        model.addAttribute("activePage", "home");
        model.addAttribute("labs", getLabList());
        // НЕ додаємо "request" — він потрібен тільки лабораторним сторінкам
        return "index";  // → templates/index.html
    }

    public static List<LabInfo> getLabList() {
        return List.of(
                new LabInfo(1,  "Шифри перестановки",    "Блочна, вертикальна, подвійна",       "/lab1",  "bi-shuffle",            "bg-primary"),
                new LabInfo(2,  "Шифри заміни",             "Цезар, Хілла, Варіантні",               "/lab2",  "bi-arrow-right-circle", "bg-info"),
                new LabInfo(3,  "Шифри гамування",         "XOR, Інверсний генератор",            "/lab3",  "bi-wave-square",        "bg-danger"),
                new LabInfo(4,  "Шифр Хілла",             "Матричне шифрування",                 "/lab4",  "bi-table",              "bg-warning"),
                new LabInfo(5,  "Шифри гамування",        "Потокові адитивні шифри",             "/lab5",  "bi-wave-square",        "bg-danger"),
                new LabInfo(6,  "РСЛЗЗ (LFSR)",           "Регістр зсуву з зворотним зв'язком",  "/lab6",  "bi-cpu",                "bg-secondary"),
                new LabInfo(7,  "RSA",                    "Асиметричне шифрування",              "/lab7",  "bi-key",                "bg-primary"),
                new LabInfo(8,  "Ель-Гамаль",             "Шифрування та ЕЦП",                  "/lab8",  "bi-shield-lock",        "bg-info"),
                new LabInfo(9,  "Хеш-функції",            "Метод середніх квадратів, XOR",       "/lab9",  "bi-hash",               "bg-success"),
                new LabInfo(10, "Цифровий підпис",        "ElGamal підпис, DSA",                 "/lab10", "bi-pen",                "bg-warning"),
                new LabInfo(11, "Криптоаналіз",           "Частотний аналіз, brute-force",       "/lab11", "bi-search",             "bg-danger")
        );
    }
}
