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
                new LabInfo(1, "Шифри перестановки", "Симетричне шифрування", "/lab1", "bi-shuffle", "bg-primary"),
                new LabInfo(2, "Шифри заміни", "Симетричне шифрування", "/lab2", "bi-arrow-right-circle", "bg-info"),
                new LabInfo(3, "Шифри гамування", "Генератори псевдовипадкових послідовностей", "/lab3", "bi-wave-square", "bg-danger"),
                new LabInfo(4, "РСЛЗЗ (LFSR)", "Шифри гамування. Частина 2", "/lab4", "bi-cpu", "bg-warning"),
                new LabInfo(5, "RSA", "Асиметричне шифрування з відкритими ключами", "/lab5", "bi-key", "bg-success"),
                new LabInfo(6, "Ранець (Merkle–Hellman)", "Асиметричне шифрування", "/lab6", "bi-box", "bg-secondary"),
                new LabInfo(7, "Ель-Гамаль", "Асиметричне шифрування", "/lab7", "bi-shield-lock", "bg-danger"),
                new LabInfo(8, "Хешування", "Створення та аналіз хеш-функцій", "/lab8", "bi-hash", "bg-info"),
                new LabInfo(9, "Електронний підпис", "Хешування та ЕЦП", "/lab9", "bi-pen", "bg-success"),
                new LabInfo(10, "Криптоаналіз", "Основи криптоаналізу", "/lab10", "bi-search", "bg-warning")
        );
    }
}
