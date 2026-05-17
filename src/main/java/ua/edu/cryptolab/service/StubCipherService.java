// src/main/java/ua/edu/cryptolab/service/StubCipherService.java
package ua.edu.cryptolab.service;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherResult;

import java.util.List;

/**
 * Stub service — повертає placeholder results для ще не реалізованих алгоритмів.
 * Замінити реальною реалізацією пізніше.
 */
@Service
public class StubCipherService {

    public CipherResult stub(String inputText, String labName) {
        if (inputText == null || inputText.isBlank()) {
            return CipherResult.error("Введіть текст для обробки");
        }

        List<String> steps = List.of(
                "Алгоритм: " + labName,
                "Вхідний текст: " + inputText.substring(0, Math.min(inputText.length(), 50)),
                "─".repeat(40),
                "⚠ Повна реалізація алгоритму в процесі розробки.",
                "Поки що показується демонстраційний результат.",
                "─".repeat(40),
                "Результат (stub): " + scramble(inputText)
        );

        return CipherResult.success("[STUB] " + scramble(inputText), steps);
    }

    // Простий скремблер для демонстрації
    private String scramble(String text) {
        StringBuilder sb = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (Character.isLetter(c)) {
                sb.append((char) (c + 1));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
