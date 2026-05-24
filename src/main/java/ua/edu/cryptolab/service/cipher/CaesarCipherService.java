// src/main/java/ua/edu/cryptolab/service/cipher/CaesarCipherService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.ArrayList;
import java.util.List;

/**
 * Caesar Cipher — additive substitution cipher.
 *
 * Variant 6 specifics (from Lec2):
 *   - Ukrainian alphabet (33 chars: А-Я without Ё)
 *   - Key = shift value (e.g. 3)
 *   - Default shift for variant 6: 3 positions left
 *
 * Encrypt: C(i) = (P(i) + K) mod N
 * Decrypt: P(i) = (C(i) - K + N) mod N
 * where N = alphabet size
 *
 * NO external crypto libraries used — pure arithmetic.
 */
@Service("caesarCipherService")
public class CaesarCipherService implements CipherService {

    // Ukrainian alphabet — 33 characters
    private static final String UKRAINIAN_ALPHABET = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";
    private static final int ALPHABET_SIZE = UKRAINIAN_ALPHABET.length(); // 33

    // Latin alphabet for mixed-language support
    private static final String LATIN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final int LATIN_SIZE = LATIN_ALPHABET.length(); // 26

    @Override
    public String getName() {
        return "Шифр Цезаря";
    }

    @Override
    public String getDescription() {
        return "Адитивний шифр простої заміни. Кожен символ зсувається на K позицій в алфавіті.";
    }

    @Override
    public String validate(CipherRequest request) {
        if (request.getInputText() == null || request.getInputText().isBlank()) {
            return "Введіть текст";
        }
        try {
            int shift = Integer.parseInt(request.getKey().trim());
            if (shift < 0) return "Ключ (зсув) не може бути від'ємним";
        } catch (NumberFormatException e) {
            return "Ключ має бути цілим числом (величина зсуву)";
        }
        return null;
    }

    @Override
    public CipherResult encrypt(CipherRequest request) {
        String validationError = validate(request);
        if (validationError != null) {
            return CipherResult.error(validationError);
        }

        int shift = Integer.parseInt(request.getKey().trim());
        String input = request.getInputText().toUpperCase();
        List<String> steps = new ArrayList<>();
        StringBuilder result = new StringBuilder();

        steps.add("КРОК 1 — параметри шифрування:");
        steps.add(String.format("Алфавіт: %s (%d символів)", UKRAINIAN_ALPHABET, ALPHABET_SIZE));
        steps.add(String.format("Ключ (зсув K = %d)", shift));
        steps.add("Формула: C(i) = (P(i) + K) mod " + ALPHABET_SIZE);
        steps.add("─".repeat(50));
        steps.add("КРОК 2 — шифруємо кожен символ:");

        for (char ch : input.toCharArray()) {
            int uaIndex = UKRAINIAN_ALPHABET.indexOf(ch);
            int latIndex = LATIN_ALPHABET.indexOf(ch);

            if (uaIndex >= 0) {
                // Ukrainian character
                int encryptedIndex = (uaIndex + shift) % ALPHABET_SIZE;
                char encryptedChar = UKRAINIAN_ALPHABET.charAt(encryptedIndex);
                result.append(encryptedChar);
                steps.add(String.format(
                        "%s → позиція %d → (%d + %d) mod %d = %d → %s",
                        ch, uaIndex, uaIndex, shift, ALPHABET_SIZE, encryptedIndex, encryptedChar
                ));
            } else if (latIndex >= 0) {
                // Latin character
                int encryptedIndex = (latIndex + shift) % LATIN_SIZE;
                char encryptedChar = LATIN_ALPHABET.charAt(encryptedIndex);
                result.append(encryptedChar);
                steps.add(String.format(
                        "%s (лат.) → позиція %d → (%d + %d) mod %d = %d → %s",
                        ch, latIndex, latIndex, shift, LATIN_SIZE, encryptedIndex, encryptedChar
                ));
            } else {
                // Preserve spaces, digits, punctuation
                result.append(ch);
                steps.add(String.format("%s → не в алфавіті → залишається без змін", ch));
            }
        }

        steps.add("─".repeat(50));
        steps.add("КРОК 3 — результат:");
        steps.add("Результат: " + result);

        return CipherResult.success(result.toString(), steps);
    }

    @Override
    public CipherResult decrypt(CipherRequest request) {
        String validationError = validate(request);
        if (validationError != null) {
            return CipherResult.error(validationError);
        }

        int shift = Integer.parseInt(request.getKey().trim());
        String input = request.getInputText().toUpperCase();
        List<String> steps = new ArrayList<>();
        StringBuilder result = new StringBuilder();

        steps.add("КРОК 1 — параметри дешифрування:");
        steps.add(String.format("Алфавіт: %s (%d символів)", UKRAINIAN_ALPHABET, ALPHABET_SIZE));
        steps.add(String.format("Ключ (зсув K = %d)", shift));
        steps.add("Формула: P(i) = (C(i) - K + N) mod " + ALPHABET_SIZE);
        steps.add("─".repeat(50));
        steps.add("КРОК 2 — дешифруємо кожен символ:");

        for (char ch : input.toCharArray()) {
            int uaIndex = UKRAINIAN_ALPHABET.indexOf(ch);
            int latIndex = LATIN_ALPHABET.indexOf(ch);

            if (uaIndex >= 0) {
                int decryptedIndex = (uaIndex - shift + ALPHABET_SIZE) % ALPHABET_SIZE;
                char decryptedChar = UKRAINIAN_ALPHABET.charAt(decryptedIndex);
                result.append(decryptedChar);
                steps.add(String.format(
                        "%s → позиція %d → (%d - %d + %d) mod %d = %d → %s",
                        ch, uaIndex, uaIndex, shift, ALPHABET_SIZE, ALPHABET_SIZE, decryptedIndex, decryptedChar
                ));
            } else if (latIndex >= 0) {
                int decryptedIndex = (latIndex - shift + LATIN_SIZE) % LATIN_SIZE;
                char decryptedChar = LATIN_ALPHABET.charAt(decryptedIndex);
                result.append(decryptedChar);
                steps.add(String.format(
                        "%s (лат.) → позиція %d → (%d - %d + %d) mod %d = %d → %s",
                        ch, latIndex, latIndex, shift, LATIN_SIZE, LATIN_SIZE, decryptedIndex, decryptedChar
                ));
            } else {
                result.append(ch);
                steps.add(String.format("%s → не в алфавіті → залишається без змін", ch));
            }
        }

        steps.add("─".repeat(50));
        steps.add("КРОК 3 — результат:");
        steps.add("Результат: " + result);

        return CipherResult.success(result.toString(), steps);
    }

    /**
     * Brute-force attack — tries all possible shifts.
     * Used in the Cryptanalysis lab (Lab 11).
     */
    public List<String> bruteForce(String ciphertext) {
        List<String> results = new ArrayList<>();
        String input = ciphertext.toUpperCase();

        for (int k = 0; k < ALPHABET_SIZE; k++) {
            StringBuilder sb = new StringBuilder();
            for (char ch : input.toCharArray()) {
                int idx = UKRAINIAN_ALPHABET.indexOf(ch);
                if (idx >= 0) {
                    sb.append(UKRAINIAN_ALPHABET.charAt((idx - k + ALPHABET_SIZE) % ALPHABET_SIZE));
                } else {
                    sb.append(ch);
                }
            }
            results.add(String.format("K=%2d: %s", k, sb));
        }
        return results;
    }
}
