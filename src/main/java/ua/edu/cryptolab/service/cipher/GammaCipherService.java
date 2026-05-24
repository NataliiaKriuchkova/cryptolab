// src/main/java/ua/edu/cryptolab/service/cipher/GammaCipherService.java
package ua.edu.cryptolab.service.cipher;

import org.springframework.stereotype.Service;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Gamma (XOR) Cipher — additive stream cipher, Lab 3, Variant 6.
 *
 * Variant 6: Addition modulo 2 (XOR).
 *
 * Algorithm:
 *   Encrypt: C_i = P_i XOR K_i
 *   Decrypt: P_i = C_i XOR K_i  (same operation)
 *
 * Letters are encoded as their alphabet index (А=0, Б=1, ..., Я=32).
 * XOR is applied to the numeric codes, result mapped back to alphabet.
 *
 * Key (gamma) format in request.key:
 *   Ukrainian letters, same length as input text (spaces preserved separately).
 *   Example: "ЖУРИХИН"
 */
@Service("gammaCipherService")
public class GammaCipherService implements CipherService {

    private static final String UA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";
    private static final int N = UA.length(); // 33

    private final Random random = new Random();

    @Override public String getName()        { return "Шифр гамування (XOR, mod 2)"; }
    @Override public String getDescription() {
        return "Адитивний потоковий шифр. C_i = P_i ⊕ K_i (XOR кодів літер).";
    }

    @Override
    public String validate(CipherRequest request) {
        if (request.getInputText() == null || request.getInputText().isBlank())
            return "Введіть текст";
        if (request.getKey() == null || request.getKey().isBlank())
            return "Введіть або згенеруйте гаму (ключ)";
        return null;
    }

    // ==================================================
    // ENCRYPT  (= DECRYPT, XOR is symmetric)
    // ==================================================

    @Override
    public CipherResult encrypt(CipherRequest request) {
        return process(request, "Шифрування");
    }

    @Override
    public CipherResult decrypt(CipherRequest request) {
        return process(request, "Дешифрування");
    }

    private CipherResult process(CipherRequest request, String opName) {
        String validErr = validate(request);
        if (validErr != null) return CipherResult.error(validErr);

        String rawText  = request.getInputText().toUpperCase();
        String gammaRaw = request.getKey().toUpperCase().replaceAll("\\s", "");

        // Extract only UA letters from input (preserve space positions separately)
        StringBuilder textLetters = new StringBuilder();
        for (char c : rawText.toCharArray())
            if (UA.indexOf(c) >= 0) textLetters.append(c);

        String text  = textLetters.toString();
        String gamma = gammaRaw;

        List<String> steps = new ArrayList<>();

        steps.add("КРОК 1 — кодування алфавіту:");
        steps.add("А=0, Б=1, В=2, ..., Я=32  (N = 33)");
        steps.add("Операція: " + opName + " — XOR (додавання по модулю 2)");
        steps.add("Формула:  C_i = P_i ⊕ K_i");
        steps.add("─".repeat(50));

        // Validate gamma length
        if (gamma.length() < text.length()) {
            return CipherResult.error(
                    "Гама коротша за текст: текст " + text.length() + " літер, гама " + gamma.length() + ".\n" +
                            "Натисніть 🎲 або подовжте гаму."
            );
        }
        // Use only as many gamma chars as needed
        gamma = gamma.substring(0, text.length());

        steps.add("КРОК 2 — текст (літери): " + text);
        steps.add("Гама (ключ):              " + gamma);
        steps.add("─".repeat(50));
        steps.add("КРОК 3 — побітовий XOR кодів символів:");
        steps.add("");

        StringBuilder resultLetters = new StringBuilder();

        for (int i = 0; i < text.length(); i++) {
            char p = text.charAt(i);
            char k = gamma.charAt(i);
            int pCode = UA.indexOf(p);
            int kCode = UA.indexOf(k);

            if (kCode < 0) {
                return CipherResult.error(
                        "Символ гами '" + k + "' не належить до українського алфавіту."
                );
            }

            // XOR of alphabet indices
            int cCode = pCode ^ kCode;

            // XOR can exceed 32 — we keep it as-is within 6 bits (max 63),
            // but map back to alphabet mod N for display
            // Per the theory: codes are XOR-ed, result interpreted as new code mod N
            int mappedCode = cCode % N;
            char cChar = UA.charAt(mappedCode);
            resultLetters.append(cChar);

            // Show binary representation
            String pBin = String.format("%6s", Integer.toBinaryString(pCode)).replace(' ', '0');
            String kBin = String.format("%6s", Integer.toBinaryString(kCode)).replace(' ', '0');
            String cBin = String.format("%6s", Integer.toBinaryString(cCode)).replace(' ', '0');

            steps.add(String.format("%-2s (%-2d, %s)  ⊕  %-2s (%-2d, %s)  =  %s (%-2d, %s)  →  %-2s",
                    p, pCode, pBin,
                    k, kCode, kBin,
                    cBin, mappedCode, String.format("%6s", Integer.toBinaryString(mappedCode)).replace(' ', '0'),
                    cChar));
        }

        steps.add("");
        steps.add("─".repeat(50));

        // Restore spaces from original text
        String resultWithSpaces = restoreSpaces(rawText, resultLetters.toString());

        steps.add("КРОК 4 — результат:");
        steps.add(opName + ": " + resultWithSpaces);

        return CipherResult.success(resultWithSpaces, steps);
    }

    // ==================================================
    // RANDOM GAMMA GENERATION
    // ==================================================

    /**
     * Generates a random gamma (key) of given length.
     * Returns a string of Ukrainian letters.
     */
    public String generateGamma(int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++)
            sb.append(UA.charAt(random.nextInt(N)));
        return sb.toString();
    }

    // ==================================================
    // HELPER
    // ==================================================

    private String restoreSpaces(String original, String processedLetters) {
        StringBuilder result = new StringBuilder();
        int idx = 0;
        for (char c : original.toCharArray()) {
            if (UA.indexOf(c) >= 0) {
                if (idx < processedLetters.length())
                    result.append(processedLetters.charAt(idx++));
            } else {
                result.append(c);
            }
        }
        return result.toString();
    }
}
