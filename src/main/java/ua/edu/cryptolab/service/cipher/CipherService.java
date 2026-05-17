// src/main/java/ua/edu/cryptolab/service/cipher/CipherService.java
package ua.edu.cryptolab.service.cipher;

import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

/**
 * Core interface for all symmetric cipher implementations.
 *
 * Design rationale: Every cipher — whether transposition, substitution,
 * or stream — can be described as encrypt/decrypt operations on text
 * given a key. This interface enforces that contract.
 *
 * Each implementation is a @Service bean. Controllers inject the
 * specific implementation they need via @Autowired + @Qualifier,
 * or via direct field injection.
 */
public interface CipherService {

    /**
     * Encrypts the input text using the provided key(s).
     * @param request Contains inputText, key, and optional parameters
     * @return CipherResult with encrypted text and optional step trace
     */
    CipherResult encrypt(CipherRequest request);

    /**
     * Decrypts the input text using the provided key(s).
     * @param request Contains inputText, key, and optional parameters
     * @return CipherResult with decrypted text and optional step trace
     */
    CipherResult decrypt(CipherRequest request);

    /**
     * Returns the display name of this cipher.
     */
    String getName();

    /**
     * Returns a brief description shown in the UI.
     */
    String getDescription();

    /**
     * Validates the request parameters before processing.
     * @return null if valid, or an error message string
     */
    default String validate(CipherRequest request) {
        if (request.getInputText() == null || request.getInputText().isBlank()) {
            return "Введіть текст для шифрування";
        }
        if (request.getKey() == null || request.getKey().isBlank()) {
            return "Введіть ключ";
        }
        return null;
    }
}