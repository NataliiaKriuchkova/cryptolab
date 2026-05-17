// src/main/java/ua/edu/cryptolab/model/CipherRequest.java
package ua.edu.cryptolab.model;

import lombok.Data;

/**
 * Universal request model for all cipher operations.
 * Used as form backing object in Thymeleaf forms.
 */
@Data
public class CipherRequest {
    private String inputText = "";
    private String key = "";
    private String key2 = "";       // Second key for ciphers that need it (Hill: matrix size)
    private String key3 = "";       // Third parameter (e.g. prime p for ElGamal)
    private String operation = "encrypt"; // "encrypt" or "decrypt"
    private String mode = "default";      // Algorithm mode/variant
}
