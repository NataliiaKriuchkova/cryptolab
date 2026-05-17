// src/main/java/ua/edu/cryptolab/model/CipherResult.java
package ua.edu.cryptolab.model;

import lombok.Builder;
import lombok.Data;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * Result object returned from service layer to controller.
 * Contains output text, step-by-step explanation, and metadata.
 */
@Data
@Builder
public class CipherResult {
    private String outputText;
    private boolean success;
    private String errorMessage;

    @Builder.Default
    private List<String> steps = new ArrayList<>();  // Step-by-step explanation

    @Builder.Default
    private String timestamp = LocalDateTime.now()
            .format(DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm:ss"));

    // Factory methods for convenience
    public static CipherResult success(String output) {
        return CipherResult.builder()
                .outputText(output)
                .success(true)
                .build();
    }

    public static CipherResult success(String output, List<String> steps) {
        return CipherResult.builder()
                .outputText(output)
                .success(true)
                .steps(steps)
                .build();
    }

    public static CipherResult error(String message) {
        return CipherResult.builder()
                .outputText("")
                .success(false)
                .errorMessage(message)
                .build();
    }
}
