// src/main/java/ua/edu/cryptolab/controller/FileController.java
package ua.edu.cryptolab.controller;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Handles file download of cipher results.
 * Called via fetch() from JavaScript.
 */
@RestController
@RequestMapping("/api/file")
public class FileController {

    @PostMapping("/download")
    public ResponseEntity<byte[]> downloadResult(
            @RequestParam String content,
            @RequestParam(defaultValue = "result") String filename) {

        String timestamp = LocalDateTime.now()
                .format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"));
        String fullFilename = filename + "_" + timestamp + ".txt";

        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + fullFilename + "\"")
                .contentType(MediaType.TEXT_PLAIN)
                .body(bytes);
    }
}
