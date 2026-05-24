// src/main/java/ua/edu/cryptolab/controller/KeyGeneratorController.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.service.KeyGeneratorService;

import java.util.HashMap;
import java.util.Map;

/**
 * REST endpoint for random key generation.
 * Called via fetch() from lab1/index.html JavaScript.
 *
 * GET /api/keygen/block?size=5         → { "key": "3 1 5 2 4" }
 * GET /api/keygen/vertical?length=5    → { "key": "НДМЖБ" }
 * GET /api/keygen/equivalent?cols=3&rows=5 → { "key": "АВД", "key2": "ГЄЖЗИ" }
 */
@RestController
@RequestMapping("/api/keygen")
@RequiredArgsConstructor
public class KeyGeneratorController {

    private final KeyGeneratorService keyGeneratorService;

    @GetMapping("/block")
    public Map<String, String> generateBlockKey(
            @RequestParam(defaultValue = "5") int size) {

        // Clamp to reasonable range
        int safeSize = Math.max(2, Math.min(size, 20));

        Map<String, String> result = new HashMap<>();
        result.put("key", keyGeneratorService.generateBlockKey(safeSize));
        return result;
    }

    @GetMapping("/vertical")
    public Map<String, String> generateVerticalKey(
            @RequestParam(defaultValue = "5") int length) {

        int safeLen = Math.max(2, Math.min(length, 20));

        Map<String, String> result = new HashMap<>();
        result.put("key", keyGeneratorService.generateVerticalKey(safeLen));
        return result;
    }

    @GetMapping("/equivalent")
    public Map<String, String> generateEquivalentKeys(
            @RequestParam(defaultValue = "3") int cols,
            @RequestParam(defaultValue = "5") int rows) {

        int safeCols = Math.max(2, Math.min(cols, 15));
        int safeRows = Math.max(2, Math.min(rows, 15));

        // Make sure cols+rows doesn't exceed alphabet size (33)
        if (safeCols + safeRows > 33) {
            safeRows = 33 - safeCols;
        }

        String[] keys = keyGeneratorService.generateEquivalentKeys(safeCols, safeRows);

        Map<String, String> result = new HashMap<>();
        result.put("key",  keys[0]);
        result.put("key2", keys[1]);
        return result;
    }
}
