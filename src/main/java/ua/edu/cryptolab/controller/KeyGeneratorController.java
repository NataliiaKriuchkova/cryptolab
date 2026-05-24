// src/main/java/ua/edu/cryptolab/controller/KeyGeneratorController.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.service.KeyGeneratorService;
import ua.edu.cryptolab.service.cipher.HillCipherService;
import ua.edu.cryptolab.service.cipher.VariantCipherService;
import ua.edu.cryptolab.service.cipher.GammaCipherService;
import ua.edu.cryptolab.service.cipher.InverseCongruentialGeneratorService;

import java.util.HashMap;
import java.util.Map;

/**
 * REST endpoint for random key generation.
 *
 * Lab 1:
 *   GET /api/keygen/block?size=5
 *   GET /api/keygen/vertical?length=5
 *   GET /api/keygen/equivalent?cols=3&rows=5
 *
 * Lab 2:
 *   GET /api/keygen/caesar
 *   GET /api/keygen/hill
 *   GET /api/keygen/variant?keyword=ДЯДИНА  (також повертає row/col ids)
 */
@RestController
@RequestMapping("/api/keygen")
@RequiredArgsConstructor
public class KeyGeneratorController {

    private final KeyGeneratorService keyGeneratorService;
    private final HillCipherService   hillCipherService;
    private final VariantCipherService variantCipherService;
    private final GammaCipherService gammaCipherService;
    private final InverseCongruentialGeneratorService icgService;

    // ── LAB 1 ────────────────────────────────────────────────────

    @GetMapping("/block")
    public Map<String, String> generateBlockKey(
            @RequestParam(defaultValue = "5") int size) {
        int s = Math.max(2, Math.min(size, 20));
        return Map.of("key", keyGeneratorService.generateBlockKey(s));
    }

    @GetMapping("/vertical")
    public Map<String, String> generateVerticalKey(
            @RequestParam(defaultValue = "6") int length) {
        int l = Math.max(2, Math.min(length, 20));
        return Map.of("key", keyGeneratorService.generateVerticalKey(l));
    }

    @GetMapping("/equivalent")
    public Map<String, String> generateEquivalentKeys(
            @RequestParam(defaultValue = "3") int cols,
            @RequestParam(defaultValue = "5") int rows) {
        int c = Math.max(2, Math.min(cols, 15));
        int r = Math.max(2, Math.min(rows, 15));
        if (c + r > 33) r = 33 - c;
        String[] keys = keyGeneratorService.generateEquivalentKeys(c, r);
        return Map.of("key", keys[0], "key2", keys[1]);
    }

    // ── LAB 2 ────────────────────────────────────────────────────

    /**
     * Шифр Цезаря — випадковий зсув від 1 до 32.
     */
    @GetMapping("/caesar")
    public Map<String, String> generateCaesarKey() {
        int shift = 1 + (int)(Math.random() * 32);
        return Map.of("key", String.valueOf(shift));
    }

    /**
     * Шифр Хілла — випадкова оборотна матриця 3×3 mod 33.
     * Повертає:
     *   key  — 9 чисел через пробіл (рядки матриці підряд)
     *   display — матриця у форматі для відображення
     */
    @GetMapping("/hill")
    public Map<String, String> generateHillKey() {
        String key = hillCipherService.generateKey();
        String display = hillCipherService.formatKeyForDisplay(key);
        Map<String, String> result = new HashMap<>();
        result.put("key", key);
        result.put("display", display);
        return result;
    }

    /**
     * Варіантні шифри — випадкове ключове слово + ідентифікатори рядків/стовпців.
     * Повертає:
     *   key  — ключове слово (гасло для таблиці Трисемус)
     *   key2 — ідентифікатори рядків (6 пар літер через пробіл)
     *   key3 — ідентифікатори стовпців (6 пар літер через пробіл)
     */
    @GetMapping("/variant")
    public Map<String, String> generateVariantKey() {
        // Генеруємо ключове слово
        String keyword = keyGeneratorService.generateVerticalKey(6);
        // Генеруємо обидва набори ідентифікаторів РАЗОМ — гарантовано без перетину
        // 24 унікальні літери: перші 12 → рядки, наступні 12 → стовпці
        String rowIds = variantCipherService.generateRowIdsString();
        String colIds = variantCipherService.generateColIdsString();
        Map<String, String> result = new HashMap<>();
        result.put("key",  keyword);
        result.put("key2", rowIds);
        result.put("key3", colIds);
        return result;
    }

    // ── LAB 3 ────────────────────────────────────────────────────

    /**
     * Гама XOR — випадкова послідовність літер заданої довжини.
     * GET /api/keygen/gamma?length=11
     */
    @GetMapping("/gamma")
    public Map<String, String> generateGamma(
            @RequestParam(defaultValue = "11") int length) {
        int l = Math.max(1, Math.min(length, 100));
        return Map.of("key", gammaCipherService.generateGamma(l));
    }

    /**
     * Інверсний конгруентний генератор — випадкові параметри a, b, m, X₀.
     * GET /api/keygen/icg?length=11
     */
    @GetMapping("/icg")
    public Map<String, String> generateIcgParams(
            @RequestParam(defaultValue = "11") int length) {
        return Map.of("key", icgService.generateParams(length));
    }
}
