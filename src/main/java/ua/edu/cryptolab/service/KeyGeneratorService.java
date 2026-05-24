// src/main/java/ua/edu/cryptolab/service/KeyGeneratorService.java
package ua.edu.cryptolab.service;

import org.springframework.stereotype.Service;

import java.util.*;

/**
 * Generates random keys for Lab 1 cipher modes.
 *
 * block      → numeric permutation key, e.g. "3 1 5 2 4"
 * vertical   → Ukrainian word key, e.g. "ДЯДИНА"
 * equivalent → two Ukrainian word keys (column + row)
 */
@Service
public class KeyGeneratorService {

    // Ukrainian alphabet (without Ё) — same as CaesarCipherService
    private static final String UA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";

    private final Random random = new Random();

    // ============================================================
    // BLOCK TRANSPOSITION — numeric permutation key
    // ============================================================

    /**
     * Generates a random block-transposition key of given size.
     * Returns space-separated 1-based permutation, e.g. "3 1 5 2 4".
     *
     * @param blockSize number of positions (default 5 for variant 6)
     */
    public String generateBlockKey(int blockSize) {
        List<Integer> positions = new ArrayList<>();
        for (int i = 1; i <= blockSize; i++) {
            positions.add(i);
        }
        Collections.shuffle(positions, random);

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < positions.size(); i++) {
            if (i > 0) sb.append(' ');
            sb.append(positions.get(i));
        }
        return sb.toString();
    }

    // ============================================================
    // VERTICAL TRANSPOSITION — word key
    // ============================================================

    /**
     * Generates a random Ukrainian word-style key of given length.
     * All letters are unique to guarantee a well-defined column order.
     *
     * @param length desired key length (default 5 for variant 6)
     */
    public String generateVerticalKey(int length) {
        // Shuffle alphabet and take first `length` chars
        List<Character> letters = new ArrayList<>();
        for (char c : UA.toCharArray()) {
            letters.add(c);
        }
        Collections.shuffle(letters, random);

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            sb.append(letters.get(i));
        }
        return sb.toString();
    }

    // ============================================================
    // EQUIVALENT PERMUTATION — two word keys (columns + rows)
    // ============================================================

    /**
     * Generates a pair of random keys for the double-transposition /
     * equivalent-permutation cipher.
     *
     * @param columns number of columns (length of column key)
     * @param rows    number of rows    (length of row key)
     * @return String[2]: [0] = column key, [1] = row key
     */
    public String[] generateEquivalentKeys(int columns, int rows) {
        // Shuffle alphabet once, then split into two non-overlapping ranges
        List<Character> letters = new ArrayList<>();
        for (char c : UA.toCharArray()) {
            letters.add(c);
        }
        Collections.shuffle(letters, random);

        StringBuilder colKey = new StringBuilder();
        for (int i = 0; i < columns; i++) {
            colKey.append(letters.get(i));
        }

        StringBuilder rowKey = new StringBuilder();
        for (int i = columns; i < columns + rows; i++) {
            rowKey.append(letters.get(i));
        }

        return new String[]{colKey.toString(), rowKey.toString()};
    }
}
