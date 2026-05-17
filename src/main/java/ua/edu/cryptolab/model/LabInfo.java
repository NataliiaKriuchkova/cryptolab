// src/main/java/ua/edu/cryptolab/model/LabInfo.java
package ua.edu.cryptolab.model;

import lombok.AllArgsConstructor;
import lombok.Data;

/**
 * Metadata about each lab — used in sidebar navigation.
 */
@Data
@AllArgsConstructor
public class LabInfo {
    private int number;
    private String title;
    private String subtitle;
    private String url;
    private String icon;       // Bootstrap icon class
    private String badgeColor; // Bootstrap badge color class
}
