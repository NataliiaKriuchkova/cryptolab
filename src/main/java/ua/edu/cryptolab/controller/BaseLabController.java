// src/main/java/ua/edu/cryptolab/controller/BaseLabController.java
package ua.edu.cryptolab.controller;

import org.springframework.ui.Model;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;

/**
 * Базовий клас для всіх Lab контролерів.
 * Містить спільну логіку наповнення Model.
 */
public abstract class BaseLabController {

    protected void populateModel(Model model, String activePage,
                                 CipherRequest request, CipherResult result) {
        model.addAttribute("activePage", activePage);
        model.addAttribute("labs", HomeController.getLabList());
        model.addAttribute("request", request);
        model.addAttribute("result", result);
    }

    protected CipherRequest emptyRequest() {
        CipherRequest r = new CipherRequest();
        r.setKey("");
        r.setOperation("encrypt");
        return r;
    }
}
