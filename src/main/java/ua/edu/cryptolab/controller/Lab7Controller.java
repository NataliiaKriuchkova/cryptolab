// src/main/java/ua/edu/cryptolab/controller/Lab7Controller.java
package ua.edu.cryptolab.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import ua.edu.cryptolab.model.CipherRequest;
import ua.edu.cryptolab.model.CipherResult;
import ua.edu.cryptolab.service.asymmetric.RsaService;

@Controller
@RequestMapping("/lab7")
@RequiredArgsConstructor
public class Lab7Controller extends BaseLabController {

}
