package com.example.saml.sp.web;

import com.example.saml.sp.model.AuthenticatedUser;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * The SP home page ({@code GET /}). Public; shows a login link or, if already authenticated, a link to
 * the protected profile page.
 */
@Controller
public class HomeController {

    @GetMapping("/")
    public String home(HttpSession session, Model model) {
        AuthenticatedUser user = (AuthenticatedUser) session.getAttribute(
                AssertionConsumerController.AUTHENTICATED_USER);
        model.addAttribute("user", user);
        return "index";
    }
}
