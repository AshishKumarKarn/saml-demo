package com.example.saml.sp.web;

import com.example.saml.sp.model.AuthenticatedUser;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.servlet.view.RedirectView;

/**
 * The protected profile page ({@code GET /profile}) and logout ({@code GET /logout}).
 *
 * <p>{@code /profile} is gated on a SAML-authenticated session: if none exists, the user is bounced
 * into the SSO flow (with {@code returnTo=/profile}). It renders the identity and attributes pulled
 * from the validated assertion.
 */
@Controller
public class ProfileController {

    @GetMapping("/profile")
    public Object profile(HttpSession session, Model model) {
        AuthenticatedUser user = (AuthenticatedUser) session.getAttribute(
                AssertionConsumerController.AUTHENTICATED_USER);
        if (user == null) {
            // Not authenticated yet — start SSO and come back here.
            return new RedirectView("/login?returnTo=/profile");
        }
        model.addAttribute("user", user);
        return "profile";
    }

    @GetMapping("/logout")
    public RedirectView logout(HttpSession session) {
        session.invalidate();
        return new RedirectView("/");
    }
}
