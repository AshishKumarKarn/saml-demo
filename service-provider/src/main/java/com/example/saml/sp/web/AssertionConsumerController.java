package com.example.saml.sp.web;

import com.example.saml.sp.model.AuthenticatedUser;
import com.example.saml.sp.service.SamlResponseValidator;
import com.example.saml.sp.xml.SamlCodec;
import com.example.saml.sp.xml.SignatureValidator;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.view.RedirectView;

/**
 * The <b>Assertion Consumer Service</b> ({@code POST /sp/acs}) — the SP's landing endpoint for the
 * HTTP-POST binding.
 *
 * <p>The browser delivers the IdP's {@code SAMLResponse} (Base64) plus {@code RelayState} here. We
 * decode it, hand it to {@link SamlResponseValidator} along with the AuthnRequest ID we stashed in the
 * session, and — only if every check passes — establish an authenticated session and send the user on
 * to their original destination.
 */
@Controller
public class AssertionConsumerController {

    private static final Logger log = LoggerFactory.getLogger(AssertionConsumerController.class);

    /** Session attribute holding the authenticated user. */
    public static final String AUTHENTICATED_USER = "authenticatedUser";

    private final SamlResponseValidator validator;

    public AssertionConsumerController(SamlResponseValidator validator) {
        this.validator = validator;
    }

    @PostMapping("/sp/acs")
    public Object consume(@RequestParam("SAMLResponse") String samlResponse,
                          @RequestParam(value = "RelayState", required = false) String relayState,
                          HttpSession session,
                          Model model) {

        String xml = SamlCodec.fromBase64(samlResponse);

        // The request ID we issued (null for IdP-initiated). Consume it so it can't be replayed.
        String expectedInResponseTo = (String) session.getAttribute(LoginController.AUTHN_REQUEST_ID);
        session.removeAttribute(LoginController.AUTHN_REQUEST_ID);

        try {
            AuthenticatedUser user = validator.validate(xml, expectedInResponseTo);
            session.setAttribute(AUTHENTICATED_USER, user);
            log.debug("Authenticated user={} via SAML", user.nameId());

            String target = (relayState != null && relayState.startsWith("/")) ? relayState : "/profile";
            return new RedirectView(target);
        } catch (SamlResponseValidator.ValidationException | SignatureValidator.SignatureValidationException e) {
            // Surface validation failures on a readable error page rather than a stack trace.
            log.warn("SAML validation failed: {}", e.getMessage());
            model.addAttribute("reason", e.getMessage());
            return "error";
        }
    }
}
