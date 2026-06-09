package com.example.saml.sp.xml;

import com.example.saml.sp.credential.IdpTrust;
import org.springframework.stereotype.Component;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;

/**
 * Verifies the enveloped XML signature on a SAML {@code <Assertion>}.
 *
 * <p>Two things must both hold for the signature to be accepted:
 * <ol>
 *   <li><b>Cryptographic validity</b> — the signature verifies against the <em>pinned</em> IdP public
 *       key (we deliberately ignore the key advertised in the message's own {@code <KeyInfo>}, so a
 *       signature made with some other key is rejected even if it is internally consistent).</li>
 *   <li><b>Reference binding</b> — the signature's {@code Reference} actually points at the assertion
 *       we are about to trust. This closes the classic <em>XML Signature Wrapping</em> attack, where a
 *       valid signature is moved to cover a decoy element while a forged assertion rides alongside.</li>
 * </ol>
 */
@Component
public class SignatureValidator {

    private final IdpTrust idpTrust;

    public SignatureValidator(IdpTrust idpTrust) {
        this.idpTrust = idpTrust;
    }

    /** Thrown when an assertion's signature is missing, malformed, or invalid. */
    public static class SignatureValidationException extends RuntimeException {
        public SignatureValidationException(String message) {
            super(message);
        }
    }

    /**
     * Validates the enveloped signature inside {@code assertion}.
     *
     * @param assertion the {@code <Assertion>} element (carrying its own {@code <ds:Signature>})
     * @throws SignatureValidationException if no valid signature over this assertion is present
     */
    public void verify(Element assertion) {
        String assertionId = assertion.getAttribute("ID");
        if (assertionId.isBlank()) {
            throw new SignatureValidationException("Assertion has no ID attribute");
        }
        // Register ID so the signature's Reference URI="#id" resolves to this element.
        assertion.setIdAttribute("ID", true);

        // The signature must be a direct child of the assertion (enveloped), not buried elsewhere.
        Element signatureElement = directChildSignature(assertion);
        if (signatureElement == null) {
            throw new SignatureValidationException("Assertion is not signed");
        }

        try {
            XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");
            // Validate against the pinned IdP key — NOT whatever KeyInfo claims.
            DOMValidateContext context = new DOMValidateContext(idpTrust.getPublicKey(), signatureElement);
            XMLSignature signature = factory.unmarshalXMLSignature(context);

            if (!signature.validate(context)) {
                throw new SignatureValidationException("Signature is cryptographically invalid");
            }

            // Defense-in-depth: confirm the (now-verified) signature really covers THIS assertion.
            boolean coversAssertion = signature.getSignedInfo().getReferences().stream()
                    .map(Reference::getURI)
                    .anyMatch(uri -> ("#" + assertionId).equals(uri));
            if (!coversAssertion) {
                throw new SignatureValidationException(
                        "Signature does not reference the asserted element (possible wrapping attack)");
            }
        } catch (SignatureValidationException e) {
            throw e;
        } catch (Exception e) {
            throw new SignatureValidationException("Signature validation failed: " + e.getMessage());
        }
    }

    /** Finds a {@code <ds:Signature>} that is a direct child of the given element. */
    private Element directChildSignature(Element parent) {
        NodeList sigs = parent.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        for (int i = 0; i < sigs.getLength(); i++) {
            if (sigs.item(i).getParentNode() == parent) {
                return (Element) sigs.item(i);
            }
        }
        return null;
    }
}
