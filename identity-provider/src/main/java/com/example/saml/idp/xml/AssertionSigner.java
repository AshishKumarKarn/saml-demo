package com.example.saml.idp.xml;

import com.example.saml.idp.credential.SigningCredential;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import java.util.List;

/**
 * Applies an <b>enveloped XML Signature</b> (XML-DSig) to a SAML {@code <Assertion>}.
 *
 * <p>This is what makes an assertion trustworthy: the SP can verify, using only the IdP's public
 * certificate, that the assertion was minted by this IdP and not altered in transit (it travels
 * through the user's browser, so tamper-resistance is essential).
 *
 * <p>Algorithm choices follow current SAML hardening guidance:
 * <ul>
 *   <li>signature: <b>RSA-SHA256</b>;</li>
 *   <li>digest: <b>SHA-256</b>;</li>
 *   <li>canonicalization: <b>Exclusive C14N</b> (stable across namespace prefix changes);</li>
 *   <li>transforms on the reference: <b>enveloped</b> (so the {@code <Signature>} can live inside the
 *       very element it signs) followed by exclusive C14N.</li>
 * </ul>
 * The signing certificate is embedded in {@code <ds:KeyInfo><ds:X509Data>} so the SP can match it
 * against the IdP cert it has pinned.
 */
@Component
public class AssertionSigner {

    private static final String ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";

    private final SigningCredential credential;

    public AssertionSigner(SigningCredential credential) {
        this.credential = credential;
    }

    /**
     * Signs the given {@code <Assertion>} element in place. The {@code <ds:Signature>} is inserted
     * immediately after {@code <saml:Issuer>}, as required by the SAML schema.
     *
     * @param document  the owning document (its {@code <Response>} wrapper is left untouched)
     * @param assertion the {@code <Assertion>} element to sign; must carry an {@code ID} attribute
     */
    public void signAssertion(Document document, Element assertion) {
        try {
            String assertionId = assertion.getAttribute("ID");
            // Register ID so the signature Reference URI="#id" resolves during signing AND validation.
            assertion.setIdAttribute("ID", true);

            XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");

            // Reference: digest the whole assertion (URI="#id"), after enveloped + exclusive-c14n transforms.
            Reference reference = factory.newReference(
                    "#" + assertionId,
                    factory.newDigestMethod(DigestMethod.SHA256, null),
                    List.of(
                            factory.newTransform(Transform.ENVELOPED, (javax.xml.crypto.dsig.spec.TransformParameterSpec) null),
                            factory.newTransform(CanonicalizationMethod.EXCLUSIVE, (javax.xml.crypto.dsig.spec.C14NMethodParameterSpec) null)),
                    null, null);

            SignedInfo signedInfo = factory.newSignedInfo(
                    factory.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE,
                            (javax.xml.crypto.dsig.spec.C14NMethodParameterSpec) null),
                    factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null),
                    List.of(reference));

            // Embed the signing certificate so the verifier can see (and pin) which key signed.
            KeyInfoFactory keyInfoFactory = factory.getKeyInfoFactory();
            X509Data x509Data = keyInfoFactory.newX509Data(List.of(credential.getCertificate()));
            KeyInfo keyInfo = keyInfoFactory.newKeyInfo(List.of(x509Data));

            // Place <ds:Signature> right after <saml:Issuer> (schema position), not at the end.
            Node issuer = assertion.getElementsByTagNameNS(ASSERTION_NS, "Issuer").item(0);
            Node nextSibling = issuer != null ? issuer.getNextSibling() : null;
            DOMSignContext signContext = new DOMSignContext(credential.getPrivateKey(), assertion, nextSibling);
            signContext.setDefaultNamespacePrefix("ds");

            XMLSignature signature = factory.newXMLSignature(signedInfo, keyInfo);
            signature.sign(signContext);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to sign SAML assertion", e);
        }
    }
}
