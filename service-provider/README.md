# Service Provider (SP)

The **SAML 2.0 Service Provider** — the protected application a user is trying to reach. It delegates
authentication to the IdP and consumes the signed assertion that comes back. Hand-rolled (no OpenSAML)
so every validation step is explicit.

- **Port:** `8080`
- **entityID:** `http://localhost:8080/sp`
- **ACS:** `http://localhost:8080/sp/acs` (HTTP-POST binding)
- **Trusts IdP:** `http://localhost:9000/idp`, signature pinned to `idp-signing-cert.pem`.

---

## Endpoints

| Method | Path            | Auth            | Purpose                                                             |
|--------|-----------------|-----------------|---------------------------------------------------------------------|
| `GET`  | `/`             | public          | Home page; login link or current session.                           |
| `GET`  | `/sp/metadata`  | public          | SAML metadata: entityID, ACS endpoint + binding.                    |
| `GET`  | `/login`        | public          | Starts SSO: builds an `AuthnRequest`, redirects to the IdP.         |
| `POST` | `/sp/acs`       | —               | Assertion Consumer Service: validates the Response, starts session. |
| `GET`  | `/profile`      | SAML session    | Protected page; shows the asserted identity + attributes.           |
| `GET`  | `/logout`       | —               | Clears the local session.                                           |

### `/login` (GET)

Builds a `<samlp:AuthnRequest>`, stores its `ID` in the session, then redirects to the IdP's SSO URL
with the DEFLATE+Base64 `SAMLRequest` and a `RelayState` (where to return after login).

### `/sp/acs` (POST)

Receives the Base64 `SAMLResponse`. It decodes the XML and runs the full validation chain (below)
using `SamlResponseValidator`. On success it stores the identity in the session and redirects to the
`RelayState` target; on failure it renders a readable error page.

---

## How an assertion is validated

The SP trusts an assertion only if **all** of these hold (checked in this order):

1. **Well-formed** `<Response>` with `<Status>` = `Success`.
2. **Signature** — the assertion's enveloped signature verifies against the *pinned* IdP certificate
   (the key in the message's own `<KeyInfo>` is deliberately ignored), and the signature's `Reference`
   actually covers the asserted element (closes the **XML Signature Wrapping** attack).
3. **Issuer** equals the trusted IdP's entityID.
4. **Conditions** — `now` is inside `[NotBefore, NotOnOrAfter)` (with clock-skew allowance).
5. **Audience** — the `<AudienceRestriction>` names this SP's entityID.
6. **Subject confirmation** (bearer) — `Recipient` = this SP's ACS, not expired, and `InResponseTo`
   matches the `AuthnRequest` ID this SP issued (replay / injection protection).

Only then are the `NameID` and attributes (`displayName`, `email`) extracted.

---

## Key source files

```
sp/
├── web/
│   ├── HomeController.java                 # GET /
│   ├── MetadataController.java             # GET /sp/metadata
│   ├── LoginController.java                # GET /login  (build + send AuthnRequest)
│   ├── AssertionConsumerController.java    # POST /sp/acs (consume the Response)
│   └── ProfileController.java              # GET /profile, /logout
├── service/SamlResponseValidator.java      # the full validation chain
├── xml/
│   ├── AuthnRequestFactory.java            # builds the <AuthnRequest>
│   ├── SignatureValidator.java             # enveloped XML-DSig verification (pinned key)
│   ├── SamlCodec.java                      # DEFLATE/INFLATE + Base64 for the bindings
│   └── XmlSupport.java                     # namespace-aware, XXE-hardened DOM parser
├── credential/IdpTrust.java                # loads + pins the IdP signing certificate
├── model/AuthenticatedUser.java            # session principal
└── config/SpProperties.java                # binds the `sp.*` settings
```

---

## Configuration (`application.yml`)

```yaml
server:
  port: 8080
sp:
  entity-id: http://localhost:8080/sp
  acs-url: http://localhost:8080/sp/acs
  idp-entity-id: http://localhost:9000/idp
  idp-sso-url: http://localhost:9000/idp/sso
  idp-certificate: classpath:idp-signing-cert.pem
  clock-skew-seconds: 60
```

`idp-certificate` is the SP's trust anchor — assertions are accepted only if signed by the matching
private key held by the IdP.

---

## Run

```bash
mvn spring-boot:run
```

Make sure the **identity-provider (9000)** is running, then visit **http://localhost:8080** and sign
in with `alice` / `password` (or `bob` / `password`).
