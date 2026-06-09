package com.example.saml.idp.store;

import com.example.saml.idp.model.SamlUser;
import org.springframework.stereotype.Repository;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory user directory for the IdP.
 *
 * <p>Seeds two demo accounts. {@link #authenticate(String, String)} backs the login form.
 */
@Repository
public class UserRegistry {

    private final Map<String, SamlUser> usersByUsername = new ConcurrentHashMap<>();

    public UserRegistry() {
        register(new SamlUser("alice", "password", "Alice Anderson", "alice@example.com"));
        register(new SamlUser("bob", "password", "Bob Brown", "bob@example.com"));
    }

    private void register(SamlUser user) {
        usersByUsername.put(user.username(), user);
    }

    /**
     * Verifies the login form credentials.
     *
     * @return the matching user, or empty if the username is unknown or the password is wrong.
     */
    public Optional<SamlUser> authenticate(String username, String password) {
        SamlUser user = usersByUsername.get(username);
        if (user != null && user.password().equals(password)) {
            return Optional.of(user);
        }
        return Optional.empty();
    }
}
