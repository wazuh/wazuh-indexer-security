/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.auth;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.internal.InternalAuthenticationBackend;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.hasher.PasswordHasherFactory;
import org.opensearch.security.securityconf.InternalUsersModel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.AuthCredentials;

import com.password4j.Argon2Function;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A failed login for a user name that does not exist must do the same hash work as one for a user that exists. The hash checked
 * for a missing user must therefore be a valid hash for the configured hasher, made with the same parameters as the hash of a
 * user created with that hasher, for every algorithm and setting.
 */
@RunWith(Parameterized.class)
public class InternalAuthBackendDummyHashTests {

    private static final String MISSING_USER = "user-that-does-not-exist";

    @Parameterized.Parameters(name = "{0}")
    public static Collection<Object[]> hashers() {
        return Arrays.asList(
            new Object[][] {
                { "bcrypt default", Settings.builder().put(ConfigConstants.SECURITY_PASSWORD_HASHING_ALGORITHM, ConfigConstants.BCRYPT) },
                {
                    "bcrypt 4 rounds",
                    Settings.builder()
                        .put(ConfigConstants.SECURITY_PASSWORD_HASHING_ALGORITHM, ConfigConstants.BCRYPT)
                        .put(ConfigConstants.SECURITY_PASSWORD_HASHING_BCRYPT_ROUNDS, 4) },
                { "pbkdf2 default", Settings.builder().put(ConfigConstants.SECURITY_PASSWORD_HASHING_ALGORITHM, ConfigConstants.PBKDF2) },
                {
                    "pbkdf2 SHA512 10000 iterations",
                    Settings.builder()
                        .put(ConfigConstants.SECURITY_PASSWORD_HASHING_ALGORITHM, ConfigConstants.PBKDF2)
                        .put(ConfigConstants.SECURITY_PASSWORD_HASHING_PBKDF2_FUNCTION, "SHA512")
                        .put(ConfigConstants.SECURITY_PASSWORD_HASHING_PBKDF2_ITERATIONS, 10_000) },
                { "argon2 default", Settings.builder().put(ConfigConstants.SECURITY_PASSWORD_HASHING_ALGORITHM, ConfigConstants.ARGON2) },
                {
                    "argon2 2 iterations",
                    Settings.builder()
                        .put(ConfigConstants.SECURITY_PASSWORD_HASHING_ALGORITHM, ConfigConstants.ARGON2)
                        .put(ConfigConstants.SECURITY_PASSWORD_HASHING_ARGON2_ITERATIONS, 2) } }
        );
    }

    private final Settings settings;

    private PasswordHasher passwordHasher;
    private InternalAuthenticationBackend backend;

    public InternalAuthBackendDummyHashTests(String name, Settings.Builder settings) {
        this.settings = settings.build();
    }

    @Before
    public void setUp() {
        passwordHasher = PasswordHasherFactory.createPasswordHasher(settings);
        backend = spy(new InternalAuthenticationBackend(passwordHasher));
        InternalUsersModel internalUsersModel = mock(InternalUsersModel.class);
        when(internalUsersModel.exists(MISSING_USER)).thenReturn(false);
        backend.onInternalUsersModelChanged(internalUsersModel);
    }

    private String hashCheckedForMissingUser(int attempts) {
        for (int i = 0; i < attempts; i++) {
            AuthCredentials credentials = new AuthCredentials(MISSING_USER, "Wrong-password-1".getBytes(StandardCharsets.UTF_8));
            OpenSearchSecurityException ex = Assert.assertThrows(
                OpenSearchSecurityException.class,
                () -> backend.authenticate(new AuthenticationContext(credentials))
            );
            Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("not found"));
        }
        ArgumentCaptor<String> hash = ArgumentCaptor.forClass(String.class);
        verify(backend, times(attempts)).passwordMatchesHash(hash.capture(), Mockito.any(char[].class));
        List<String> hashes = hash.getAllValues();
        Assert.assertEquals("the same dummy hash is checked on every attempt", 1, hashes.stream().distinct().count());
        return hashes.get(0);
    }

    /** Everything but the salt and the hash value, i.e. the algorithm and its cost parameters. */
    private static String parameters(String hash) {
        int value = hash.lastIndexOf('$');
        if (hash.startsWith("$2")) {
            return hash.substring(0, value); // $2y$<rounds>$<salt + hash>
        }
        int salt = hash.lastIndexOf('$', value - 1);
        return hash.substring(0, salt);
    }

    @Test
    public void testDummyHashIsAValidHashOfTheConfiguredHasher() {
        String dummyHash = hashCheckedForMissingUser(2);

        // The configured hasher parses it and does the hash work: a hash in another format fails at once.
        Assert.assertFalse(passwordHasher.check("Wrong-password-1".toCharArray(), dummyHash));
        // Argon2PasswordHasher.check() returns false on a hash that it cannot parse, so parse it here.
        if (ConfigConstants.ARGON2.equals(settings.get(ConfigConstants.SECURITY_PASSWORD_HASHING_ALGORITHM))) {
            Argon2Function.getInstanceFromHash(dummyHash);
        }
    }

    @Test
    public void testDummyHashHasTheCostOfAnExistingUserHash() {
        String dummyHash = hashCheckedForMissingUser(1);
        String userHash = passwordHasher.hash("Corr3ct-Passw0rd!".toCharArray());

        Assert.assertEquals(parameters(userHash), parameters(dummyHash));
    }
}
