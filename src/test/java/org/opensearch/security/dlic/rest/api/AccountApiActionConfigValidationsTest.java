/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 */
package org.opensearch.security.dlic.rest.api;

import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.security.securityconf.impl.v7.InternalUserV7;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.security.util.FakeRestRequest;

import org.mockito.Mockito;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.when;

public class AccountApiActionConfigValidationsTest extends AbstractApiActionValidationTest {

    @Test
    public void verifyValidCurrentPassword() {
        final var accountApiAction = new AccountApiAction(clusterService, threadPool, securityApiDependencies, passwordHasher);

        final var u = createExistingUser();

        var result = accountApiAction.validCurrentPassword(SecurityConfiguration.of(requestContent(), "u", configuration));
        assertThat(result.isValid(), is(false));
        assertThat(RestStatus.BAD_REQUEST, is(result.status()));

        u.setHash(passwordHasher.hash("aaaa".toCharArray()));
        result = accountApiAction.validCurrentPassword(SecurityConfiguration.of(requestContent(), "u", configuration));
        assertThat(result.isValid(), is(true));
    }

    @Test
    public void updatePassword() {
        final var accountApiAction = new AccountApiAction(clusterService, threadPool, securityApiDependencies, passwordHasher);

        final var requestContent = requestContent();
        requestContent.remove("password");
        final var u = createExistingUser();
        u.setHash(null);

        var result = accountApiAction.updatePassword(SecurityConfiguration.of(requestContent, "u", configuration));
        assertThat(result.isValid(), is(false));
        assertThat(RestStatus.BAD_REQUEST, is(result.status()));

        requestContent.put("password", "cccccc");
        result = accountApiAction.updatePassword(SecurityConfiguration.of(requestContent, "u", configuration));
        assertThat(result.isValid(), is(true));
        assertThat(passwordHasher.check("cccccc".toCharArray(), u.getHash()), is(true));

        requestContent.remove("password");
        requestContent.put("hash", passwordHasher.hash("dddddd".toCharArray()));
        result = accountApiAction.updatePassword(SecurityConfiguration.of(requestContent, "u", configuration));
        assertThat(result.isValid(), is(false));
        assertThat(result.status(), is(RestStatus.BAD_REQUEST));
        assertThat(this.passwordHasher.check("cccccc".toCharArray(), u.getHash()), is(true));
    }

    @Test
    public void requestContentValidatorRejectsHash() throws Exception {
        final var threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("u"));
        when(this.threadPool.getThreadContext()).thenReturn(threadContext);
        final var requestContentValidator = new AccountApiAction(
            this.clusterService,
            this.threadPool,
            this.securityApiDependencies,
            this.passwordHasher
        ).createEndpointValidator().createRequestContentValidator();

        final var content = this.objectMapper.createObjectNode()
            .put("current_password", "aaaa")
            .put("hash", this.passwordHasher.hash("dddddd".toCharArray()));
        final var result = requestContentValidator.validate(
            FakeRestRequest.builder().withContent(new BytesArray(content.toString())).build()
        );
        assertThat(result.isValid(), is(false));
        assertThat(result.status(), is(RestStatus.BAD_REQUEST));
        assertThat(this.xContentToJsonNode(result.errorMessage()).toString(), containsString("hash"));
    }

    private ObjectNode requestContent() {
        return objectMapper.createObjectNode().put("current_password", "aaaa").put("password", "bbbb");
    }

    private InternalUserV7 createExistingUser() {
        final var u = new InternalUserV7();
        u.setHash(passwordHasher.hash("sssss".toCharArray()));
        Mockito.<Object>when(configuration.getCEntry("u")).thenReturn(u);
        return u;
    }

}
