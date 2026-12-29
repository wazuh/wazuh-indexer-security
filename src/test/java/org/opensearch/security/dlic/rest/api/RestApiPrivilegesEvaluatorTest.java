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

package org.opensearch.security.dlic.rest.api;

import java.io.IOException;
import java.nio.file.Path;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.ssl.transport.PrincipalExtractor;
import org.opensearch.threadpool.ThreadPool;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class RestApiPrivilegesEvaluatorTest {

    private RestApiPrivilegesEvaluator privilegesEvaluator;

    @Before
    public void setUp() {
        this.privilegesEvaluator = new RestApiPrivilegesEvaluator(
            Settings.EMPTY,
            mock(AdminDNs.class),
            (user, caller) -> user.getSecurityRoles(),
            mock(PrincipalExtractor.class),
            mock(Path.class),
            mock(ThreadPool.class)
        );
    }

    @Test
    public void testAccountEndpointBypass() throws IOException {
        // act
        String res = privilegesEvaluator.checkAccessPermissions(mock(RestRequest.class), Endpoint.ACCOUNT);
        // assert
        assertNull(res);

        res = privilegesEvaluator.checkAccessPermissions(mock(RestRequest.class), Endpoint.INTERNALUSERS);
        // assert
        assertNotNull(res);
    }

    @Test
    public void testAccountEndpointMethodDisabledGlobally() throws IOException {
        final RestApiPrivilegesEvaluator evaluator = new RestApiPrivilegesEvaluator(
            Settings.builder().putList("plugins.security.restapi.endpoints_disabled.global.ACCOUNT", "PUT").build(),
            mock(AdminDNs.class),
            (user, caller) -> user.getSecurityRoles(),
            mock(PrincipalExtractor.class),
            mock(Path.class),
            mock(ThreadPool.class)
        );

        final RestRequest put = mock(RestRequest.class);
        when(put.method()).thenReturn(RestRequest.Method.PUT);
        assertThat(evaluator.checkAccessPermissions(put, Endpoint.ACCOUNT), containsString("disabled globally"));

        final RestRequest get = mock(RestRequest.class);
        when(get.method()).thenReturn(RestRequest.Method.GET);
        assertNull(evaluator.checkAccessPermissions(get, Endpoint.ACCOUNT));
    }
}
