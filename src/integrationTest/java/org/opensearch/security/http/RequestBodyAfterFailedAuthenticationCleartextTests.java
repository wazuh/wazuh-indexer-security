/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.http;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.security.http.RequestBodyAfterFailedAuthenticationTests.RawHttpConnection;
import org.opensearch.test.framework.AuditConfiguration;
import org.opensearch.test.framework.AuditFilters;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;

import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;

public class RequestBodyAfterFailedAuthenticationCleartextTests {

    private static final TestSecurityConfig.User ADMIN_USER = new TestSecurityConfig.User("admin").roles(ALL_ACCESS);

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN_USER)
        .anonymousAuth(false)
        .audit(new AuditConfiguration(true).filters(new AuditFilters().enabledRest(true).enabledTransport(false)))
        .nodeSetting("plugins.security.ssl.http.enabled", false)
        .build();

    @Test
    public void testRejectedRequestIsAnsweredBeforeItsBody() throws Exception {
        RawHttpConnection.assertAnsweredBeforeTheBody(cluster, false, ADMIN_USER);
    }

    @Test
    public void testRejectedRequestWithConnectionCloseIsClosedAfterItsBody() throws Exception {
        RawHttpConnection.assertClosedAfterTheBody(cluster, false);
    }
}
