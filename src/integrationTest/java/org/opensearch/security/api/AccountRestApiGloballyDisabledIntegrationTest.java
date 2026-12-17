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

package org.opensearch.security.api;

import java.util.List;
import java.util.Map;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import static org.apache.commons.lang3.RandomStringUtils.randomAlphabetic;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.opensearch.test.framework.matcher.RestMatchers.isForbidden;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

public class AccountRestApiGloballyDisabledIntegrationTest extends AbstractApiIntegrationTest {

    private final static String TEST_USER = "test-user";

    private final static String TEST_USER_PASSWORD = randomAlphabetic(10);

    @ClassRule
    public static LocalCluster localCluster = clusterBuilder().nodeSettings(
        Map.of(ConfigConstants.SECURITY_RESTAPI_ENDPOINTS_DISABLED + ".global.ACCOUNT", List.of("PUT"))
    ).users(new TestSecurityConfig.User(TEST_USER).password(TEST_USER_PASSWORD)).build();

    private String accountPath() {
        return this.apiPath("account");
    }

    private ToXContentObject changePasswordPayload(final String currentPassword, final String newPassword) {
        return (builder, params) -> builder.startObject()
            .field("current_password", currentPassword)
            .field("password", newPassword)
            .endObject();
    }

    @Test
    public void changeAccountPasswordIsForbiddenWhenPutIsDisabledGlobally() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(TEST_USER, TEST_USER_PASSWORD)) {
            assertThat(
                client.putJson(this.accountPath(), this.changePasswordPayload(TEST_USER_PASSWORD, randomAlphabetic(10))),
                isForbidden("/message", "disabled globally")
            );
            assertThat(client.get(this.accountPath()), isOk());
        }
        try (TestRestClient client = localCluster.getRestClient(TEST_USER, TEST_USER_PASSWORD)) {
            assertThat(client.get(this.accountPath()), isOk());
        }
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(
                client.putJson(this.accountPath(), this.changePasswordPayload(DEFAULT_PASSWORD, randomAlphabetic(10))),
                isForbidden("/message", "disabled globally")
            );
        }
    }
}
