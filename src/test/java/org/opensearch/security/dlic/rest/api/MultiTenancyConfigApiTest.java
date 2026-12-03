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

import java.util.List;

import org.apache.hc.core5.http.Header;
import org.apache.http.HttpStatus;
import org.junit.Test;

import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.securityconf.impl.DashboardSignInOption;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.test.helper.rest.RestHelper.HttpResponse;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.core.IsEqual.equalTo;
import static org.hamcrest.core.StringContains.containsString;

public class MultiTenancyConfigApiTest extends AbstractRestApiUnitTest {

    private static final Header ADMIN_FULL_ACCESS_USER = encodeBasicHeader("admin_all_access", "admin_all_access");
    private static final Header USER_NO_REST_API_ACCESS = encodeBasicHeader("admin", "admin");

    private void verifyTenantUpdate(final Header... header) throws Exception {
        final HttpResponse getSettingResponse = rh.executeGetRequest("/_plugins/_security/api/tenancy/config", header);
        assertThat(getSettingResponse.getBody(), getSettingResponse.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(
            getSettingResponse.getBody(),
            getSettingResponse.findValueInJson("default_tenant"),
            equalTo(ConfigConstants.TENANCY_GLOBAL_TENANT_DEFAULT_NAME)
        );

        HttpResponse getDashboardsinfoResponse = rh.executeGetRequest("/_plugins/_security/dashboardsinfo", header);
        assertThat(getDashboardsinfoResponse.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(
            getDashboardsinfoResponse.getBody(),
            getDashboardsinfoResponse.findValueInJson("default_tenant"),
            equalTo(ConfigConstants.TENANCY_GLOBAL_TENANT_DEFAULT_NAME)
        );

        final HttpResponse setPrivateTenantAsDefaultResponse = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"default_tenant\": \"Private\"}",
            header
        );
        assertThat(
            setPrivateTenantAsDefaultResponse.getBody(),
            setPrivateTenantAsDefaultResponse.getStatusCode(),
            equalTo(HttpStatus.SC_OK)
        );
        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options"), hasItem(DashboardSignInOption.BASIC.toString()));
        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options"), not(hasItem(DashboardSignInOption.SAML.toString())));
        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options"), not(hasItem(DashboardSignInOption.OPENID.toString())));

        final HttpResponse updateDashboardSignInOptions = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"sign_in_options\": [\"BASIC\", \"OPENID\"]}",
            header
        );
        assertThat(updateDashboardSignInOptions.getBody(), updateDashboardSignInOptions.getStatusCode(), equalTo(HttpStatus.SC_OK));

        getDashboardsinfoResponse = rh.executeGetRequest("/_plugins/_security/dashboardsinfo", ADMIN_FULL_ACCESS_USER);
        assertThat(getDashboardsinfoResponse.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(getDashboardsinfoResponse.findValueInJson("default_tenant"), equalTo("Private"));

        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options"), hasItem((DashboardSignInOption.BASIC.toString())));
        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options"), hasItem((DashboardSignInOption.OPENID.toString())));

        final HttpResponse updateUnavailableSignInOption = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"sign_in_options\": [\"BASIC\", \"SAML\"]}",
            header
        );
        assertThat(updateUnavailableSignInOption.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
        assertThat(
            updateUnavailableSignInOption.findValueInJson("error.reason"),
            containsString("Validation failure: SAML authentication provider is not available for this cluster.")
        );

        // Ensuring the sign in options array has not been modified due to the Bad Request response.
        getDashboardsinfoResponse = rh.executeGetRequest("/_plugins/_security/dashboardsinfo", ADMIN_FULL_ACCESS_USER);
        assertThat(getDashboardsinfoResponse.getStatusCode(), equalTo(HttpStatus.SC_OK));

        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options").size(), equalTo(2));
        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options"), hasItem(DashboardSignInOption.BASIC.toString()));
        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options"), hasItem(DashboardSignInOption.OPENID.toString()));
        assertThat(getDashboardsinfoResponse.findArrayInJson("sign_in_options"), not(hasItem(DashboardSignInOption.SAML.toString())));
    }

    @Test
    public void testUpdateSuperAdmin() throws Exception {
        setupWithRestRoles();
        rh.keystore = "restapi/kirk-keystore.jks";
        rh.sendAdminCertificate = true;
        verifyTenantUpdate();
    }

    @Test
    public void testUpdateRestAPIAdmin() throws Exception {
        setupWithRestRoles();
        rh.sendAdminCertificate = false;
        verifyTenantUpdate(ADMIN_FULL_ACCESS_USER);
    }

    private void verifyTenantUpdateFailed(final Header... header) throws Exception {
        final HttpResponse disablePrivateTenantResponse = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"private_tenant_enabled\":false}",
            header
        );
        assertThat(disablePrivateTenantResponse.getBody(), disablePrivateTenantResponse.getStatusCode(), equalTo(HttpStatus.SC_OK));

        final HttpResponse setPrivateTenantAsDefaultFailResponse = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"default_tenant\": \"Private\"}",
            header
        );
        assertThat(
            setPrivateTenantAsDefaultFailResponse.getBody(),
            setPrivateTenantAsDefaultFailResponse.getStatusCode(),
            equalTo(HttpStatus.SC_BAD_REQUEST)
        );
        assertThat(
            setPrivateTenantAsDefaultFailResponse.getBody(),
            setPrivateTenantAsDefaultFailResponse.findValueInJson("error.reason"),
            containsString("Private tenant can not be disabled if it is the default tenant.")
        );

        final HttpResponse enablePrivateTenantResponse = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"private_tenant_enabled\":true}",
            header
        );
        assertThat(enablePrivateTenantResponse.getBody(), enablePrivateTenantResponse.getStatusCode(), equalTo(HttpStatus.SC_OK));

        final HttpResponse setPrivateTenantAsDefaultResponse = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"default_tenant\": \"Private\"}",
            header
        );
        assertThat(
            setPrivateTenantAsDefaultResponse.getBody(),
            setPrivateTenantAsDefaultResponse.getStatusCode(),
            equalTo(HttpStatus.SC_OK)
        );
        final HttpResponse updatePrivateSettingResponse = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"private_tenant_enabled\":false}",
            header
        );
        assertThat(updatePrivateSettingResponse.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
        assertThat(
            updatePrivateSettingResponse.findValueInJson("error.reason"),
            containsString("Private tenant can not be disabled if it is the default tenant.")
        );

        final HttpResponse getSettingResponseAfterUpdate = rh.executeGetRequest("/_plugins/_security/api/tenancy/config", header);
        assertThat(getSettingResponseAfterUpdate.getBody(), getSettingResponseAfterUpdate.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(
            getSettingResponseAfterUpdate.getBody(),
            getSettingResponseAfterUpdate.findValueInJson("default_tenant"),
            equalTo("Private")
        );

        final HttpResponse getDashboardsinfoResponse = rh.executeGetRequest("/_plugins/_security/dashboardsinfo", header);
        assertThat(getDashboardsinfoResponse.getBody(), getDashboardsinfoResponse.findValueInJson("default_tenant"), equalTo("Private"));

        final HttpResponse setRandomStringAsDefaultTenant = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"default_tenant\": \"NonExistentTenant\"}",
            header
        );
        assertThat(setRandomStringAsDefaultTenant.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
        assertThat(
            setPrivateTenantAsDefaultFailResponse.getBody(),
            setRandomStringAsDefaultTenant.findValueInJson("error.reason"),
            containsString("Default tenant should be selected from one of the available tenants.")
        );

        final HttpResponse signInOptionsNonArrayValue = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"sign_in_options\": \"BASIC\"}",
            header
        );
        assertThat(signInOptionsNonArrayValue.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
        assertThat(
            signInOptionsNonArrayValue.getBody(),
            signInOptionsNonArrayValue.findValueInJson("reason"),
            containsString("Wrong datatype")
        );

        final HttpResponse invalidSignInOption = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"sign_in_options\": [\"INVALID_OPTION\"]}",
            header
        );
        assertThat(invalidSignInOption.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
        assertThat(
            invalidSignInOption.getBody(),
            invalidSignInOption.findValueInJson("error.reason"),
            containsString("authentication provider is not available for this cluster")
        );
    }

    @Test
    public void testDefaultTenantUpdateFailedSuperAdmin() throws Exception {
        setupWithRestRoles();
        rh.keystore = "restapi/kirk-keystore.jks";
        rh.sendAdminCertificate = true;
        verifyTenantUpdateFailed();
    }

    @Test
    public void testDefaultTenantUpdateFailedRestAPIAdmin() throws Exception {
        setupWithRestRoles();
        rh.sendAdminCertificate = false;
        verifyTenantUpdateFailed(ADMIN_FULL_ACCESS_USER);
    }

    private static boolean hasSessionTtl(final HttpResponse response) throws Exception {
        return DefaultObjectMapper.readTree(response.getBody()).has("session_ttl");
    }

    // Wazuh (wazuh/wazuh-indexer#2191): session_ttl in config.dynamic.kibana.
    private void verifySessionTtl(final Header... header) throws Exception {
        final String tenancyConfig = "/_plugins/_security/api/tenancy/config";
        final String dashboardsInfo = "/_plugins/_security/dashboardsinfo";

        // Not set: left out of both responses.
        HttpResponse response = rh.executeGetRequest(tenancyConfig, header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(response.getBody(), hasSessionTtl(response), is(false));
        response = rh.executeGetRequest(dashboardsInfo, ADMIN_FULL_ACCESS_USER);
        assertThat(response.getBody(), hasSessionTtl(response), is(false));

        // Set alone: the other fields keep their values.
        response = rh.executePutRequest(tenancyConfig, "{\"default_tenant\": \"Private\"}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        response = rh.executePutRequest(tenancyConfig, "{\"session_ttl\": 1800000}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo("1800000"));
        assertThat(response.getBody(), response.findValueInJson("default_tenant"), equalTo("Private"));

        response = rh.executeGetRequest(tenancyConfig, header);
        assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo("1800000"));
        assertThat(response.getBody(), response.findValueInJson("default_tenant"), equalTo("Private"));
        response = rh.executeGetRequest(dashboardsInfo, ADMIN_FULL_ACCESS_USER);
        assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo("1800000"));

        // Another field alone keeps session_ttl.
        response = rh.executePutRequest(tenancyConfig, "{\"default_tenant\": \"Global\"}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo("1800000"));

        // The bounds are accepted.
        for (final String value : List.of("60000", "86400000")) {
            response = rh.executePutRequest(tenancyConfig, "{\"session_ttl\": " + value + "}", header);
            assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
            assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo(value));
        }

        // Out of range: rejected, the stored value does not change.
        for (final String value : List.of("59999", "86400001", "0", "-1", "99999999999999999999")) {
            response = rh.executePutRequest(tenancyConfig, "{\"session_ttl\": " + value + "}", header);
            assertThat(value, response.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
            assertThat(
                response.getBody(),
                response.findValueInJson("error.reason"),
                containsString("session_ttl must be a whole number of milliseconds between 60000 and 86400000")
            );
        }
        // Not a whole number: rejected by the data type check.
        for (final String value : List.of("1800000.5", "\"1800000\"", "true", "[1800000]", "{}")) {
            response = rh.executePutRequest(tenancyConfig, "{\"session_ttl\": " + value + "}", header);
            assertThat(value, response.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
            assertThat(response.getBody(), response.findValueInJson("reason"), containsString("Wrong datatype"));
            assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo("Integer expected"));
        }
        // A rejected session_ttl rejects the whole request.
        response = rh.executePutRequest(tenancyConfig, "{\"default_tenant\": \"Private\", \"session_ttl\": 1}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
        response = rh.executeGetRequest(tenancyConfig, header);
        assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo("86400000"));
        assertThat(response.getBody(), response.findValueInJson("default_tenant"), equalTo("Global"));

        // null with another key: both are applied, and the other key is still validated.
        response = rh.executePutRequest(tenancyConfig, "{\"default_tenant\": 1, \"session_ttl\": null}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_BAD_REQUEST));
        assertThat(response.getBody(), response.findValueInJson("default_tenant"), equalTo("String expected"));
        response = rh.executePutRequest(tenancyConfig, "{\"default_tenant\": \"Private\", \"session_ttl\": null}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(response.getBody(), hasSessionTtl(response), is(false));
        assertThat(response.getBody(), response.findValueInJson("default_tenant"), equalTo("Private"));

        // null alone removes the value.
        response = rh.executePutRequest(tenancyConfig, "{\"session_ttl\": 900000}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        response = rh.executePutRequest(tenancyConfig, "{\"session_ttl\": null}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(response.getBody(), hasSessionTtl(response), is(false));
        response = rh.executeGetRequest(tenancyConfig, header);
        assertThat(response.getBody(), hasSessionTtl(response), is(false));
        response = rh.executeGetRequest(dashboardsInfo, ADMIN_FULL_ACCESS_USER);
        assertThat(response.getBody(), hasSessionTtl(response), is(false));

        // The same with multitenancy disabled.
        response = rh.executePutRequest(tenancyConfig, "{\"multitenancy_enabled\": false, \"session_ttl\": 1200000}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(response.getBody(), response.findValueInJson("multitenancy_enabled"), equalTo("false"));
        assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo("1200000"));
        response = rh.executeGetRequest(dashboardsInfo, ADMIN_FULL_ACCESS_USER);
        assertThat(response.getBody(), response.findValueInJson("multitenancy_enabled"), equalTo("false"));
        assertThat(response.getBody(), response.findValueInJson("session_ttl"), equalTo("1200000"));
        response = rh.executePutRequest(tenancyConfig, "{\"session_ttl\": null}", header);
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        response = rh.executeGetRequest(dashboardsInfo, ADMIN_FULL_ACCESS_USER);
        assertThat(response.getBody(), hasSessionTtl(response), is(false));
    }

    @Test
    public void testSessionTtlSuperAdmin() throws Exception {
        setupWithRestRoles();
        rh.keystore = "restapi/kirk-keystore.jks";
        rh.sendAdminCertificate = true;
        verifySessionTtl();
    }

    @Test
    public void testSessionTtlRestAPIAdmin() throws Exception {
        setupWithRestRoles();
        rh.sendAdminCertificate = false;
        verifySessionTtl(ADMIN_FULL_ACCESS_USER);
    }

    @Test
    public void testSessionTtlForbiddenAccess() throws Exception {
        setupWithRestRoles();
        rh.sendAdminCertificate = false;
        final HttpResponse response = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"session_ttl\": 1800000}",
            USER_NO_REST_API_ACCESS
        );
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_FORBIDDEN));
        final HttpResponse dashboardsInfo = rh.executeGetRequest("/_plugins/_security/dashboardsinfo", USER_NO_REST_API_ACCESS);
        assertThat(dashboardsInfo.getBody(), dashboardsInfo.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(dashboardsInfo.getBody(), hasSessionTtl(dashboardsInfo), is(false));
    }

    @Test
    public void testForbiddenAccess() throws Exception {
        setupWithRestRoles();

        rh.sendAdminCertificate = false;
        HttpResponse getSettingResponse = rh.executeGetRequest("/_plugins/_security/api/tenancy/config", USER_NO_REST_API_ACCESS);
        assertThat(getSettingResponse.getBody(), getSettingResponse.getStatusCode(), equalTo(HttpStatus.SC_FORBIDDEN));
        HttpResponse updateSettingResponse = rh.executePutRequest(
            "/_plugins/_security/api/tenancy/config",
            "{\"default_tenant\": \"Private\"}",
            USER_NO_REST_API_ACCESS
        );
        assertThat(getSettingResponse.getBody(), updateSettingResponse.getStatusCode(), equalTo(HttpStatus.SC_FORBIDDEN));
    }

}
