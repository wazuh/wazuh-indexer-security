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

package org.opensearch.security.securityconf.impl.v7;

import com.google.common.collect.ImmutableList;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import org.opensearch.security.DefaultObjectMapper;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;

@RunWith(Parameterized.class)
public class ConfigV7Test {
    private final boolean omitDefaults;

    @Parameterized.Parameters
    public static Iterable<Boolean> omitDefaults() {
        return ImmutableList.of(Boolean.FALSE, Boolean.TRUE);
    }

    public void assertEquals(ConfigV7.Kibana expected, JsonNode node) {
        assertThat(node.get("multitenancy_enabled").asBoolean(), is(expected.multitenancy_enabled));
        assertThat(node.get("sign_in_options").isArray(), is(true));
        assertThat(node.get("sign_in_options").toString(), containsString(expected.sign_in_options.get(0).toString()));

        if (expected.server_username == null) {
            Assert.assertNull(node.get("server_username"));
        } else {
            assertThat(node.get("server_username").asText(), is(expected.server_username));
        }
        if (expected.index == null) {
            // null is not persisted
            Assert.assertNull(node.get("index"));
        } else {
            assertThat(node.get("index").asText(), is(expected.index));
        }
        if (expected.opendistro_role == null) {
            Assert.assertNull(node.get("opendistro_role"));
        } else {
            assertThat(node.get("opendistro_role").asText(), is(expected.opendistro_role));
        }
        if (expected.session_ttl == null) {
            // null is not persisted
            Assert.assertNull(node.get("session_ttl"));
        } else {
            assertThat(node.get("session_ttl").asLong(), is(expected.session_ttl));
        }
    }

    private void assertEquals(ConfigV7.Kibana expected, ConfigV7.Kibana actual) {
        assertThat(actual.multitenancy_enabled, is(expected.multitenancy_enabled));
        assertThat(expected.sign_in_options, is(actual.sign_in_options));
        assertThat(actual.session_ttl, is(expected.session_ttl));
        if (expected.server_username == null) {
            // null is restored to default instead of null
            assertThat(actual.server_username, is(new ConfigV7.Kibana().server_username));
        } else {
            assertThat(actual.server_username, is(expected.server_username));
        }
        // null is restored to default (which is null).
        assertThat(actual.opendistro_role, is(expected.opendistro_role));
        if (expected.index == null) {
            // null is restored to default instead of null
            assertThat(actual.index, is(new ConfigV7.Kibana().index));
        } else {
            assertThat(actual.index, is(expected.index));
        }
    }

    public ConfigV7Test(boolean omitDefaults) {
        this.omitDefaults = omitDefaults;
    }

    @Test
    public void testDashboards() throws Exception {
        ConfigV7.Kibana kibana;
        String json;

        kibana = new ConfigV7.Kibana();
        json = DefaultObjectMapper.writeValueAsString(kibana, omitDefaults);
        assertEquals(kibana, DefaultObjectMapper.readTree(json));
        assertEquals(kibana, DefaultObjectMapper.readValue(json, ConfigV7.Kibana.class));

        kibana.multitenancy_enabled = false;
        kibana.server_username = null;
        kibana.opendistro_role = null;
        kibana.index = null;
        json = DefaultObjectMapper.writeValueAsString(kibana, omitDefaults);
        assertEquals(kibana, DefaultObjectMapper.readTree(json));
        assertEquals(kibana, DefaultObjectMapper.readValue(json, ConfigV7.Kibana.class));

        kibana.multitenancy_enabled = true;
        kibana.server_username = "user";
        kibana.opendistro_role = "role";
        kibana.index = "index";
        json = DefaultObjectMapper.writeValueAsString(kibana, omitDefaults);
        assertEquals(kibana, DefaultObjectMapper.readTree(json));
        assertEquals(kibana, DefaultObjectMapper.readValue(json, ConfigV7.Kibana.class));

        kibana.session_ttl = 1800000L;
        json = DefaultObjectMapper.writeValueAsString(kibana, omitDefaults);
        assertEquals(kibana, DefaultObjectMapper.readTree(json));
        assertEquals(kibana, DefaultObjectMapper.readValue(json, ConfigV7.Kibana.class));
    }

    @Test
    public void testDashboardsSessionTtl() throws Exception {
        // A configuration stored before session_ttl existed loads with no value, and is written back without the field.
        final ConfigV7.Kibana stored = DefaultObjectMapper.readValue(
            "{\"multitenancy_enabled\":false,\"server_username\":\"kibanaserver\",\"index\":\".kibana\"}",
            ConfigV7.Kibana.class
        );
        Assert.assertNull(stored.session_ttl);
        Assert.assertNull(DefaultObjectMapper.readTree(DefaultObjectMapper.writeValueAsString(stored, omitDefaults)).get("session_ttl"));

        final ConfigV7.Kibana withTtl = DefaultObjectMapper.readValue(
            "{\"multitenancy_enabled\":false,\"session_ttl\":1800000}",
            ConfigV7.Kibana.class
        );
        assertThat(withTtl.session_ttl, is(1800000L));
        assertThat(
            DefaultObjectMapper.readTree(DefaultObjectMapper.writeValueAsString(withTtl, omitDefaults)).get("session_ttl").asLong(),
            is(1800000L)
        );
    }

    @Test
    public void testOnBehalfOfSettings() {
        ConfigV7.OnBehalfOfSettings oboSettings;

        oboSettings = new ConfigV7.OnBehalfOfSettings();
        assertThat(Boolean.FALSE, is(oboSettings.isEnabled()));
        Assert.assertNull(oboSettings.getSigningKey());
        Assert.assertNull(oboSettings.getEncryptionKey());
    }
}
