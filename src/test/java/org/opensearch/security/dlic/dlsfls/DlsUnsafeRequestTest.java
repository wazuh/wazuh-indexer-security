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

package org.opensearch.security.dlic.dlsfls;

import org.apache.hc.core5.http.Header;
import org.apache.http.HttpStatus;
import org.junit.Assert;
import org.junit.Test;

import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.support.WriteRequest.RefreshPolicy;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.xcontent.MediaTypeRegistry;
import org.opensearch.security.test.AbstractSecurityUnitTest;
import org.opensearch.security.test.helper.rest.RestHelper.HttpResponse;
import org.opensearch.transport.client.Client;

/**
 * Search features that read documents outside the query, through the index statistics or the whole shard, are refused for a user
 * with a DLS rule on the requested indices, and keep working for users without one.
 *
 * The user dept_manager has a DLS rule on the three indices of the fixture: on terms it sees foo "bar" and not "baz", on logs the
 * document with termX "A" and termY "X", on deals the documents whose amount is between 1000 and 20000, labelled "visible-...".
 */
public class DlsUnsafeRequestTest extends AbstractDlsFlsTest {

    private static final Header DLS_USER = AbstractSecurityUnitTest.encodeBasicHeader("dept_manager", "password");
    private static final Header ADMIN = AbstractSecurityUnitTest.encodeBasicHeader("admin", "admin");

    private static final String GLOBAL_REFUSED = "global aggregations are not supported when DLS is activated";

    private static final String GLOBAL_TOP_HITS = """
        {"size": 0, "aggs": {"all": {"global": {}, "aggs": {"docs": {"top_hits": {"size": 10, "_source": ["label"]}}}}}}""";

    @Override
    protected void populateData(Client tc) {
        Settings oneShard = Settings.builder().put("index.number_of_shards", 1).put("index.number_of_replicas", 0).build();

        tc.admin().indices().create(new CreateIndexRequest("terms").settings(oneShard)).actionGet();
        DlsUnsafeRequestTest.index(tc, "terms", "0", null, "{\"foo\": \"bar\"}");
        DlsUnsafeRequestTest.index(tc, "terms", "1", null, "{\"foo\": \"baz\"}");

        tc.admin()
            .indices()
            .create(new CreateIndexRequest("logs").settings(oneShard).simpleMapping("termX", "type=keyword", "termY", "type=keyword"))
            .actionGet();
        DlsUnsafeRequestTest.index(tc, "logs", "0", null, "{\"termX\": \"A\", \"termY\": \"X\"}");
        DlsUnsafeRequestTest.index(tc, "logs", "1", null, "{\"termX\": \"B\", \"termY\": \"Y\"}");
        DlsUnsafeRequestTest.index(tc, "logs", "2", null, "{\"termX\": \"C\", \"termY\": \"Z\"}");

        tc.admin().indices().create(new CreateIndexRequest("deals").settings(oneShard).mapping("""
            {
                "properties": {
                    "amount": {"type": "integer"},
                    "label": {"type": "keyword"},
                    "zip": {"type": "keyword"},
                    "relation": {"type": "join", "relations": {"question": "answer"}}
                }
            }""", MediaTypeRegistry.JSON)).actionGet();
        DlsUnsafeRequestTest.index(tc, "deals", "p1", null, """
            {"amount": 1500, "label": "visible-parent", "zip": "10001", "relation": "question"}""");
        DlsUnsafeRequestTest.index(tc, "deals", "c1", "p1", """
            {"amount": 1500, "label": "visible-child", "zip": "10002", "relation": {"name": "answer", "parent": "p1"}}""");
        DlsUnsafeRequestTest.index(tc, "deals", "c2", "p1", """
            {"amount": 10, "label": "hidden-child", "zip": "20001", "relation": {"name": "answer", "parent": "p1"}}""");
        DlsUnsafeRequestTest.index(tc, "deals", "p2", null, """
            {"amount": 10, "label": "hidden-parent", "zip": "20002", "relation": "question"}""");
        DlsUnsafeRequestTest.index(tc, "deals", "c3", "p2", """
            {"amount": 1500, "label": "visible-child-of-hidden", "zip": "10003", "relation": {"name": "answer", "parent": "p2"}}""");
    }

    private static void index(Client tc, String index, String id, String routing, String source) {
        IndexRequest request = new IndexRequest(index).id(id)
            .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
            .source(source, MediaTypeRegistry.JSON);
        if (routing != null) {
            request.routing(routing);
        }
        tc.index(request).actionGet();
    }

    private static void assertRefused(HttpResponse response, String message) {
        Assert.assertEquals(response.getBody(), HttpStatus.SC_INTERNAL_SERVER_ERROR, response.getStatusCode());
        Assert.assertTrue(response.getBody(), response.getBody().contains(message));
        Assert.assertFalse(response.getBody(), response.getBody().contains("hidden"));
    }

    private static void assertOk(HttpResponse response) {
        Assert.assertEquals(response.getBody(), HttpStatus.SC_OK, response.getStatusCode());
    }

    @Test
    public void testGlobalAggregationThroughTemplateAndMultiSearch() throws Exception {
        this.setup();
        String template = "{\"source\": " + GLOBAL_TOP_HITS + ", \"params\": {}}";
        String multiSearch = "{\"index\": \"deals\"}\n" + GLOBAL_TOP_HITS + "\n";

        DlsUnsafeRequestTest.assertRefused(this.rh.executePostRequest("/deals/_search/template", template, DLS_USER), GLOBAL_REFUSED);

        HttpResponse response = this.rh.executePostRequest("/_msearch", multiSearch, DLS_USER);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains(GLOBAL_REFUSED));
        Assert.assertFalse(response.getBody(), response.getBody().contains("hidden"));

        response = this.rh.executePostRequest("/deals/_search/template", template, ADMIN);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("hidden-child"));
    }
}
