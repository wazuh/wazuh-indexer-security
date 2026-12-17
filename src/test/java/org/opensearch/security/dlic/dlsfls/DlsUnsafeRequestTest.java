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
import org.opensearch.security.test.DynamicSecurityConfig;
import org.opensearch.security.test.helper.cluster.ClusterConfiguration;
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
    private static final Header FLS_USER = AbstractSecurityUnitTest.encodeBasicHeader("dept_manager_fls", "password");
    private static final Header ADMIN = AbstractSecurityUnitTest.encodeBasicHeader("admin", "admin");

    private static final String GLOBAL_REFUSED = "global aggregations are not supported when DLS is activated";
    private static final String SIGNIFICANT_TERMS_REFUSED = "significant_terms aggregations are not supported when DLS is activated";
    private static final String SIGNIFICANT_TEXT_REFUSED = "significant_text aggregations are not supported when DLS is activated";
    private static final String CHILDREN_REFUSED = "children aggregations are not supported when DLS is activated";
    private static final String PARENT_REFUSED = "parent aggregations are not supported when DLS is activated";
    private static final String SUGGEST_REFUSED = "Suggesters are not supported when DLS is activated";
    private static final String PIPELINE_REFUSED = "Search pipelines defined in the request are not supported when DLS is activated";
    private static final String TERM_VECTORS_REFUSED = "Term vector statistics and filters are not supported when DLS is activated";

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
            {"amount": 1500, "label": "visible-child-of-p2", "zip": "10003", "relation": {"name": "answer", "parent": "p2"}}""");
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

    private static void assertRefused(HttpResponse response, String message, String... hiddenValues) {
        Assert.assertEquals(response.getBody(), HttpStatus.SC_INTERNAL_SERVER_ERROR, response.getStatusCode());
        Assert.assertTrue(response.getBody(), response.getBody().contains(message));
        Assert.assertFalse(response.getBody(), response.getBody().contains("hidden"));
        for (String hiddenValue : hiddenValues) {
            Assert.assertFalse(response.getBody(), response.getBody().contains(hiddenValue));
        }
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

    @Test
    public void testSignificantAggregations() throws Exception {
        this.setup();
        String backgroundFilter = """
            {
                "size": 0,
                "aggs": {
                    "significant": {
                        "significant_terms": {"field": "foo.keyword", "background_filter": {"term": {"foo.keyword": "baz"}}}
                    }
                }
            }""";
        String negatives = """
            {
                "size": 0,
                "aggs": {
                    "significant": {
                        "significant_terms": {"field": "termY", "min_doc_count": 0, "mutual_information": {"include_negatives": true}}
                    }
                }
            }""";
        String negativesUnderFilter = """
            {
                "size": 0,
                "aggs": {
                    "visible": {
                        "filter": {"match_all": {}},
                        "aggs": {
                            "significant": {
                                "significant_terms": {
                                    "field": "termY",
                                    "min_doc_count": 0,
                                    "mutual_information": {"include_negatives": true}
                                }
                            }
                        }
                    }
                }
            }""";
        String significantText = """
            {"size": 0, "aggs": {"significant": {"significant_text": {"field": "foo"}}}}""";

        DlsUnsafeRequestTest.assertRefused(
            this.rh.executePostRequest("/terms/_search", backgroundFilter, DLS_USER),
            SIGNIFICANT_TERMS_REFUSED,
            "bg_count",
            "baz"
        );
        DlsUnsafeRequestTest.assertRefused(
            this.rh.executePostRequest("/logs/_search", negatives, DLS_USER),
            SIGNIFICANT_TERMS_REFUSED,
            "\"Y\"",
            "\"Z\""
        );
        DlsUnsafeRequestTest.assertRefused(
            this.rh.executePostRequest("/logs/_search", negativesUnderFilter, DLS_USER),
            SIGNIFICANT_TERMS_REFUSED,
            "\"Y\"",
            "\"Z\""
        );
        DlsUnsafeRequestTest.assertRefused(
            this.rh.executePostRequest("/terms/_search", significantText, DLS_USER),
            SIGNIFICANT_TEXT_REFUSED,
            "bg_count",
            "baz"
        );

        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/terms/_search", backgroundFilter, ADMIN));
        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/logs/_search", negatives, ADMIN));
        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/logs/_search", negativesUnderFilter, ADMIN));
        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/terms/_search", significantText, ADMIN));
    }

    @Test
    public void testJoinAggregations() throws Exception {
        this.setup();
        String children = """
            {
                "size": 0,
                "aggs": {
                    "answers": {"children": {"type": "answer"}, "aggs": {"docs": {"top_hits": {"size": 10, "_source": ["label"]}}}}
                }
            }""";
        String parent = """
            {
                "size": 0,
                "aggs": {
                    "questions": {"parent": {"type": "answer"}, "aggs": {"docs": {"top_hits": {"size": 10, "_source": ["label"]}}}}
                }
            }""";

        DlsUnsafeRequestTest.assertRefused(this.rh.executePostRequest("/deals/_search", children, DLS_USER), CHILDREN_REFUSED);
        DlsUnsafeRequestTest.assertRefused(this.rh.executePostRequest("/deals/_search", parent, DLS_USER), PARENT_REFUSED);

        HttpResponse response = this.rh.executePostRequest("/deals/_search", children, ADMIN);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("hidden-child"));

        response = this.rh.executePostRequest("/deals/_search", parent, ADMIN);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("hidden-parent"));
    }

    @Test
    public void testSuggesters() throws Exception {
        this.setup();
        String termSuggester = """
            {
                "size": 0,
                "suggest": {"values": {"text": "bax", "term": {"field": "foo", "min_word_length": 2, "prefix_length": 0}}}
            }""";
        String phraseSuggester = """
            {
                "size": 0,
                "suggest": {
                    "values": {
                        "text": "bax",
                        "phrase": {
                            "field": "foo",
                            "direct_generator": [{"field": "foo", "suggest_mode": "always", "min_word_length": 2, "prefix_length": 0}]
                        }
                    }
                }
            }""";
        String emptySuggest = """
            {
                "size": 0,
                "track_total_hits": true,
                "query": {"match_all": {}},
                "aggs": {"values": {"terms": {"field": "foo.keyword"}}},
                "suggest": {}
            }""";

        DlsUnsafeRequestTest.assertRefused(this.rh.executePostRequest("/terms/_search", termSuggester, DLS_USER), SUGGEST_REFUSED, "baz");
        DlsUnsafeRequestTest.assertRefused(this.rh.executePostRequest("/terms/_search", phraseSuggester, DLS_USER), SUGGEST_REFUSED, "baz");
        DlsUnsafeRequestTest.assertRefused(this.rh.executePostRequest("/terms/_search", emptySuggest, DLS_USER), SUGGEST_REFUSED, "baz");

        HttpResponse response = this.rh.executePostRequest("/terms/_search", termSuggester, ADMIN);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("baz"));
    }

    @Test
    public void testSearchPipelineDefinedInTheRequest() throws Exception {
        this.setup(new DynamicSecurityConfig(), ClusterConfiguration.SEARCH_PIPELINE);
        String pipelineInTheRequest = """
            {
                "search_pipeline": {"request_processors": [{"filter_query": {"query": {"match_all": {}}}}]},
                "query": {"match_all": {}}
            }""";

        DlsUnsafeRequestTest.assertRefused(this.rh.executePostRequest("/deals/_search", pipelineInTheRequest, DLS_USER), PIPELINE_REFUSED);
        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/deals/_search", pipelineInTheRequest, ADMIN));
        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/deals/_search", pipelineInTheRequest, FLS_USER));

        DlsUnsafeRequestTest.assertOk(this.rh.executePutRequest("/_search/pipeline/named-filter", """
            {"request_processors": [{"filter_query": {"query": {"match_all": {}}}}]}""", ADMIN));
        HttpResponse response = this.rh.executePostRequest(
            "/deals/_search?search_pipeline=named-filter",
            "{\"query\": {\"match_all\": {}}}",
            DLS_USER
        );
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("visible-parent"));
        Assert.assertFalse(response.getBody(), response.getBody().contains("hidden"));
    }

    @Test
    public void testTermVectorStatisticsAndFilters() throws Exception {
        this.setup();
        String termStatistics = """
            {"doc": {"foo": "baz"}, "fields": ["foo"], "term_statistics": true}""";
        String filter = """
            {"doc": {"foo": "baz bar"}, "fields": ["foo"], "field_statistics": false, "filter": {"min_doc_freq": 1}}""";
        String noStatistics = """
            {"doc": {"foo": "baz"}, "fields": ["foo"], "term_statistics": false, "field_statistics": false}""";
        String multiTermStatistics = """
            {"docs": [{"_index": "terms", "doc": {"foo": "baz"}, "fields": ["foo"], "term_statistics": true}]}""";
        String likeArtificial = """
            {"query": {"more_like_this": {"fields": ["foo"], "like": [{"doc": {"foo": "bar"}}], "min_term_freq": 1, "min_doc_freq": 1}}}""";
        String likeStored = """
            {
                "query": {
                    "more_like_this": {
                        "fields": ["foo"],
                        "like": [{"_index": "terms", "_id": "0"}],
                        "min_term_freq": 1,
                        "min_doc_freq": 1,
                        "include": true
                    }
                }
            }""";

        DlsUnsafeRequestTest.assertRefused(
            this.rh.executePostRequest("/terms/_termvectors", termStatistics, DLS_USER),
            TERM_VECTORS_REFUSED,
            "doc_freq"
        );
        DlsUnsafeRequestTest.assertRefused(
            this.rh.executePostRequest("/terms/_termvectors", filter, DLS_USER),
            TERM_VECTORS_REFUSED,
            "baz"
        );
        DlsUnsafeRequestTest.assertRefused(
            this.rh.executeGetRequest("/terms/_termvectors/0?fields=foo", DLS_USER),
            TERM_VECTORS_REFUSED,
            "doc_count"
        );

        HttpResponse response = this.rh.executePostRequest("/_mtermvectors", multiTermStatistics, DLS_USER);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains(TERM_VECTORS_REFUSED));
        Assert.assertFalse(response.getBody(), response.getBody().contains("doc_freq"));

        response = this.rh.executeGetRequest("/terms/_termvectors/0?fields=foo&field_statistics=false", DLS_USER);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("\"found\":true"));
        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/terms/_termvectors", noStatistics, DLS_USER));

        response = this.rh.executePostRequest("/terms/_search", likeArtificial, DLS_USER);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("\"total\":{\"value\":1,"));
        response = this.rh.executePostRequest("/terms/_search", likeStored, DLS_USER);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("\"total\":{\"value\":1,"));

        response = this.rh.executePostRequest("/terms/_termvectors", termStatistics, ADMIN);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("\"doc_freq\":1"));
    }

    @Test
    public void testUsersWithoutDlsAreNotAffected() throws Exception {
        this.setup();
        String global = """
            {"size": 0, "aggs": {"all": {"global": {}}}}""";
        String significantTerms = """
            {
                "size": 0,
                "aggs": {"significant": {"significant_terms": {"field": "zip", "background_filter": {"term": {"zip": "20001"}}}}}
            }""";
        String termSuggester = """
            {"size": 0, "suggest": {"zips": {"text": "10009", "term": {"field": "zip"}}}}""";
        String termVectors = """
            {"doc": {"zip": "20001"}, "fields": ["zip"], "term_statistics": true}""";
        String multiTermVectors = """
            {"docs": [{"_index": "deals", "doc": {"zip": "20001"}, "fields": ["zip"], "term_statistics": true}]}""";

        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/deals/_search", global, FLS_USER));
        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/deals/_search", significantTerms, FLS_USER));
        DlsUnsafeRequestTest.assertOk(this.rh.executePostRequest("/deals/_search", termSuggester, FLS_USER));

        HttpResponse response = this.rh.executePostRequest("/deals/_termvectors", termVectors, FLS_USER);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("\"doc_freq\":1"));

        response = this.rh.executePostRequest("/_mtermvectors", multiTermVectors, FLS_USER);
        DlsUnsafeRequestTest.assertOk(response);
        Assert.assertTrue(response.getBody(), response.getBody().contains("\"doc_freq\":1"));
    }
}
