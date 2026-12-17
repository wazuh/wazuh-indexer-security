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

package org.opensearch.security.configuration;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Collection;
import java.util.List;
import java.util.Map;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.core.action.ActionListener;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.join.aggregations.ChildrenAggregationBuilder;
import org.opensearch.join.aggregations.ParentAggregationBuilder;
import org.opensearch.search.aggregations.AggregationBuilder;
import org.opensearch.search.aggregations.bucket.filter.FilterAggregationBuilder;
import org.opensearch.search.aggregations.bucket.terms.SignificantTermsAggregationBuilder;
import org.opensearch.search.aggregations.bucket.terms.SignificantTextAggregationBuilder;
import org.opensearch.search.aggregations.bucket.terms.TermsAggregationBuilder;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.sort.SortOrder;
import org.opensearch.search.suggest.SuggestBuilder;
import org.opensearch.search.suggest.SuggestBuilders;

import org.mockito.ArgumentCaptor;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Requests that DlsFlsValveImpl refuses for a user with a DLS rule because they read documents outside the query, and requests it
 * lets through.
 */
public class DlsFlsValveImplUnsafeRequestTest {

    private Method containsUnsafeDlsAggregation;
    private DlsFlsValveImpl valve;
    private ActionListener<?> listener;

    @Before
    public void setUp() throws Exception {
        this.containsUnsafeDlsAggregation = DlsFlsValveImpl.class.getDeclaredMethod(
            "containsUnsafeDlsAggregation",
            Collection.class,
            ActionListener.class
        );
        this.containsUnsafeDlsAggregation.setAccessible(true);

        // The aggregation check reads no instance state, so an instance allocated without the constructor is enough.
        Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
        Field theUnsafe = unsafeClass.getDeclaredField("theUnsafe");
        theUnsafe.setAccessible(true);
        Method allocateInstance = unsafeClass.getMethod("allocateInstance", Class.class);
        this.valve = (DlsFlsValveImpl) allocateInstance.invoke(theUnsafe.get(null), DlsFlsValveImpl.class);

        this.listener = mock(ActionListener.class);
    }

    private boolean checkAggregations(AggregationBuilder... aggregations) throws Exception {
        return (boolean) this.containsUnsafeDlsAggregation.invoke(this.valve, List.of(aggregations), this.listener);
    }

    private void assertRefused(boolean unsafe, String message) {
        Assert.assertTrue(unsafe);
        ArgumentCaptor<Exception> failure = ArgumentCaptor.forClass(Exception.class);
        verify(this.listener).onFailure(failure.capture());
        Assert.assertEquals(message, failure.getValue().getMessage());
    }

    private void assertAllowed(boolean unsafe) {
        Assert.assertFalse(unsafe);
        verify(this.listener, never()).onFailure(any());
    }

    @Test
    public void testSignificantTermsIsRefused() throws Exception {
        this.assertRefused(
            this.checkAggregations(new SignificantTermsAggregationBuilder("significant").field("label")),
            "significant_terms aggregations are not supported when DLS is activated"
        );
    }

    @Test
    public void testSignificantTermsWithBackgroundFilterUnderFilterIsRefused() throws Exception {
        FilterAggregationBuilder filter = new FilterAggregationBuilder("visible", QueryBuilders.matchAllQuery());
        filter.subAggregation(
            new SignificantTermsAggregationBuilder("significant").field("label").backgroundFilter(QueryBuilders.termQuery("label", "other"))
        );

        this.assertRefused(this.checkAggregations(filter), "significant_terms aggregations are not supported when DLS is activated");
    }

    @Test
    public void testSignificantTextIsRefused() throws Exception {
        this.assertRefused(
            this.checkAggregations(new SignificantTextAggregationBuilder("significant", "description")),
            "significant_text aggregations are not supported when DLS is activated"
        );
    }

    @Test
    public void testTermsWithDefaultMinDocCountIsAllowed() throws Exception {
        this.assertAllowed(this.checkAggregations(new TermsAggregationBuilder("labels").field("label")));
    }

    @Test
    public void testChildrenIsRefused() throws Exception {
        this.assertRefused(
            this.checkAggregations(new ChildrenAggregationBuilder("answers", "answer")),
            "children aggregations are not supported when DLS is activated"
        );
    }

    @Test
    public void testChildrenUnderFilterIsRefused() throws Exception {
        FilterAggregationBuilder filter = new FilterAggregationBuilder("visible", QueryBuilders.matchAllQuery());
        filter.subAggregation(new ChildrenAggregationBuilder("answers", "answer"));

        this.assertRefused(this.checkAggregations(filter), "children aggregations are not supported when DLS is activated");
    }

    @Test
    public void testParentIsRefused() throws Exception {
        this.assertRefused(
            this.checkAggregations(new ParentAggregationBuilder("questions", "answer")),
            "parent aggregations are not supported when DLS is activated"
        );
    }

    @Test
    public void testParentUnderTermsIsRefused() throws Exception {
        TermsAggregationBuilder terms = new TermsAggregationBuilder("labels").field("label");
        terms.subAggregation(new ParentAggregationBuilder("questions", "answer"));

        this.assertRefused(this.checkAggregations(terms), "parent aggregations are not supported when DLS is activated");
    }

    @Test
    public void testTermSuggestionIsRefused() {
        SearchSourceBuilder source = new SearchSourceBuilder().suggest(
            new SuggestBuilder().addSuggestion("values", SuggestBuilders.termSuggestion("foo").text("bax"))
        );

        this.assertRefused(
            DlsFlsValveImpl.containsUnsafeDlsSearchFeature(source, this.listener),
            "Suggesters are not supported when DLS is activated"
        );
    }

    @Test
    public void testEmptySuggestIsRefused() {
        SearchSourceBuilder source = new SearchSourceBuilder().query(QueryBuilders.matchAllQuery()).suggest(new SuggestBuilder());

        this.assertRefused(
            DlsFlsValveImpl.containsUnsafeDlsSearchFeature(source, this.listener),
            "Suggesters are not supported when DLS is activated"
        );
    }

    @Test
    public void testSearchWithoutUnsafeFeaturesIsAllowed() {
        SearchSourceBuilder source = new SearchSourceBuilder().query(QueryBuilders.termQuery("label", "visible"))
            .aggregation(new TermsAggregationBuilder("labels").field("label"))
            .sort("label", SortOrder.ASC)
            .explain(true);

        this.assertAllowed(DlsFlsValveImpl.containsUnsafeDlsSearchFeature(source, this.listener));
    }

    @Test
    public void testSearchPipelineDefinedInTheRequestIsRefused() {
        SearchSourceBuilder source = new SearchSourceBuilder().query(QueryBuilders.matchAllQuery())
            .searchPipelineSource(Map.of("request_processors", List.of()));

        this.assertRefused(
            DlsFlsValveImpl.containsUnsafeDlsSearchFeature(source, this.listener),
            "Search pipelines defined in the request are not supported when DLS is activated"
        );
    }

    @Test
    public void testNamedSearchPipelineIsAllowed() {
        SearchSourceBuilder source = new SearchSourceBuilder().query(QueryBuilders.matchAllQuery()).pipeline("named-filter");

        this.assertAllowed(DlsFlsValveImpl.containsUnsafeDlsSearchFeature(source, this.listener));
    }
}
