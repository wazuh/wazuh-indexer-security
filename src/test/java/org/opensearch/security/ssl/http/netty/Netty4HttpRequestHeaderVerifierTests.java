/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.ssl.http.netty;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.http.HttpTransportSettings;
import org.opensearch.http.netty4.Netty4HttpChannel;
import org.opensearch.http.netty4.Netty4HttpServerTransport;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityRequestChannelUnsupported;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.filter.SecurityRestFilter;
import org.opensearch.security.ssl.OpenSearchSecuritySSLPlugin;
import org.opensearch.threadpool.ThreadPool;

import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.DefaultFullHttpRequest;
import io.netty.handler.codec.http.DefaultHttpContent;
import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.DefaultLastHttpContent;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaderValues;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.codec.http2.Http2Error;
import io.netty.handler.codec.http2.Http2Exception;
import io.netty.handler.codec.http2.Http2FrameStream;
import io.netty.handler.codec.http2.Http2StreamChannel;
import org.mockito.stubbing.Answer;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

public class Netty4HttpRequestHeaderVerifierTests {

    private static final Settings NODE_SETTINGS = Settings.builder().put(OpenSearchSecuritySSLPlugin.CLIENT_TYPE, "node").build();
    private static final Settings LIMITED_SETTINGS = Settings.builder()
        .put(NODE_SETTINGS)
        .put(HttpTransportSettings.SETTING_HTTP_MAX_CONTENT_LENGTH.getKey(), "1kb")
        .build();

    private SecurityRestFilter restFilter;
    private ThreadPool threadPool;
    private RestLayer restLayer;
    private EmbeddedChannel channel;

    @Before
    public void setUp() {
        this.restFilter = mock(SecurityRestFilter.class);
        this.threadPool = mock(ThreadPool.class);
        when(this.threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        this.useChannel(new EmbeddedChannel(), NODE_SETTINGS);
    }

    @After
    public void tearDown() {
        this.channel.finishAndReleaseAll();
    }

    @Test
    public void testRejectedRequestIsForwardedWithoutItsBody() throws Exception {
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertSkipped(chunk, last);
        assertThat(this.restLayer.taken, contains(sameInstance(response)));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedChunkedRequestIsForwardedWithoutItsBody() throws Exception {
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.POST, "/_bulk");
        HttpUtil.setTransferEncodingChunked(request, true);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertSkipped(chunk, last);
        assertThat(this.restLayer.taken, contains(sameInstance(response)));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRequestFailingWithSecurityExceptionIsForwardedWithoutItsBody() throws Exception {
        doThrow(new OpenSearchSecurityException("denied", RestStatus.FORBIDDEN)).when(this.restFilter).checkAndAuthenticateRequest(any());
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertSkipped(chunk, last);
        assertThat(this.restLayer.taken.size(), equalTo(1));
        assertThat(this.restLayer.taken.get(0).getStatus(), equalTo(RestStatus.FORBIDDEN.getStatus()));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(this.restLayer.taken.get(0)), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedRequestWithoutBodyIsForwardedAsAnEmptyFullRequest() throws Exception {
        this.rejectAll();
        final HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/_search");

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(LastHttpContent.EMPTY_LAST_CONTENT);

        assertThat(this.channel.readInbound(), nullValue());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedRequestWithConnectionCloseIsForwardedAfterItsBody() throws Exception {
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        request.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        assertThat(this.channel.readInbound(), nullValue());
        this.channel.writeInbound(chunk);
        assertThat(this.channel.readInbound(), nullValue());
        this.channel.writeInbound(last);
        final FullHttpRequest forwarded = this.readForwardedWithoutBody(request);

        assertThat(forwarded.headers().get(HttpHeaderNames.CONNECTION), equalTo(HttpHeaderValues.CLOSE.toString()));
        this.assertSkipped(chunk, last);
        assertThat(this.restLayer.taken, contains(sameInstance(response)));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedHttp10RequestWithoutKeepAliveIsForwardedAfterItsBody() throws Exception {
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_0, 1024);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        assertThat(this.channel.readInbound(), nullValue());
        this.channel.writeInbound(chunk);
        assertThat(this.channel.readInbound(), nullValue());
        this.channel.writeInbound(last);
        final FullHttpRequest forwarded = this.readForwardedWithoutBody(request);

        assertThat(HttpUtil.isKeepAlive(forwarded), equalTo(false));
        assertThat(forwarded.headers().contains(HttpHeaderNames.CONNECTION), equalTo(false));
        this.assertSkipped(chunk, last);
        assertThat(this.restLayer.taken, contains(sameInstance(response)));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedRequestWithoutBodyAndWithConnectionCloseIsForwardedAtItsLastContent() throws Exception {
        this.rejectAll();
        final HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/_search");
        request.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);

        this.channel.writeInbound(request);
        assertThat(this.channel.readInbound(), nullValue());
        this.channel.writeInbound(LastHttpContent.EMPTY_LAST_CONTENT);

        this.readForwardedWithoutBody(request);
        assertThat(this.channel.readInbound(), nullValue());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedRequestExpectingContinueIsForwardedAtOnceAsTheLastRequestOfTheConnection() throws Exception {
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        HttpUtil.set100ContinueExpected(request, true);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        final FullHttpRequest forwarded = this.readForwardedWithoutBody(request);

        assertThat(HttpUtil.isKeepAlive(forwarded), equalTo(false));
        assertThat(this.restLayer.taken, contains(sameInstance(response)));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), contains("close"));
        assertThat(this.channel.outboundMessages(), empty());
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);
        this.assertSkipped(chunk, last);
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedHttp2StreamExpectingContinueStaysOpen() throws Exception {
        this.useChannel(new EmbeddedHttp2StreamChannel(), NODE_SETTINGS);
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        HttpUtil.set100ContinueExpected(request, true);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertSkipped(chunk, last);
        assertThat(this.restLayer.taken, contains(sameInstance(response)));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRequestAfterARejectedOneIsForwardedWithItsBody() throws Exception {
        doAnswer(Netty4HttpRequestHeaderVerifierTests.queue(new SecurityResponse(401, "Unauthorized"))).doNothing()
            .when(this.restFilter)
            .checkAndAuthenticateRequest(any());
        final HttpRequest rejected = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 512);
        final HttpRequest next = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 512);
        final LastHttpContent nextLast = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(rejected);
        this.readForwardedWithoutBody(rejected);
        this.channel.writeInbound(Netty4HttpRequestHeaderVerifierTests.lastChunk(512));
        this.channel.writeInbound(next);
        this.channel.writeInbound(nextLast);

        assertThat(this.channel.readInbound(), sameInstance(next));
        assertThat(this.channel.readInbound(), sameInstance(nextLast));
        assertThat(nextLast.refCnt(), equalTo(1));
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testAuthenticatedRequestKeepsItsBody() throws Exception {
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        assertThat(this.channel.readInbound(), sameInstance(request));
        assertThat(this.channel.readInbound(), sameInstance(chunk));
        assertThat(this.channel.readInbound(), sameInstance(last));
        assertThat(chunk.refCnt(), equalTo(1));
        assertThat(last.refCnt(), equalTo(1));
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedFullRequestIsForwardedUnchanged() throws Exception {
        final SecurityResponse response = new SecurityResponse(401, "Unauthorized");
        doAnswer(Netty4HttpRequestHeaderVerifierTests.queue(response)).doNothing().when(this.restFilter).checkAndAuthenticateRequest(any());
        final FullHttpRequest request = new DefaultFullHttpRequest(
            HttpVersion.HTTP_1_1,
            HttpMethod.POST,
            "/_search",
            Unpooled.wrappedBuffer(new byte[512])
        );
        final HttpRequest next = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 512);
        final LastHttpContent nextLast = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.channel.writeInbound(next);
        this.channel.writeInbound(nextLast);

        assertThat(this.channel.readInbound(), sameInstance(request));
        assertThat(request.content().readableBytes(), equalTo(512));
        assertThat(this.restLayer.taken, contains(sameInstance(response)));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.readInbound(), sameInstance(next));
        assertThat(this.channel.readInbound(), sameInstance(nextLast));
        request.release();
    }

    @Test
    public void testUnsupportedRequestChannelKeepsTheBody() throws Exception {
        doThrow(new SecurityRequestChannelUnsupported("unsupported")).when(this.restFilter).checkAndAuthenticateRequest(any());
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.channel.writeInbound(last);

        assertThat(this.channel.readInbound(), sameInstance(request));
        assertThat(this.channel.readInbound(), sameInstance(last));
        assertThat(this.channel.attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).get(), nullValue());
    }

    @Test
    public void testEarlyResponseLeftOnTheChannelDoesNotDropTheBodyOfAnAuthenticatedRequest() throws Exception {
        this.channel.attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).set(new SecurityResponse(401, "Unauthorized"));
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        assertThat(this.channel.readInbound(), sameInstance(request));
        assertThat(this.channel.readInbound(), sameInstance(chunk));
        assertThat(this.channel.readInbound(), sameInstance(last));
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testPassThroughModeForwardsEverythingWithoutAuthentication() throws Exception {
        this.useChannel(new EmbeddedChannel(), Settings.EMPTY);
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        assertThat(this.channel.readInbound(), sameInstance(request));
        assertThat(this.channel.readInbound(), sameInstance(chunk));
        assertThat(this.channel.readInbound(), sameInstance(last));
        verifyNoInteractions(this.restFilter);
    }

    @Test
    public void testContentOfARejectedRequestPastTheLimitClosesTheConnection() throws Exception {
        this.useChannel(new EmbeddedChannel(), LIMITED_SETTINGS);
        this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.chunkedPost();
        final HttpContent upToTheLimit = Netty4HttpRequestHeaderVerifierTests.chunk(1024);
        final HttpContent pastTheLimit = Netty4HttpRequestHeaderVerifierTests.chunk(1);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(upToTheLimit);
        assertThat(this.channel.isOpen(), equalTo(true));
        this.channel.writeInbound(pastTheLimit);

        assertThat(this.channel.isOpen(), equalTo(false));
        this.assertSkipped(upToTheLimit, pastTheLimit);
    }

    @Test
    public void testRejectedRequestWithConnectionCloseIsForwardedWhenItsContentPassesTheLimit() throws Exception {
        this.useChannel(new EmbeddedChannel(), LIMITED_SETTINGS);
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.chunkedPost();
        request.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
        final HttpContent upToTheLimit = Netty4HttpRequestHeaderVerifierTests.chunk(1024);
        final HttpContent pastTheLimit = Netty4HttpRequestHeaderVerifierTests.chunk(1);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.channel.writeInbound(upToTheLimit);
        assertThat(this.channel.readInbound(), nullValue());
        this.channel.writeInbound(pastTheLimit);
        this.readForwardedWithoutBody(request);
        assertThat(this.restLayer.taken, contains(sameInstance(response)));
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertSkipped(upToTheLimit, pastTheLimit, chunk, last);
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testContentOfARejectedStreamPastTheLimitClosesTheStream() throws Exception {
        this.useChannel(new EmbeddedHttp2StreamChannel(), LIMITED_SETTINGS);
        this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.chunkedPost();
        final HttpContent upToTheLimit = Netty4HttpRequestHeaderVerifierTests.chunk(1024);
        final HttpContent pastTheLimit = Netty4HttpRequestHeaderVerifierTests.chunk(1);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(upToTheLimit);
        assertThat(this.channel.isOpen(), equalTo(true));
        this.channel.writeInbound(pastTheLimit);

        assertThat(this.channel.isOpen(), equalTo(false));
        this.assertSkipped(upToTheLimit, pastTheLimit);
    }

    @Test
    public void testContentOfAnAuthenticatedRequestPastTheLimitIsForwarded() throws Exception {
        this.useChannel(new EmbeddedChannel(), LIMITED_SETTINGS);
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 4096);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(2048);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(2048);

        this.channel.writeInbound(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        assertThat(this.channel.readInbound(), sameInstance(request));
        assertThat(this.channel.readInbound(), sameInstance(chunk));
        assertThat(this.channel.readInbound(), sameInstance(last));
        assertThat(chunk.refCnt(), equalTo(1));
        assertThat(last.refCnt(), equalTo(1));
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedRequestDeclaringALengthPastTheLimitIsForwardedUnchanged() throws Exception {
        this.useChannel(new EmbeddedChannel(), LIMITED_SETTINGS);
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 4096);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(2048);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(2048);

        this.channel.writeInbound(request);
        assertThat(this.channel.readInbound(), sameInstance(request));
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertForwarded(chunk, last);
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedStreamDeclaringALengthPastTheLimitIsForwardedUnchanged() throws Exception {
        this.useChannel(new EmbeddedHttp2StreamChannel(), LIMITED_SETTINGS);
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 4096);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(2048);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(2048);

        this.channel.writeInbound(request);
        assertThat(this.channel.readInbound(), sameInstance(request));
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertForwarded(chunk, last);
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedRequestWithConnectionCloseDeclaringALengthPastTheLimitIsForwardedAtOnce() throws Exception {
        this.useChannel(new EmbeddedChannel(), LIMITED_SETTINGS);
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 4096);
        request.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(2048);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(2048);

        this.channel.writeInbound(request);
        assertThat(this.channel.readInbound(), sameInstance(request));
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertForwarded(chunk, last);
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedRequestExpectingContinueDeclaringALengthPastTheLimitIsForwardedUnchanged() throws Exception {
        this.useChannel(new EmbeddedChannel(), LIMITED_SETTINGS);
        final SecurityResponse response = this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 4096);
        HttpUtil.set100ContinueExpected(request, true);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(2048);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(2048);

        this.channel.writeInbound(request);
        assertThat(this.channel.readInbound(), sameInstance(request));
        assertThat(HttpUtil.isKeepAlive(request), equalTo(true));
        assertThat(Netty4HttpRequestHeaderVerifierTests.connectionHeader(response), empty());
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertForwarded(chunk, last);
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testRejectedRequestDeclaringALengthAtTheLimitIsForwardedWithoutItsBody() throws Exception {
        this.useChannel(new EmbeddedChannel(), LIMITED_SETTINGS);
        this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 1024);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);
        final LastHttpContent last = Netty4HttpRequestHeaderVerifierTests.lastChunk(512);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(chunk);
        this.channel.writeInbound(last);

        this.assertSkipped(chunk, last);
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testStreamErrorInTheContentOfARejectedRequestIsNotPassedOn() throws Exception {
        this.useChannel(new EmbeddedHttp2StreamChannel(), NODE_SETTINGS);
        this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 4096);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(chunk);
        this.channel.pipeline().fireExceptionCaught(Netty4HttpRequestHeaderVerifierTests.streamError());

        this.channel.checkException();
        this.assertSkipped(chunk);
        assertThat(this.channel.isOpen(), equalTo(true));
    }

    @Test
    public void testStreamErrorInTheContentOfAnAuthenticatedRequestIsPassedOn() throws Exception {
        this.useChannel(new EmbeddedHttp2StreamChannel(), NODE_SETTINGS);
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 4096);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);

        this.channel.writeInbound(request);
        this.channel.writeInbound(chunk);
        this.channel.pipeline().fireExceptionCaught(Netty4HttpRequestHeaderVerifierTests.streamError());

        Assert.assertThrows(Http2Exception.class, this.channel::checkException);
    }

    @Test
    public void testOtherErrorWhileTheContentOfARejectedRequestIsDroppedIsPassedOn() throws Exception {
        this.useChannel(new EmbeddedHttp2StreamChannel(), NODE_SETTINGS);
        this.rejectAll();
        final HttpRequest request = Netty4HttpRequestHeaderVerifierTests.post(HttpVersion.HTTP_1_1, 4096);
        final HttpContent chunk = Netty4HttpRequestHeaderVerifierTests.chunk(512);

        this.channel.writeInbound(request);
        this.readForwardedWithoutBody(request);
        this.channel.writeInbound(chunk);
        this.channel.pipeline().fireExceptionCaught(new IOException("Connection reset"));

        Assert.assertThrows(IOException.class, this.channel::checkException);
    }

    private void useChannel(EmbeddedChannel embeddedChannel, Settings settings) {
        if (this.channel != null) {
            this.channel.finishAndReleaseAll();
        }
        this.restLayer = new RestLayer();
        embeddedChannel.pipeline().addLast(new Netty4HttpRequestHeaderVerifier(this.restFilter, this.threadPool, settings));
        embeddedChannel.pipeline().addLast(this.restLayer);
        embeddedChannel.attr(Netty4HttpServerTransport.HTTP_CHANNEL_KEY).set(mock(Netty4HttpChannel.class));
        this.channel = embeddedChannel;
    }

    private SecurityResponse rejectAll() throws Exception {
        final SecurityResponse response = new SecurityResponse(401, "Unauthorized");
        doAnswer(Netty4HttpRequestHeaderVerifierTests.queue(response)).when(this.restFilter).checkAndAuthenticateRequest(any());
        return response;
    }

    private FullHttpRequest readForwardedWithoutBody(HttpRequest request) {
        final Object forwarded = this.channel.readInbound();
        assertThat(forwarded, instanceOf(FullHttpRequest.class));
        final FullHttpRequest full = (FullHttpRequest) forwarded;
        assertThat(full.protocolVersion(), equalTo(request.protocolVersion()));
        assertThat(full.method(), equalTo(request.method()));
        assertThat(full.uri(), equalTo(request.uri()));
        assertThat(full.headers(), sameInstance(request.headers()));
        assertThat(full.content().readableBytes(), equalTo(0));
        return full;
    }

    private void assertForwarded(HttpContent... contents) {
        for (final HttpContent content : contents) {
            assertThat(this.channel.readInbound(), sameInstance(content));
            assertThat(content.refCnt(), equalTo(1));
        }
    }

    private void assertSkipped(HttpContent... contents) {
        assertThat(this.channel.readInbound(), nullValue());
        for (final HttpContent content : contents) {
            assertThat(content.refCnt(), equalTo(0));
        }
    }

    private static Answer<Void> queue(SecurityResponse response) {
        return invocation -> {
            final SecurityRequestChannel requestChannel = invocation.getArgument(0);
            requestChannel.queueForSending(response);
            return null;
        };
    }

    private static HttpRequest post(HttpVersion version, int contentLength) {
        final HttpRequest request = new DefaultHttpRequest(version, HttpMethod.POST, "/_search");
        HttpUtil.setContentLength(request, contentLength);
        return request;
    }

    private static HttpRequest chunkedPost() {
        final HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.POST, "/_search");
        HttpUtil.setTransferEncodingChunked(request, true);
        return request;
    }

    private static HttpContent chunk(int size) {
        return new DefaultHttpContent(Unpooled.wrappedBuffer(new byte[size]));
    }

    private static LastHttpContent lastChunk(int size) {
        return new DefaultLastHttpContent(Unpooled.wrappedBuffer(new byte[size]));
    }

    private static Http2Exception streamError() {
        return Http2Exception.streamError(3, Http2Error.PROTOCOL_ERROR, "Received fewer bytes than the declared content length");
    }

    private static List<String> connectionHeader(SecurityResponse response) {
        if (response.getHeaders() == null) {
            return List.of();
        }
        return response.getHeaders().getOrDefault("Connection", List.of());
    }

    /**
     * Takes the stored response off the channel when a complete request reaches it, as the REST layer does.
     */
    private static final class RestLayer extends ChannelInboundHandlerAdapter {
        private final List<SecurityResponse> taken = new ArrayList<>();

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (msg instanceof FullHttpRequest) {
                final SecurityResponse response = ctx.channel().attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).getAndSet(null);
                if (response != null) {
                    this.taken.add(response);
                }
            }
            ctx.fireChannelRead(msg);
        }
    }

    private static final class EmbeddedHttp2StreamChannel extends EmbeddedChannel implements Http2StreamChannel {
        @Override
        public Http2FrameStream stream() {
            return null;
        }
    }
}
