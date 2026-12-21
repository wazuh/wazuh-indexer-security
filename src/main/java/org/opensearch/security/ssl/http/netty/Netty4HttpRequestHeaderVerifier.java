/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.ssl.http.netty;

import java.util.Set;

import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.http.HttpTransportSettings;
import org.opensearch.http.netty4.Netty4HttpChannel;
import org.opensearch.http.netty4.Netty4HttpServerTransport;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityRequestChannelUnsupported;
import org.opensearch.security.filter.SecurityRequestFactory;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.filter.SecurityRestFilter;
import org.opensearch.security.filter.SecurityRestUtils;
import org.opensearch.security.ssl.OpenSearchSecuritySSLPlugin;
import org.opensearch.security.ssl.transport.SSLConfig;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.threadpool.ThreadPool;

import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandler.Sharable;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.handler.codec.http.DefaultFullHttpRequest;
import io.netty.handler.codec.http.DefaultHttpHeaders;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.codec.http2.Http2Exception;
import io.netty.handler.codec.http2.Http2StreamChannel;
import io.netty.util.Attribute;
import io.netty.util.AttributeKey;
import io.netty.util.ReferenceCountUtil;

@Sharable
public class Netty4HttpRequestHeaderVerifier extends SimpleChannelInboundHandler<HttpRequest> {
    public static final AttributeKey<Boolean> IS_AUTHENTICATED = AttributeKey.newInstance("opensearch-http-is-authenticated");
    public static final AttributeKey<Boolean> SHOULD_DECOMPRESS = AttributeKey.newInstance("opensearch-http-should-decompress");
    public static final AttributeKey<ThreadContext.StoredContext> CONTEXT_TO_RESTORE = AttributeKey.newInstance(
        "opensearch-http-request-thread-context"
    );
    public static final AttributeKey<Set<String>> UNCONSUMED_PARAMS = AttributeKey.newInstance("opensearch-http-request-consumed-params");
    public static final AttributeKey<SecurityResponse> EARLY_RESPONSE = AttributeKey.newInstance("opensearch-http-early-response");
    // Present while the content of a request that failed authentication is dropped
    private static final AttributeKey<DroppedContent> DROPPED_CONTENT = AttributeKey.newInstance("opensearch-http-dropped-request-content");

    private final SecurityRestFilter restFilter;
    private final ThreadPool threadPool;
    private final SSLConfig sslConfig;
    private final boolean injectUserEnabled;
    private final boolean passthrough;
    private final long maxContentLength;

    public Netty4HttpRequestHeaderVerifier(SecurityRestFilter restFilter, ThreadPool threadPool, Settings settings) {
        this.restFilter = restFilter;
        this.threadPool = threadPool;

        this.injectUserEnabled = settings.getAsBoolean(ConfigConstants.SECURITY_UNSUPPORTED_INJECT_USER_ENABLED, false);
        boolean disabled = settings.getAsBoolean(ConfigConstants.SECURITY_DISABLED, false);
        if (disabled) {
            sslConfig = new SSLConfig(false, false);
        } else {
            sslConfig = new SSLConfig(settings);
        }
        boolean client = !"node".equals(settings.get(OpenSearchSecuritySSLPlugin.CLIENT_TYPE));
        this.passthrough = client || disabled || sslConfig.isSslOnlyMode();
        this.maxContentLength = HttpTransportSettings.SETTING_HTTP_MAX_CONTENT_LENGTH.get(settings).getBytes();
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        final Attribute<DroppedContent> droppedContent = ctx.channel().attr(Netty4HttpRequestHeaderVerifier.DROPPED_CONTENT);
        final DroppedContent dropped = droppedContent.get();
        if (dropped != null && msg instanceof HttpContent && !(msg instanceof HttpRequest)) {
            dropped.bytes += ((HttpContent) msg).content().readableBytes();
            ReferenceCountUtil.release(msg);
            final boolean last = msg instanceof LastHttpContent;
            final boolean passesTheLimit = !dropped.pastTheLimit && dropped.bytes > this.maxContentLength;
            if (last) {
                droppedContent.set(null);
            }
            if (passesTheLimit) {
                dropped.pastTheLimit = true;
            }
            if (last || passesTheLimit) {
                final FullHttpRequest pendingRequest = dropped.pendingRequest;
                dropped.pendingRequest = null;
                if (pendingRequest != null) {
                    ctx.fireChannelRead(pendingRequest);
                } else if (!last) {
                    // Past http.max_content_length, where the aggregator stops reading a request: this closes the
                    // connection, or only the stream on HTTP/2
                    ctx.close();
                }
            }
            return;
        }
        super.channelRead(ctx, msg);
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) throws Exception {
        if (cause instanceof Http2Exception.StreamException
            && ctx.channel().attr(Netty4HttpRequestHeaderVerifier.DROPPED_CONTENT).get() != null) {
            // An error in the content of a stream whose request is already answered: the codec resets the stream
            return;
        }
        super.exceptionCaught(ctx, cause);
    }

    @Override
    public void channelRead0(ChannelHandlerContext ctx, HttpRequest msg) throws Exception {
        // DefaultHttpRequest should always be first and contain headers
        ReferenceCountUtil.retain(msg);

        if (passthrough) {
            ctx.fireChannelRead(msg);
            return;
        }

        // Start by setting this value to false, only requests that meet all the criteria will be decompressed
        ctx.channel().attr(Netty4HttpRequestHeaderVerifier.SHOULD_DECOMPRESS).set(Boolean.FALSE);
        ctx.channel().attr(Netty4HttpRequestHeaderVerifier.IS_AUTHENTICATED).set(Boolean.FALSE);

        final Netty4HttpChannel httpChannel = ctx.channel().attr(Netty4HttpServerTransport.HTTP_CHANNEL_KEY).get();

        final SecurityRequestChannel requestChannel = SecurityRequestFactory.from(msg, httpChannel);
        ThreadContext threadContext = threadPool.getThreadContext();
        SecurityResponse earlyResponse = null;
        try (ThreadContext.StoredContext ignore = threadPool.getThreadContext().stashContext()) {
            injectUser(msg, threadContext);

            // If request channel is completed and a response is sent, then there was a failure during authentication
            restFilter.checkAndAuthenticateRequest(requestChannel);

            ctx.channel().attr(Netty4HttpRequestHeaderVerifier.UNCONSUMED_PARAMS).set(requestChannel.getUnconsumedParams());

            ThreadContext.StoredContext contextToRestore = threadPool.getThreadContext().newStoredContext(false, true);
            ctx.channel().attr(Netty4HttpRequestHeaderVerifier.CONTEXT_TO_RESTORE).set(contextToRestore);

            earlyResponse = requestChannel.getQueuedResponse().orElse(null);
            if (earlyResponse != null) {
                ctx.channel().attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).set(earlyResponse);
            }

            boolean shouldSkipAuthentication = SecurityRestUtils.shouldSkipAuthentication(requestChannel);
            boolean shouldDecompress = !shouldSkipAuthentication && requestChannel.getQueuedResponse().isEmpty();

            if (requestChannel.getQueuedResponse().isEmpty() || shouldSkipAuthentication) {
                // Only allow decompression on authenticated requests that also aren't one of those ^
                ctx.channel().attr(Netty4HttpRequestHeaderVerifier.SHOULD_DECOMPRESS).set(Boolean.valueOf(shouldDecompress));
                ctx.channel().attr(Netty4HttpRequestHeaderVerifier.IS_AUTHENTICATED).set(Boolean.TRUE);
            }
        } catch (final OpenSearchSecurityException e) {
            earlyResponse = new SecurityResponse(ExceptionsHelper.status(e).getStatus(), e);
            ctx.channel().attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).set(earlyResponse);
        } catch (final SecurityRequestChannelUnsupported srcu) {
            // Use defaults for unsupported channels
        } finally {
            if (earlyResponse != null && !(msg instanceof FullHttpRequest) && !this.declaresContentPastTheLimit(msg)) {
                Netty4HttpRequestHeaderVerifier.forwardWithoutContent(ctx, msg, earlyResponse);
            } else {
                ctx.fireChannelRead(msg);
            }
        }
    }

    // The HTTP transport answers a request that declares a length past http.max_content_length when its headers arrive,
    // and does not keep its content
    private boolean declaresContentPastTheLimit(HttpRequest request) {
        try {
            return HttpUtil.getContentLength(request, -1L) > this.maxContentLength;
        } catch (final NumberFormatException e) {
            return false;
        }
    }

    private static void forwardWithoutContent(ChannelHandlerContext ctx, HttpRequest request, SecurityResponse earlyResponse) {
        final FullHttpRequest withoutContent = new DefaultFullHttpRequest(
            request.protocolVersion(),
            request.method(),
            request.uri(),
            Unpooled.EMPTY_BUFFER,
            request.headers(),
            new DefaultHttpHeaders()
        );
        withoutContent.setDecoderResult(request.decoderResult());
        final DroppedContent dropped = new DroppedContent();
        ctx.channel().attr(Netty4HttpRequestHeaderVerifier.DROPPED_CONTENT).set(dropped);
        final boolean http1 = !(ctx.channel() instanceof Http2StreamChannel);
        if (http1 && HttpUtil.is100ContinueExpected(request)) {
            // Answered at once instead of with 100 Continue, as the last request of the connection: the REST layer closes
            // the connection after the answer, in its turn
            earlyResponse.addHeader("Connection", "close");
            HttpUtil.setKeepAlive(withoutContent, false);
        } else if (http1 && !HttpUtil.isKeepAlive(request)) {
            // Answered once its content has been dropped, so that the REST layer closes the connection after the answer,
            // in its turn
            dropped.pendingRequest = withoutContent;
            return;
        }
        ctx.fireChannelRead(withoutContent);
    }

    private static final class DroppedContent {
        // The request to forward once its content has been dropped or has passed http.max_content_length, when it was
        // not forwarded at once
        private FullHttpRequest pendingRequest;
        private long bytes;
        private boolean pastTheLimit;
    }

    private void injectUser(HttpRequest request, ThreadContext threadContext) {
        if (this.injectUserEnabled) {
            threadContext.putTransient(
                ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER,
                request.headers().get(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER)
            );
        }
    }
}
