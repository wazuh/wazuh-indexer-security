/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.http;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.apache.hc.client5.http.auth.AuthScope;
import org.apache.hc.client5.http.auth.UsernamePasswordCredentials;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.auth.BasicCredentialsProvider;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.ClientTlsStrategyBuilder;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.util.Timeout;
import org.apache.http.HttpStatus;
import org.junit.ClassRule;
import org.junit.Rule;
import org.junit.Test;

import org.opensearch.security.support.PemKeyReader;
import org.opensearch.test.framework.AuditConfiguration;
import org.opensearch.test.framework.AuditFilters;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.audit.AuditLogsRule;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.opensearch.rest.RestRequest.Method.POST;
import static org.opensearch.security.auditlog.impl.AuditCategory.FAILED_LOGIN;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;
import static org.opensearch.test.framework.audit.AuditMessagePredicate.privilegePredicateRESTLayer;

public class RequestBodyAfterFailedAuthenticationTests {

    private static final TestSecurityConfig.User ADMIN_USER = new TestSecurityConfig.User("admin").roles(ALL_ACCESS);
    private static final TestSecurityConfig.User UNKNOWN_USER = new TestSecurityConfig.User("unknown");
    private static final String MATCH_ALL_QUERY = "{\"query\":{\"match_all\":{}}}";
    // Answered with 408 after two seconds on a one-node cluster
    private static final String SLOW_REQUEST = "GET /_cluster/health?wait_for_nodes=9&timeout=2s HTTP/1.1\r\n"
        + "Host: localhost\r\n"
        + RawHttpConnection.authorization(ADMIN_USER)
        + "\r\n";

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN_USER)
        .anonymousAuth(false)
        .audit(new AuditConfiguration(true).filters(new AuditFilters().enabledRest(true).enabledTransport(false)))
        .nodeSetting("http.max_content_length", "16mb")
        .build();

    @Rule
    public AuditLogsRule auditLogsRule = new AuditLogsRule();

    @Test
    public void testRejectedRequestIsAnsweredBeforeItsBody() throws Exception {
        RawHttpConnection.assertAnsweredBeforeTheBody(cluster, true, ADMIN_USER);
    }

    @Test
    public void testRejectedRequestExpectingContinueIsAnsweredWithConnectionClose() throws Exception {
        try (RawHttpConnection connection = RawHttpConnection.open(cluster, true, 10_000)) {
            connection.send(
                "POST /_search HTTP/1.1\r\n"
                    + "Host: localhost\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Expect: 100-continue\r\n"
                    + "Content-Length: 1048576\r\n"
                    + "\r\n"
            );

            final RawHttpResponse response = connection.readResponse();
            assertThat(response.statusLine(), startsWith("HTTP/1.1 401"));
            assertThat(response.header("connection"), equalTo("close"));
            assertThat(connection.isClosedByServer(), equalTo(true));
        }
    }

    @Test
    public void testRejectedRequestExpectingContinueOnARouteWithoutHandlerIsClosedAfterTheAnswer() throws Exception {
        try (RawHttpConnection connection = RawHttpConnection.open(cluster, true, 10_000)) {
            connection.send(
                "POST /_nothing_here HTTP/1.1\r\n"
                    + "Host: localhost\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Expect: 100-continue\r\n"
                    + "Content-Length: 1048576\r\n"
                    + "\r\n"
            );

            assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 405"));
            assertThat(connection.isClosedByServer(), equalTo(true));
        }
    }

    @Test
    public void testRejectedRequestWithConnectionCloseIsClosedAfterItsBody() throws Exception {
        RawHttpConnection.assertClosedAfterTheBody(cluster, true);
    }

    @Test
    public void testRejectedRequestWithoutBodyAndWithConnectionCloseIsAnsweredThenClosed() throws Exception {
        try (RawHttpConnection connection = RawHttpConnection.open(cluster, true, 10_000)) {
            connection.send("GET /_search HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");

            final RawHttpResponse response = connection.readResponse();
            assertThat(response.statusLine(), startsWith("HTTP/1.1 401"));
            assertThat(response.header("connection"), nullValue());
            assertThat(connection.isClosedByServer(), equalTo(true));
        }
    }

    @Test
    public void testRejectedRequestWithConnectionCloseBehindASlowRequestIsAnsweredInTurn() throws Exception {
        try (RawHttpConnection connection = RawHttpConnection.open(cluster, true, 10_000)) {
            connection.send(
                RequestBodyAfterFailedAuthenticationTests.SLOW_REQUEST
                    + "GET /_search HTTP/1.1\r\n"
                    + "Host: localhost\r\n"
                    + "Connection: close\r\n"
                    + "\r\n"
            );

            assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 408"));
            assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 401"));
            assertThat(connection.isClosedByServer(), equalTo(true));
        }
    }

    @Test
    public void testRejectedRequestExpectingContinueBehindASlowRequestIsAnsweredInTurn() throws Exception {
        try (RawHttpConnection connection = RawHttpConnection.open(cluster, true, 10_000)) {
            final ByteArrayOutputStream requests = new ByteArrayOutputStream();
            requests.writeBytes(
                (RequestBodyAfterFailedAuthenticationTests.SLOW_REQUEST
                    + "POST /_search HTTP/1.1\r\n"
                    + "Host: localhost\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Expect: 100-continue\r\n"
                    + "Content-Length: 65536\r\n"
                    + "\r\n").getBytes(StandardCharsets.US_ASCII)
            );
            requests.writeBytes(new byte[65536]);
            connection.send(requests.toByteArray());

            assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 408"));
            final RawHttpResponse rejected = connection.readResponse();
            assertThat(rejected.statusLine(), startsWith("HTTP/1.1 401"));
            assertThat(rejected.header("connection"), equalTo("close"));
            assertThat(connection.isClosedByServer(), equalTo(true));
        }
    }

    @Test
    public void testClientExpectingContinueThatRetriesAfterTheChallengeGetsItsAnswer() throws Exception {
        final BasicCredentialsProvider credentialsProvider = new BasicCredentialsProvider();
        credentialsProvider.setCredentials(
            new AuthScope(null, -1),
            new UsernamePasswordCredentials(ADMIN_USER.getName(), ADMIN_USER.getPassword().toCharArray())
        );
        final RequestConfig requestConfig = RequestConfig.custom()
            .setExpectContinueEnabled(true)
            .setResponseTimeout(Timeout.ofSeconds(15))
            .build();
        try (
            CloseableHttpClient client = HttpClients.custom()
                .setConnectionManager(
                    PoolingHttpClientConnectionManagerBuilder.create()
                        .setTlsSocketStrategy(
                            ClientTlsStrategyBuilder.create().setSslContext(RawHttpConnection.sslContext(cluster)).buildClassic()
                        )
                        .build()
                )
                .setDefaultCredentialsProvider(credentialsProvider)
                .setDefaultRequestConfig(requestConfig)
                .build()
        ) {
            final HttpPost post = new HttpPost(cluster.getHttpAddressAsURI().resolve("/_search"));
            post.setEntity(new StringEntity(MATCH_ALL_QUERY + " ".repeat(65536), ContentType.APPLICATION_JSON));

            final int status = client.execute(post, response -> {
                EntityUtils.consume(response.getEntity());
                return response.getCode();
            });

            assertThat(status, equalTo(HttpStatus.SC_OK));
        }
    }

    @Test
    public void testHttp2ClientSendingTheWholeBodyGetsTheRejection() throws Exception {
        try (
            HttpClient client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_2)
                .sslContext(RawHttpConnection.sslContext(cluster))
                .connectTimeout(Duration.ofSeconds(10))
                .build()
        ) {
            final HttpRequest request = HttpRequest.newBuilder(cluster.getHttpAddressAsURI().resolve("/_search"))
                .timeout(Duration.ofSeconds(30))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(MATCH_ALL_QUERY + " ".repeat(10485760)))
                .build();

            final HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

            assertThat(response.statusCode(), equalTo(HttpStatus.SC_UNAUTHORIZED));
            assertThat(response.version(), equalTo(HttpClient.Version.HTTP_2));
        }
    }

    @Test
    public void testHttp2ClientDeclaringALengthPastTheLimitIsAnsweredByTheTransport() throws Exception {
        try (
            HttpClient client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_2)
                .sslContext(RawHttpConnection.sslContext(cluster))
                .connectTimeout(Duration.ofSeconds(10))
                .build()
        ) {
            final HttpRequest request = HttpRequest.newBuilder(cluster.getHttpAddressAsURI().resolve("/_search"))
                .timeout(Duration.ofSeconds(30))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(MATCH_ALL_QUERY + " ".repeat(33554432)))
                .build();

            final HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

            assertThat(response.statusCode(), equalTo(HttpStatus.SC_REQUEST_TOO_LONG));
            assertThat(response.version(), equalTo(HttpClient.Version.HTTP_2));
        }
    }

    @Test
    public void testAuthenticatedRequestWithBodyIsProcessed() {
        try (TestRestClient client = cluster.getRestClient(ADMIN_USER)) {
            client.postJson("_search", MATCH_ALL_QUERY).assertStatusCode(HttpStatus.SC_OK);
        }
    }

    @Test
    public void testRequestWithoutCredentialsIsRejected() {
        try (TestRestClient client = cluster.getRestClient()) {
            client.get("_search").assertStatusCode(HttpStatus.SC_UNAUTHORIZED);
        }
    }

    @Test
    public void testFailedLoginWithBodyIsAuditedOnce() {
        try (TestRestClient client = cluster.getRestClient(UNKNOWN_USER)) {
            client.postJson("_search", MATCH_ALL_QUERY).assertStatusCode(HttpStatus.SC_UNAUTHORIZED);
        }
        this.auditLogsRule.assertExactlyOne(privilegePredicateRESTLayer(FAILED_LOGIN, UNKNOWN_USER, POST, "/_search"));
    }

    /**
     * A raw HTTP/1.1 connection, to send the headers and the body of a request separately and to see when the server
     * answers and when it closes the connection.
     */
    static final class RawHttpConnection implements AutoCloseable {

        private final Socket socket;
        private final InputStream input;
        private final OutputStream output;

        private RawHttpConnection(Socket socket) throws IOException {
            this.socket = socket;
            this.input = new BufferedInputStream(socket.getInputStream());
            this.output = socket.getOutputStream();
        }

        static RawHttpConnection open(LocalCluster cluster, boolean tls, int readTimeoutMillis) throws Exception {
            final InetSocketAddress address = cluster.getHttpAddress();
            final Socket socket = tls
                ? RawHttpConnection.sslContext(cluster).getSocketFactory().createSocket(address.getHostString(), address.getPort())
                : new Socket(address.getHostString(), address.getPort());
            socket.setSoTimeout(readTimeoutMillis);
            return new RawHttpConnection(socket);
        }

        static SSLContext sslContext(LocalCluster cluster) throws Exception {
            final X509Certificate[] certificates = PemKeyReader.loadCertificatesFromFile(
                cluster.getTestCertificates().getRootCertificate()
            );
            final KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null);
            for (int i = 0; i < certificates.length; i++) {
                trustStore.setCertificateEntry("ca-" + i, certificates[i]);
            }
            final TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagerFactory.init(trustStore);
            final SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, trustManagerFactory.getTrustManagers(), null);
            return sslContext;
        }

        /**
         * Sends the headers of a request without credentials and reads the answer before sending the body, then sends
         * the body and an authenticated request on the same connection.
         */
        static void assertAnsweredBeforeTheBody(LocalCluster cluster, boolean tls, TestSecurityConfig.User user) throws Exception {
            try (RawHttpConnection connection = RawHttpConnection.open(cluster, tls, 10_000)) {
                connection.send(
                    "POST /_search HTTP/1.1\r\n"
                        + "Host: localhost\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Length: 1048576\r\n"
                        + "\r\n"
                );

                final RawHttpResponse rejected = connection.readResponse();
                assertThat(rejected.statusLine(), startsWith("HTTP/1.1 401"));
                assertThat(rejected.header("www-authenticate"), startsWith("Basic"));
                assertThat(rejected.header("connection"), nullValue());

                connection.send(new byte[1048576]);
                connection.send(
                    "GET /_plugins/_security/authinfo HTTP/1.1\r\nHost: localhost\r\n" + RawHttpConnection.authorization(user) + "\r\n"
                );
                assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 200"));
            }
        }

        /**
         * Sends a request without credentials, with {@code Connection: close} and the whole body, before reading anything.
         */
        static void assertClosedAfterTheBody(LocalCluster cluster, boolean tls) throws Exception {
            try (RawHttpConnection connection = RawHttpConnection.open(cluster, tls, 30_000)) {
                connection.send(
                    "POST /_search HTTP/1.1\r\n"
                        + "Host: localhost\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Connection: close\r\n"
                        + "Content-Length: 10485760\r\n"
                        + "\r\n"
                );
                connection.send(new byte[10485760]);

                final RawHttpResponse response = connection.readResponse();
                assertThat(response.statusLine(), startsWith("HTTP/1.1 401"));
                assertThat(response.header("connection"), nullValue());
                assertThat(connection.isClosedByServer(), equalTo(true));
            }
        }

        static String authorization(TestSecurityConfig.User user) {
            final String credentials = user.getName() + ":" + user.getPassword();
            return "Authorization: Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)) + "\r\n";
        }

        void send(String text) throws IOException {
            this.send(text.getBytes(StandardCharsets.US_ASCII));
        }

        void send(byte[] bytes) throws IOException {
            this.output.write(bytes);
            this.output.flush();
        }

        RawHttpResponse readResponse() throws IOException {
            final String statusLine = this.readLine();
            final List<String> headers = new ArrayList<>();
            for (String line = this.readLine(); !line.isEmpty(); line = this.readLine()) {
                headers.add(line);
            }
            final RawHttpResponse response = new RawHttpResponse(statusLine, headers);
            final String contentLength = response.header("content-length");
            if (contentLength != null) {
                this.input.readNBytes(Integer.parseInt(contentLength));
            }
            return response;
        }

        boolean isClosedByServer() throws IOException {
            return this.input.read() == -1;
        }

        private String readLine() throws IOException {
            final ByteArrayOutputStream line = new ByteArrayOutputStream();
            for (int b = this.input.read(); b != '\n'; b = this.input.read()) {
                if (b == -1) {
                    throw new EOFException("The connection was closed before the end of a line");
                }
                if (b != '\r') {
                    line.write(b);
                }
            }
            return line.toString(StandardCharsets.US_ASCII);
        }

        @Override
        public void close() throws IOException {
            this.socket.close();
        }
    }

    record RawHttpResponse(String statusLine, List<String> headers) {

        String header(String name) {
            final String prefix = name.toLowerCase(Locale.ROOT) + ":";
            return this.headers.stream()
                .filter(header -> header.toLowerCase(Locale.ROOT).startsWith(prefix))
                .map(header -> header.substring(prefix.length()).trim())
                .findFirst()
                .orElse(null);
        }
    }
}
