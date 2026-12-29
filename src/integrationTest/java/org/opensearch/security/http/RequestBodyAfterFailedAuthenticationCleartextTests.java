/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.http;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.security.http.RequestBodyAfterFailedAuthenticationTests.RawHttpConnection;
import org.opensearch.test.framework.AuditConfiguration;
import org.opensearch.test.framework.AuditFilters;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.startsWith;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;

public class RequestBodyAfterFailedAuthenticationCleartextTests {

    private static final TestSecurityConfig.User ADMIN_USER = new TestSecurityConfig.User("admin").roles(ALL_ACCESS);
    private static final int CHUNK_SIZE = 64 * 1024;
    private static final String CHUNKED_UPLOAD = "POST /_search HTTP/1.1\r\n"
        + "Host: localhost\r\n"
        + "Content-Type: application/json\r\n"
        + "Transfer-Encoding: chunked\r\n"
        + "\r\n";

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN_USER)
        .anonymousAuth(false)
        .audit(new AuditConfiguration(true).filters(new AuditFilters().enabledRest(true).enabledTransport(false)))
        .nodeSetting("plugins.security.ssl.http.enabled", false)
        .nodeSetting("http.max_content_length", "16mb")
        .build();

    @Test
    public void testRejectedRequestIsAnsweredBeforeItsBody() throws Exception {
        RawHttpConnection.assertAnsweredBeforeTheBody(cluster, false, ADMIN_USER);
    }

    @Test
    public void testRejectedRequestWithConnectionCloseIsClosedAfterItsBody() throws Exception {
        RawHttpConnection.assertClosedAfterTheBody(cluster, false);
    }

    @Test
    public void testRejectedChunkedUploadIsClosedPastTheContentLengthLimit() throws Exception {
        try (RawHttpConnection connection = RawHttpConnection.open(cluster, false, 30_000)) {
            connection.send(CHUNKED_UPLOAD);
            assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 401"));

            final byte[] chunk = RequestBodyAfterFailedAuthenticationCleartextTests.chunk(CHUNK_SIZE);
            boolean writeFailed = false;
            try {
                for (int sent = 0; sent < 32 * 1024 * 1024; sent += CHUNK_SIZE) {
                    connection.send(chunk);
                }
            } catch (IOException e) {
                writeFailed = true;
            }

            assertThat(writeFailed || connection.isClosedByServer(), equalTo(true));
        }
    }

    @Test
    public void testRejectedChunkedUploadUnderTheContentLengthLimitKeepsTheConnection() throws Exception {
        try (RawHttpConnection connection = RawHttpConnection.open(cluster, false, 30_000)) {
            connection.send(CHUNKED_UPLOAD);
            assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 401"));

            final byte[] chunk = RequestBodyAfterFailedAuthenticationCleartextTests.chunk(CHUNK_SIZE);
            for (int sent = 0; sent < 8 * 1024 * 1024; sent += CHUNK_SIZE) {
                connection.send(chunk);
            }
            connection.send("0\r\n\r\n");
            connection.send(
                "GET /_plugins/_security/authinfo HTTP/1.1\r\nHost: localhost\r\n" + RawHttpConnection.authorization(ADMIN_USER) + "\r\n"
            );

            assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 200"));
        }
    }

    @Test
    public void testRequestWithoutCredentialsDeclaringALengthPastTheLimitIsAnsweredByTheTransport() throws Exception {
        try (RawHttpConnection connection = RawHttpConnection.open(cluster, false, 10_000)) {
            connection.send(
                "POST /_search HTTP/1.1\r\n"
                    + "Host: localhost\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Content-Length: 33554432\r\n"
                    + "\r\n"
            );

            assertThat(connection.readResponse().statusLine(), startsWith("HTTP/1.1 413"));
        }
    }

    private static byte[] chunk(int size) {
        final ByteArrayOutputStream chunk = new ByteArrayOutputStream();
        chunk.writeBytes((Integer.toHexString(size) + "\r\n").getBytes(StandardCharsets.US_ASCII));
        chunk.writeBytes(new byte[size]);
        chunk.writeBytes("\r\n".getBytes(StandardCharsets.US_ASCII));
        return chunk.toByteArray();
    }
}
