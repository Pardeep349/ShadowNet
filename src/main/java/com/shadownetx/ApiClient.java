package com.shadownetx;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.util.Map;

/** Talks to the server over HTTPS. The server certificate is checked against the pinned fingerprint. */
final class ApiClient {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final String host;
    private final int port;
    private final SSLContext tls;

    ApiClient(String host, int port, String pin) throws Exception {
        this.host = host;
        this.port = port;
        this.tls = TransportSecurity.pinnedClientContext(pin);
    }

    Map<String, Object> request(String method, String endpoint, Object body, String token, int timeoutMs) throws Exception {
        String baseHost = host.contains(":") && !host.startsWith("[") ? "[" + host + "]" : host;
        URL url = new URL("https://" + baseHost + ":" + port + "/api" + endpoint);
        HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
        connection.setSSLSocketFactory(tls.getSocketFactory());
        connection.setHostnameVerifier((ignoredHost, session) -> true); // The pinned SHA-256 certificate authenticates this server.
        connection.setRequestMethod(method);
        connection.setConnectTimeout(6000);
        connection.setReadTimeout(timeoutMs);
        connection.setRequestProperty("Accept", "application/json");
        connection.setRequestProperty("Cache-Control", "no-store");
        if (token != null) connection.setRequestProperty("Authorization", "Bearer " + token);
        if (body != null) {
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            try (OutputStream output = connection.getOutputStream()) { JSON.writeValue(output, body); }
        }
        try {
            int status = connection.getResponseCode();
            if (status == 204) return Map.of();
            InputStream stream = status < 400 ? connection.getInputStream() : connection.getErrorStream();
            if (stream == null) return Map.of();
            try (stream) {
                Map<String, Object> response = JSON.readValue(stream, new TypeReference<>() {});
                if (status >= 400) throw new IOException(String.valueOf(response.getOrDefault("error", "Request failed.")));
                return response;
            }
        } finally { connection.disconnect(); }
    }
}
