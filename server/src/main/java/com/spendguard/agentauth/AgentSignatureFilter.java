package com.spendguard.agentauth;

import tools.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

public class AgentSignatureFilter extends OncePerRequestFilter {
    private static final int MAX_BODY = 16 * 1024;
    private static final String IDEMPOTENCY_PATTERN = "[A-Za-z0-9_-]{8,64}";
    private final AgentSignatureVerifier verifier;
    private final ObjectMapper mapper;

    public AgentSignatureFilter(AgentSignatureVerifier verifier, ObjectMapper mapper) {
        this.verifier = verifier;
        this.mapper = mapper;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        final byte[] body;
        final UUID agentId;
        final String idempotencyKey;
        try {
            if (request.getContentLengthLong() > MAX_BODY) {
                writeProblem(response, HttpStatus.PAYLOAD_TOO_LARGE, "Request body too large");
                return;
            }
            body = request.getInputStream().readNBytes(MAX_BODY + 1);
            if (body.length > MAX_BODY) {
                writeProblem(response, HttpStatus.PAYLOAD_TOO_LARGE, "Request body too large");
                return;
            }

            String agent = single(request, "X-Agent-Id", true);
            String key = single(request, "X-Key-Id", true);
            String timestamp = single(request, "X-Timestamp", true);
            String nonce = single(request, "X-Nonce", true);
            String signature = single(request, "X-Signature", true);
            idempotencyKey = single(request, "Idempotency-Key", false);
            String pathAndQuery = request.getRequestURI()
                    + (request.getQueryString() == null ? "" : "?" + request.getQueryString());

            agentId = verifier.authenticate(request.getMethod(), pathAndQuery, body,
                    agent, key, timestamp, nonce, signature, idempotencyKey);
        } catch (PayloadTooLargeException e) {
            writeProblem(response, HttpStatus.PAYLOAD_TOO_LARGE, "Request body too large");
            return;
        } catch (InvalidAgentSignatureException | IllegalArgumentException e) {
            SecurityContextHolder.clearContext();
            writeProblem(response, HttpStatus.UNAUTHORIZED, "Agent authentication failed");
            return;
        }

        if ("POST".equalsIgnoreCase(request.getMethod())
                && "/api/agent/payments".equals(request.getRequestURI())
                && (idempotencyKey == null || !idempotencyKey.matches(IDEMPOTENCY_PATTERN))) {
            writeProblem(response, HttpStatus.BAD_REQUEST, "A valid Idempotency-Key is required");
            return;
        }

        var authentication = new UsernamePasswordAuthenticationToken(
                agentId.toString(), null,
                Collections.singletonList(new SimpleGrantedAuthority("ROLE_AGENT")));
        SecurityContextHolder.getContext().setAuthentication(authentication);
        chain.doFilter(new ReplayableRequest(request, body), response);
    }

    private static String single(HttpServletRequest request, String name, boolean required) {
        Enumeration<String> values = request.getHeaders(name);
        if (values == null || !values.hasMoreElements()) {
            if (required) throw new IllegalArgumentException();
            return null;
        }
        String value = values.nextElement();
        if (values.hasMoreElements()) throw new IllegalArgumentException();
        if (required && (value == null || value.isBlank())) throw new IllegalArgumentException();
        return value;
    }

    private void writeProblem(HttpServletResponse response, HttpStatus status, String detail)
            throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        mapper.writeValue(response.getOutputStream(),
                ProblemDetail.forStatusAndDetail(status, detail));
    }
}
