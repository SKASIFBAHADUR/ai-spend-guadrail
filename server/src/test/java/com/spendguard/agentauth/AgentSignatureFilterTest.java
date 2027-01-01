package com.spendguard.agentauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.mock.web.MockFilterChain;
import tools.jackson.databind.ObjectMapper;

@ExtendWith(MockitoExtension.class)
class AgentSignatureFilterTest {
    private static final UUID AGENT_ID =
            UUID.fromString("33333333-3333-3333-3333-333333333333");

    @Mock AgentSignatureVerifier verifier;
    @Mock ObjectMapper mapper;

    private AgentSignatureFilter filter;

    @BeforeEach
    void setUp() {
        filter = new AgentSignatureFilter(verifier, mapper);
        SecurityContextHolder.clearContext();
    }

    @Test
    void malformedPaymentIdempotencyKeyReturns400AfterAuthentication() throws Exception {
        MockHttpServletRequest request = validRequest("POST", "/api/agent/payments");
        request.addHeader("Idempotency-Key", "bad key");
        when(verifier.authenticate(anyString(), anyString(), any(),
                anyString(), anyString(), anyString(), anyString(), anyString(), eq("bad key")))
                .thenReturn(AGENT_ID);
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(400, response.getStatus());
        verify(verifier).authenticate(anyString(), anyString(), any(),
                anyString(), anyString(), anyString(), anyString(), anyString(), eq("bad key"));
    }

    @Test
    void missingPaymentIdempotencyKeyReturns400AfterAuthentication() throws Exception {
        MockHttpServletRequest request = validRequest("POST", "/api/agent/payments");
        when(verifier.authenticate(anyString(), anyString(), any(),
                anyString(), anyString(), anyString(), anyString(), anyString(), eq(null)))
                .thenReturn(AGENT_ID);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(400, response.getStatus());
    }

    @Test
    void duplicateSigningHeaderReturns401WithoutCallingVerifier() throws Exception {
        MockHttpServletRequest request = validRequest("GET", "/api/agent/listings");
        request.addHeader("X-Nonce", "11111111111111111111111111111111");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(401, response.getStatus());
        verify(verifier, never()).authenticate(anyString(), anyString(), any(),
                anyString(), anyString(), anyString(), anyString(), anyString(), any());
    }

    @Test
    void downstreamIllegalArgumentExceptionIsNotConvertedTo401() throws Exception {
        MockHttpServletRequest request = validRequest("GET", "/api/agent/listings");
        when(verifier.authenticate(anyString(), anyString(), any(),
                anyString(), anyString(), anyString(), anyString(), anyString(), eq(null)))
                .thenReturn(AGENT_ID);
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertThrows(IllegalArgumentException.class, () ->
                filter.doFilter(request, response, (req, res) -> {
                    throw new IllegalArgumentException("controller validation failure");
                }));
        assertEquals(200, response.getStatus());
    }

    @Test
    void oversizedBodyReturns413WithoutCallingVerifier() throws Exception {
        MockHttpServletRequest request = validRequest("POST", "/api/agent/payments");
        request.setContent(new byte[16 * 1024 + 1]);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(413, response.getStatus());
        verify(verifier, never()).authenticate(anyString(), anyString(), any(),
                anyString(), anyString(), anyString(), anyString(), anyString(), any());
    }

    private static MockHttpServletRequest validRequest(String method, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setMethod(method);
        request.setRequestURI(path);
        request.addHeader("X-Agent-Id", AGENT_ID.toString());
        request.addHeader("X-Key-Id", "44444444-4444-4444-4444-444444444444");
        request.addHeader("X-Timestamp", "2027-01-01T10:00:00Z");
        request.addHeader("X-Nonce", "000102030405060708090a0b0c0d0e0f");
        request.addHeader("X-Signature", "c2lnbmF0dXJl");
        return request;
    }
}
