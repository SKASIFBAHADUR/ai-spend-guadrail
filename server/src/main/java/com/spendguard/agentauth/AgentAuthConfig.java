package com.spendguard.agentauth;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

@Configuration
@EnableScheduling
public class AgentAuthConfig {
    @Bean
    AgentSignatureFilter agentSignatureFilter(AgentSignatureVerifier verifier,
                                              ObjectMapper mapper) {
        return new AgentSignatureFilter(verifier, mapper);
    }
}
