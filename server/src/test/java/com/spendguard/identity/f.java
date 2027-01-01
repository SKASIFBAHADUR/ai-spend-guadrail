
package com.spendguard.identity;

import com.spendguard.TestcontainersConfiguration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.WebApplicationContext;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.webAppContextSetup;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
@Transactional
class SecurityTest {

    @Autowired
    WebApplicationContext context;

    @Autowired
    AppUserRepository users;

    @Autowired
    OrganizationRepository orgs;

    @Autowired
    PasswordEncoder encoder;

    MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = webAppContextSetup(context)
                .apply(springSecurity())
                .build();

        Organization org = orgs.save(
                new Organization("Test Organization", 1000));

        users.save(new AppUser(
                org.getId(),
                "a@test.com",
                encoder.encode("password-123"),
                Role.USER
        ));
    }

    @Test
    void goodAndBadPassword() throws Exception {
        mvc.perform(formLogin("/api/login")
                        .user("a@test.com")
                        .password("password-123"))
                .andExpect(status().isOk());

        mvc.perform(formLogin("/api/login")
                        .user("a@test.com")
                        .password("wrong"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void inactiveUserCannotLogin() throws Exception {
        AppUser account = users.findByEmail("a@test.com")
                .orElseThrow();

        account.deactivate();
        users.saveAndFlush(account);

        mvc.perform(formLogin("/api/login")
                        .user("a@test.com")
                        .password("password-123"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void userCannotReachAdminPaths() throws Exception {
        mvc.perform(get("/api/admin/users")
                        .with(user("u").roles("USER")))
                .andExpect(status().isForbidden());
    }

    @Test
    void postWithoutCsrfTokenFails() throws Exception {
        mvc.perform(post("/api/admin/users")
                        .with(user("a").roles("ADMIN")))
                .andExpect(status().isForbidden());
    }
}
