
package com.spendguard.identity;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class AdminBootstrap {

    @Bean
    CommandLineRunner createAdmin(
            AppUserRepository users,
            OrganizationRepository organizations,
            PasswordEncoder encoder,
            @Value("${app.admin.email}") String email,
            @Value("${app.admin.password}") String password,
            @Value("${app.org.budget-paise}") long budgetPaise) {

        return args -> {
            if (email.isBlank() || password.isBlank()) {
                return;
            }

            if (users.findByEmail(email).isPresent()) {
                return;
            }

            Organization organization = organizations.save(
                    new Organization("Default Organization", budgetPaise));

            users.save(new AppUser(
                    organization.getId(),
                    email,
                    encoder.encode(password),
                    Role.ADMIN
            ));
        };
    }
}
