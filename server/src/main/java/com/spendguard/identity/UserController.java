
package com.spendguard.identity;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/users")
public class UserController {

    @GetMapping("/me")
    public Map<String, Object> me(
            @AuthenticationPrincipal AppPrincipal principal) {

        return Map.of(
                "id", principal.getUserId(),
                "email", principal.getUsername(),
                "role", principal.getAuthorities().iterator().next().getAuthority()
        );
    }


}
