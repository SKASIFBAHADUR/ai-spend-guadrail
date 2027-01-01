package com.spendguard.audit;

import com.spendguard.identity.AppPrincipal;
import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/audit")
public class AuditController {
    private final AuditService audit;

    AuditController(AuditService audit) {
        this.audit = audit;
    }

    @GetMapping
    List<AuditService.Event> latest(@AuthenticationPrincipal AppPrincipal principal) {
        return audit.latest(principal.getOrganizationId());
    }

    @GetMapping("/verify")
    AuditService.VerifyResult verify() {
        // Verification deliberately checks the complete global hash chain.
        return audit.verifyChain();
    }
}