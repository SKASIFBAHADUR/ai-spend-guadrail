package com.spendguard.audit;

import java.util.List;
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
    List<AuditService.Event> latest() {
        return audit.latest();
    }

    @GetMapping("/verify")
    AuditService.VerifyResult verify() {
        return audit.verifyChain();
    }
}