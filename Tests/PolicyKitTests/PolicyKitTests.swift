import Foundation
import Testing
@testable import PolicyKit

private func utcDate(year: Int, month: Int, day: Int, hour: Int, minute: Int = 0) -> Date {
    var components = DateComponents()
    components.year = year
    components.month = month
    components.day = day
    components.hour = hour
    components.minute = minute
    components.timeZone = TimeZone(secondsFromGMT: 0)
    return Calendar(identifier: .gregorian).date(from: components)!
}

@Test func engineAllowsWhenAllRequirementsAreSatisfied() {
    let engine = ZeroTrustPolicyEngine(
        rules: [
            ZeroTrustPolicyRule(
                id: "write-pod",
                actions: ["write"],
                requiredAuthTier: .high,
                requiresManagedDevice: true,
                requiresTrustedNetwork: true,
                requiredScopes: ["solid:write"],
                businessHoursUTC: 9...17
            )
        ]
    )

    let context = AccessContext(
        subjectID: "alice",
        resourceID: "https://pod.example/alice/private",
        action: "write",
        authTier: .high,
        deviceManaged: true,
        networkTrusted: true,
        scopes: ["solid:write", "solid:read"],
        timestamp: utcDate(year: 2026, month: 2, day: 13, hour: 12)
    )

    let decision = engine.evaluate(context)
    #expect(decision.isAllowed)
    #expect(decision.matchedRuleIDs == ["write-pod"])
    #expect(decision.reasons.isEmpty)
}

@Test func engineDeniesAndExplainsMissingControls() {
    let engine = ZeroTrustPolicyEngine(
        rules: [
            ZeroTrustPolicyRule(
                id: "write-pod",
                actions: ["write"],
                requiredAuthTier: .high,
                requiresManagedDevice: true,
                requiresTrustedNetwork: true,
                requiredScopes: ["solid:write"],
                businessHoursUTC: 9...17
            )
        ]
    )

    let context = AccessContext(
        subjectID: "alice",
        resourceID: "https://pod.example/alice/private",
        action: "write",
        authTier: .medium,
        deviceManaged: false,
        networkTrusted: false,
        scopes: ["solid:read"],
        timestamp: utcDate(year: 2026, month: 2, day: 13, hour: 21)
    )

    let decision = engine.evaluate(context)
    #expect(!decision.isAllowed)
    #expect(decision.matchedRuleIDs == ["write-pod"])
    #expect(decision.reasons.contains { $0.contains("auth tier") })
    #expect(decision.reasons.contains { $0.contains("managed device") })
    #expect(decision.reasons.contains { $0.contains("trusted network") })
    #expect(decision.reasons.contains { $0.contains("missing scopes") })
}

@Test func engineDeniesWhenNoRuleMatchesAction() {
    let engine = ZeroTrustPolicyEngine(
        rules: [
            ZeroTrustPolicyRule(
                id: "read-pod",
                actions: ["read"],
                requiredAuthTier: .medium
            )
        ]
    )

    let context = AccessContext(
        subjectID: "alice",
        resourceID: "https://pod.example/alice/private",
        action: "delete",
        authTier: .high,
        deviceManaged: true,
        networkTrusted: true,
        scopes: ["solid:read", "solid:write"],
        timestamp: utcDate(year: 2026, month: 2, day: 13, hour: 12)
    )

    let decision = engine.evaluate(context)
    #expect(!decision.isAllowed)
    #expect(decision.matchedRuleIDs.isEmpty)
    #expect(decision.reasons.first == "No policy rule matched action 'delete'.")
}
