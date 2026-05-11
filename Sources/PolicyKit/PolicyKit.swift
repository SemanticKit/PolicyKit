import Foundation

public enum TrustTier: Int, Comparable, Sendable, Codable {
    case low = 0
    case medium = 1
    case high = 2

    public static func < (lhs: TrustTier, rhs: TrustTier) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

public struct AccessContext: Sendable, Equatable {
    public let subjectID: String
    public let resourceID: String
    public let action: String
    public let authTier: TrustTier
    public let deviceManaged: Bool
    public let networkTrusted: Bool
    public let scopes: Set<String>
    public let timestamp: Date

    public init(
        subjectID: String,
        resourceID: String,
        action: String,
        authTier: TrustTier,
        deviceManaged: Bool,
        networkTrusted: Bool,
        scopes: Set<String>,
        timestamp: Date
    ) {
        self.subjectID = subjectID
        self.resourceID = resourceID
        self.action = action
        self.authTier = authTier
        self.deviceManaged = deviceManaged
        self.networkTrusted = networkTrusted
        self.scopes = scopes
        self.timestamp = timestamp
    }
}

public struct ZeroTrustPolicyRule: Sendable, Equatable {
    public let id: String
    public let actions: Set<String>
    public let requiredAuthTier: TrustTier
    public let requiresManagedDevice: Bool
    public let requiresTrustedNetwork: Bool
    public let requiredScopes: Set<String>
    public let businessHoursUTC: ClosedRange<Int>?

    public init(
        id: String,
        actions: Set<String>,
        requiredAuthTier: TrustTier,
        requiresManagedDevice: Bool = false,
        requiresTrustedNetwork: Bool = false,
        requiredScopes: Set<String> = [],
        businessHoursUTC: ClosedRange<Int>? = nil
    ) {
        self.id = id
        self.actions = actions
        self.requiredAuthTier = requiredAuthTier
        self.requiresManagedDevice = requiresManagedDevice
        self.requiresTrustedNetwork = requiresTrustedNetwork
        self.requiredScopes = requiredScopes
        self.businessHoursUTC = businessHoursUTC
    }
}

public struct PolicyDecision: Sendable, Equatable {
    public enum Outcome: String, Sendable, Equatable {
        case allow
        case deny
    }

    public let outcome: Outcome
    public let matchedRuleIDs: [String]
    public let reasons: [String]

    public var isAllowed: Bool {
        outcome == .allow
    }

    public init(outcome: Outcome, matchedRuleIDs: [String], reasons: [String]) {
        self.outcome = outcome
        self.matchedRuleIDs = matchedRuleIDs
        self.reasons = reasons
    }
}

public struct ZeroTrustPolicyEngine: Sendable {
    private let rules: [ZeroTrustPolicyRule]

    public init(rules: [ZeroTrustPolicyRule]) {
        self.rules = rules
    }

    public func evaluate(_ context: AccessContext) -> PolicyDecision {
        let applicableRules = rules.filter { $0.actions.contains(context.action) }

        guard !applicableRules.isEmpty else {
            return PolicyDecision(
                outcome: .deny,
                matchedRuleIDs: [],
                reasons: ["No policy rule matched action '\(context.action)'."]
            )
        }

        var matchedRuleIDs: [String] = []
        var denyReasons: [String] = []

        for rule in applicableRules {
            matchedRuleIDs.append(rule.id)

            if context.authTier < rule.requiredAuthTier {
                denyReasons.append("Rule \(rule.id): auth tier below required level.")
            }

            if rule.requiresManagedDevice && !context.deviceManaged {
                denyReasons.append("Rule \(rule.id): managed device is required.")
            }

            if rule.requiresTrustedNetwork && !context.networkTrusted {
                denyReasons.append("Rule \(rule.id): trusted network is required.")
            }

            let missingScopes = rule.requiredScopes.subtracting(context.scopes)
            if !missingScopes.isEmpty {
                denyReasons.append(
                    "Rule \(rule.id): missing scopes \(missingScopes.sorted().joined(separator: ", "))."
                )
            }

            if let hours = rule.businessHoursUTC {
                var utcCalendar = Calendar(identifier: .gregorian)
                utcCalendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt
                let hour = utcCalendar.component(.hour, from: context.timestamp)
                if !hours.contains(hour) {
                    denyReasons.append("Rule \(rule.id): request outside allowed UTC business hours.")
                }
            }
        }

        if denyReasons.isEmpty {
            return PolicyDecision(outcome: .allow, matchedRuleIDs: matchedRuleIDs, reasons: [])
        }

        return PolicyDecision(outcome: .deny, matchedRuleIDs: matchedRuleIDs, reasons: denyReasons)
    }
}
