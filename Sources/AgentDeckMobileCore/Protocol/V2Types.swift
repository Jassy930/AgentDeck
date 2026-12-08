import Foundation

// MARK: - AnyCodable (type-erased JSON value)

/// Type-erased JSON value carrier. Used inside `AgentItem` payload slots
/// (e.g. `toolCall.args`, `meta.vendorExtensions`) where the wire shape is
/// schema-less by design.
public struct AnyCodable: Codable, @unchecked Sendable {
    public let value: Any

    public init(_ value: Any) { self.value = value }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self.value = NSNull()
        } else if let v = try? c.decode(Bool.self) {
            self.value = v
        } else if let v = try? c.decode(Int64.self) {
            self.value = v
        } else if let v = try? c.decode(Double.self) {
            self.value = v
        } else if let v = try? c.decode(String.self) {
            self.value = v
        } else if let v = try? c.decode([AnyCodable].self) {
            self.value = v.map(\.value)
        } else if let v = try? c.decode([String: AnyCodable].self) {
            self.value = v.mapValues(\.value)
        } else {
            self.value = NSNull()
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch value {
        case is NSNull: try c.encodeNil()
        case let v as Bool: try c.encode(v)
        case let v as Int: try c.encode(v)
        case let v as Int64: try c.encode(v)
        case let v as Double: try c.encode(v)
        case let v as String: try c.encode(v)
        case let v as [Any]: try c.encode(v.map(AnyCodable.init))
        case let v as [String: Any]: try c.encode(v.mapValues(AnyCodable.init))
        default: try c.encodeNil()
        }
    }
}

// MARK: - AgentKind

public enum AgentKind: String, Codable, Hashable, Sendable {
    case codex
    case claudeCode = "claude_code"
}

// MARK: - CapabilityId

public enum CapabilityId: String, Codable, Hashable, Sendable {
    // Shared
    case streamingMessages
    case streamingReasoning
    case shell
    case diff
    case approval
    case mcp
    case tokenCounters
    case authStatus
    case reasoningEffort
    case imageInput
    case worktree

    // Codex-only
    case codexSandboxMode
    case codexApprovalPersistence
    case codexSkills
    case codexCustomPrompts

    // Claude-Code-only
    case claudeCodePermissionMode
    case claudeCodeHooks
    case claudeCodeOutputStyle
    case claudeCodeSlashCommands
    case claudeCodePlanMode
    case claudeCodeBackgroundAgents
    case claudeCodePluginDir
    case claudeCodeForkSession
}

// MARK: - Vendor enums (Codex)

public enum CodexSandboxMode: String, Codable, Hashable, Sendable {
    case readOnly = "read-only"
    case workspaceWrite = "workspace-write"
    case fullAccess = "full-access"
}

public enum CodexReasoningEffort: String, Codable, Hashable, Sendable {
    case minimal, low, medium, high
}

public enum CodexApprovalPolicy: String, Codable, Hashable, Sendable {
    case onRequest = "on-request"
    case never
    case always
}

public struct CodexCapabilities: Codable, Sendable {
    public let sandboxModes: [CodexSandboxMode]
    public let persistenceSupported: Bool
    public let reasoningEffortLevels: [CodexReasoningEffort]

    public init(
        sandboxModes: [CodexSandboxMode],
        persistenceSupported: Bool,
        reasoningEffortLevels: [CodexReasoningEffort]
    ) {
        self.sandboxModes = sandboxModes
        self.persistenceSupported = persistenceSupported
        self.reasoningEffortLevels = reasoningEffortLevels
    }
}

public struct McpOverride: Codable, Sendable {
    public let name: String
    public let enabled: Bool

    public init(name: String, enabled: Bool) {
        self.name = name
        self.enabled = enabled
    }
}

public struct CodexSessionOptions: Codable, Sendable {
    public let approvalPolicy: CodexApprovalPolicy
    public let sandbox: CodexSandboxMode
    public let persistApproval: Bool
    public let reasoningEffort: CodexReasoningEffort
    public let mcpOverrides: [McpOverride]

    public init(
        approvalPolicy: CodexApprovalPolicy,
        sandbox: CodexSandboxMode,
        persistApproval: Bool,
        reasoningEffort: CodexReasoningEffort,
        mcpOverrides: [McpOverride] = []
    ) {
        self.approvalPolicy = approvalPolicy
        self.sandbox = sandbox
        self.persistApproval = persistApproval
        self.reasoningEffort = reasoningEffort
        self.mcpOverrides = mcpOverrides
    }
}

// MARK: - Vendor enums (Claude Code)

public enum ClaudeCodePermissionMode: String, Codable, Hashable, Sendable {
    case `default`
    case acceptEdits
    case plan
    case auto
    case dontAsk
    case bypassPermissions
}

public struct ClaudeCodeCapabilities: Codable, Sendable {
    public let permissionModes: [ClaudeCodePermissionMode]
    public let outputStyles: [String]
    public let hooksSupported: [String]
    public let cliVersion: String

    public init(
        permissionModes: [ClaudeCodePermissionMode],
        outputStyles: [String],
        hooksSupported: [String],
        cliVersion: String
    ) {
        self.permissionModes = permissionModes
        self.outputStyles = outputStyles
        self.hooksSupported = hooksSupported
        self.cliVersion = cliVersion
    }
}

public struct ClaudeCodeHookConfig: Codable, Sendable {
    public let matcher: String
    public let command: String
    public let timeoutMs: UInt32?

    public init(matcher: String, command: String, timeoutMs: UInt32? = nil) {
        self.matcher = matcher
        self.command = command
        self.timeoutMs = timeoutMs
    }
}

public struct ClaudeCodeSessionOptions: Codable, Sendable {
    public let permissionMode: ClaudeCodePermissionMode
    public let model: String?
    public let effort: String?
    public let hooks: [ClaudeCodeHookConfig]
    public let outputStyle: String?
    public let allowedTools: [String]?
    public let disallowedTools: [String]?
    public let mcpConfigPath: String?
    public let pluginDirs: [String]
    public let worktree: String?
    public let sessionName: String?
    public let sessionId: String?

    public init(
        permissionMode: ClaudeCodePermissionMode,
        model: String? = nil,
        effort: String? = nil,
        hooks: [ClaudeCodeHookConfig] = [],
        outputStyle: String? = nil,
        allowedTools: [String]? = nil,
        disallowedTools: [String]? = nil,
        mcpConfigPath: String? = nil,
        pluginDirs: [String] = [],
        worktree: String? = nil,
        sessionName: String? = nil,
        sessionId: String? = nil
    ) {
        self.permissionMode = permissionMode
        self.model = model
        self.effort = effort
        self.hooks = hooks
        self.outputStyle = outputStyle
        self.allowedTools = allowedTools
        self.disallowedTools = disallowedTools
        self.mcpConfigPath = mcpConfigPath
        self.pluginDirs = pluginDirs
        self.worktree = worktree
        self.sessionName = sessionName
        self.sessionId = sessionId
    }
}

// MARK: - SessionCapabilities + VendorCapabilities

public struct SessionCapabilities: Codable, Sendable {
    public let agentKind: AgentKind
    public let agentVersion: String
    public let features: Set<CapabilityId>
    public let vendor: VendorCapabilities

    public init(
        agentKind: AgentKind,
        agentVersion: String,
        features: Set<CapabilityId>,
        vendor: VendorCapabilities
    ) {
        self.agentKind = agentKind
        self.agentVersion = agentVersion
        self.features = features
        self.vendor = vendor
    }
}

/// `#[serde(tag = "agentKind")]` — internally tagged union by agentKind.
public enum VendorCapabilities: Codable, Sendable {
    case codex(CodexCapabilities)
    case claudeCode(ClaudeCodeCapabilities)

    private enum Discriminator: String, CodingKey { case agentKind }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Discriminator.self)
        let kind = try c.decode(AgentKind.self, forKey: .agentKind)
        switch kind {
        case .codex:
            let caps = try CodexCapabilities(from: decoder)
            self = .codex(caps)
        case .claudeCode:
            let caps = try ClaudeCodeCapabilities(from: decoder)
            self = .claudeCode(caps)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Discriminator.self)
        switch self {
        case .codex(let caps):
            try c.encode(AgentKind.codex, forKey: .agentKind)
            try caps.encode(to: encoder)
        case .claudeCode(let caps):
            try c.encode(AgentKind.claudeCode, forKey: .agentKind)
            try caps.encode(to: encoder)
        }
    }
}

// MARK: - AgentItem + helpers

public enum ShellStatus: String, Codable, Sendable {
    case running, completed, failed, canceled
}

public enum DiffStatus: String, Codable, Sendable {
    case added, modified, deleted, renamed
}

public enum PlanStepStatus: String, Codable, Sendable {
    case pending, inProgress, done, failed
}

public struct DiffFile: Codable, Sendable {
    public let path: String
    public let status: DiffStatus
    public let patch: String?

    public init(path: String, status: DiffStatus, patch: String? = nil) {
        self.path = path
        self.status = status
        self.patch = patch
    }
}

public struct PlanStep: Codable, Sendable {
    public let title: String
    public let status: PlanStepStatus
    public let detail: String?

    public init(title: String, status: PlanStepStatus, detail: String? = nil) {
        self.title = title
        self.status = status
        self.detail = detail
    }
}

public struct AgentItemMeta: Codable, Sendable {
    public var vendorExtensions: [String: AnyCodable]

    public init(vendorExtensions: [String: AnyCodable] = [:]) {
        self.vendorExtensions = vendorExtensions
    }
}

/// 外部投递的用户轮的来源（v11）；只是终端宿主声称的来源，不是认证。
public struct MessageOrigin: Codable, Sendable, Equatable {
    /// `agent` / `notice` / `external`
    public var kind: String
    public var address: String?
    public var name: String?

    public init(kind: String, address: String? = nil, name: String? = nil) {
        self.kind = kind
        self.address = address
        self.name = name
    }
}

/// `#[serde(tag = "kind", rename_all = "camelCase")]` AgentItem with custom Codable.
public enum AgentItem: Sendable {
    case userMessage(text: String, origin: MessageOrigin? = nil, meta: AgentItemMeta)
    case assistantMessage(text: String, meta: AgentItemMeta)
    case reasoning(text: String, meta: AgentItemMeta)
    case shell(command: String, status: ShellStatus, exitCode: Int?, durationMs: UInt64?, meta: AgentItemMeta)
    case diff(files: [DiffFile], meta: AgentItemMeta)
    case plan(steps: [PlanStep], meta: AgentItemMeta)
    case imageReference(savedPath: String?, originalPath: String?, meta: AgentItemMeta)
    case toolCall(name: String, args: AnyCodable, result: AnyCodable?, meta: AgentItemMeta)
    case raw(rawKind: String, rawPayload: String, meta: AgentItemMeta)

    public var kindLabel: String {
        switch self {
        case .userMessage: "userMessage"
        case .assistantMessage: "assistantMessage"
        case .reasoning: "reasoning"
        case .shell: "shell"
        case .diff: "diff"
        case .plan: "plan"
        case .imageReference: "imageReference"
        case .toolCall: "toolCall"
        case .raw: "raw"
        }
    }
}

extension AgentItem: Codable {
    private enum CodingKeys: String, CodingKey {
        case kind, text, command, status, exitCode, durationMs
        case files, steps, savedPath, originalPath
        case name, args, result, rawKind, rawPayload, meta, origin
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        let meta = try c.decodeIfPresent(AgentItemMeta.self, forKey: .meta) ?? AgentItemMeta()
        switch kind {
        case "userMessage":
            let text = try c.decode(String.self, forKey: .text)
            let origin = try c.decodeIfPresent(MessageOrigin.self, forKey: .origin)
            self = .userMessage(text: text, origin: origin, meta: meta)
        case "assistantMessage":
            let text = try c.decode(String.self, forKey: .text)
            self = .assistantMessage(text: text, meta: meta)
        case "reasoning":
            let text = try c.decode(String.self, forKey: .text)
            self = .reasoning(text: text, meta: meta)
        case "shell":
            let cmd = try c.decode(String.self, forKey: .command)
            let st = try c.decode(ShellStatus.self, forKey: .status)
            let exit = try c.decodeIfPresent(Int.self, forKey: .exitCode)
            let dur = try c.decodeIfPresent(UInt64.self, forKey: .durationMs)
            self = .shell(command: cmd, status: st, exitCode: exit, durationMs: dur, meta: meta)
        case "diff":
            let files = try c.decode([DiffFile].self, forKey: .files)
            self = .diff(files: files, meta: meta)
        case "plan":
            let steps = try c.decode([PlanStep].self, forKey: .steps)
            self = .plan(steps: steps, meta: meta)
        case "imageReference":
            let saved = try c.decodeIfPresent(String.self, forKey: .savedPath)
            let orig = try c.decodeIfPresent(String.self, forKey: .originalPath)
            self = .imageReference(savedPath: saved, originalPath: orig, meta: meta)
        case "toolCall":
            let name = try c.decode(String.self, forKey: .name)
            let args = try c.decode(AnyCodable.self, forKey: .args)
            let result = try c.decodeIfPresent(AnyCodable.self, forKey: .result)
            self = .toolCall(name: name, args: args, result: result, meta: meta)
        case "raw":
            let rk = try c.decode(String.self, forKey: .rawKind)
            let rp = try c.decode(String.self, forKey: .rawPayload)
            self = .raw(rawKind: rk, rawPayload: rp, meta: meta)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .kind, in: c, debugDescription: "unknown AgentItem kind: \(kind)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(kindLabel, forKey: .kind)
        switch self {
        case .userMessage(let text, let origin, let meta):
            try c.encode(text, forKey: .text)
            try c.encodeIfPresent(origin, forKey: .origin)
            try c.encode(meta, forKey: .meta)
        case .assistantMessage(let text, let meta),
             .reasoning(let text, let meta):
            try c.encode(text, forKey: .text)
            try c.encode(meta, forKey: .meta)
        case .shell(let command, let status, let exit, let dur, let meta):
            try c.encode(command, forKey: .command)
            try c.encode(status, forKey: .status)
            try c.encodeIfPresent(exit, forKey: .exitCode)
            try c.encodeIfPresent(dur, forKey: .durationMs)
            try c.encode(meta, forKey: .meta)
        case .diff(let files, let meta):
            try c.encode(files, forKey: .files)
            try c.encode(meta, forKey: .meta)
        case .plan(let steps, let meta):
            try c.encode(steps, forKey: .steps)
            try c.encode(meta, forKey: .meta)
        case .imageReference(let s, let o, let meta):
            try c.encodeIfPresent(s, forKey: .savedPath)
            try c.encodeIfPresent(o, forKey: .originalPath)
            try c.encode(meta, forKey: .meta)
        case .toolCall(let name, let args, let result, let meta):
            try c.encode(name, forKey: .name)
            try c.encode(args, forKey: .args)
            try c.encodeIfPresent(result, forKey: .result)
            try c.encode(meta, forKey: .meta)
        case .raw(let rk, let rp, let meta):
            try c.encode(rk, forKey: .rawKind)
            try c.encode(rp, forKey: .rawPayload)
            try c.encode(meta, forKey: .meta)
        }
    }
}

// MARK: - TurnSummary / ProtocolError

/// Mirrors Rust's transparent `TurnId` newtype while keeping Swift's existing
/// string-based ID ergonomics.
public typealias TurnId = String

public enum TurnOutcome: String, Codable, Hashable, Sendable {
    case succeeded
    case failed
    case canceled
}

public enum TurnNextState: String, Codable, Hashable, Sendable {
    case ready
    case closing
}

public enum SessionOutcome: String, Codable, Hashable, Sendable {
    case closed
    case failed
}

public struct TurnSummary: Codable, Sendable {
    public let totalInputTokens: UInt64?
    public let totalOutputTokens: UInt64?
    public let elapsedMs: UInt64

    public init(totalInputTokens: UInt64? = nil, totalOutputTokens: UInt64? = nil, elapsedMs: UInt64) {
        self.totalInputTokens = totalInputTokens
        self.totalOutputTokens = totalOutputTokens
        self.elapsedMs = elapsedMs
    }
}

public struct ProtocolError: Codable, Sendable {
    public let code: String
    public let message: String
    public let diagnosticRef: String?

    public init(code: String, message: String, diagnosticRef: String? = nil) {
        self.code = code
        self.message = message
        self.diagnosticRef = diagnosticRef
    }
}

// MARK: - ActionKind / ActionRequest / ActionDecision

public enum ActionKind: String, Codable, Sendable {
    case executeCommand, editFiles, grantExtraPermission, approvePlan, answerQuestions
}

/// One multiple-choice question the agent asks the user; v8.
public struct UserQuestion: Codable, Sendable, Equatable {
    public let question: String
    public let header: String?
    public let options: [UserQuestionOption]
    public let multiSelect: Bool

    private enum CodingKeys: String, CodingKey {
        case question, header, options, multiSelect
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        question = try c.decode(String.self, forKey: .question)
        header = try c.decodeIfPresent(String.self, forKey: .header)
        options = try c.decode([UserQuestionOption].self, forKey: .options)
        multiSelect = try c.decodeIfPresent(Bool.self, forKey: .multiSelect) ?? false
    }
}

public struct UserQuestionOption: Codable, Sendable, Equatable {
    public let label: String
    public let description: String?
}

/// `#[serde(tag = "agentKind")]` ActionRequestVendor.
public enum ActionRequestVendor: Codable, Sendable {
    case codex(approvalPolicyAtDecision: CodexApprovalPolicy, sandboxAtDecision: CodexSandboxMode, canPersist: Bool)
    case claudeCode(permissionModeAtDecision: ClaudeCodePermissionMode, toolName: String, canPersist: Bool)

    private enum CodingKeys: String, CodingKey {
        case agentKind, approvalPolicyAtDecision, sandboxAtDecision, canPersist
        case permissionModeAtDecision, toolName
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(AgentKind.self, forKey: .agentKind)
        switch kind {
        case .codex:
            let policy = try c.decode(CodexApprovalPolicy.self, forKey: .approvalPolicyAtDecision)
            let sandbox = try c.decode(CodexSandboxMode.self, forKey: .sandboxAtDecision)
            let canPersist = try c.decode(Bool.self, forKey: .canPersist)
            self = .codex(approvalPolicyAtDecision: policy, sandboxAtDecision: sandbox, canPersist: canPersist)
        case .claudeCode:
            let mode = try c.decode(ClaudeCodePermissionMode.self, forKey: .permissionModeAtDecision)
            let tool = try c.decode(String.self, forKey: .toolName)
            let canPersist = try c.decodeIfPresent(Bool.self, forKey: .canPersist) ?? false
            self = .claudeCode(permissionModeAtDecision: mode, toolName: tool, canPersist: canPersist)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .codex(let p, let s, let cp):
            try c.encode(AgentKind.codex, forKey: .agentKind)
            try c.encode(p, forKey: .approvalPolicyAtDecision)
            try c.encode(s, forKey: .sandboxAtDecision)
            try c.encode(cp, forKey: .canPersist)
        case .claudeCode(let m, let t, let cp):
            try c.encode(AgentKind.claudeCode, forKey: .agentKind)
            try c.encode(m, forKey: .permissionModeAtDecision)
            try c.encode(t, forKey: .toolName)
            try c.encode(cp, forKey: .canPersist)
        }
    }
}

public struct ActionRequest: Codable, Sendable {
    public let requestId: String
    public let kind: ActionKind
    public let summary: String
    /// Full content to review (command, patch, plan markdown); v8.
    public let detail: String?
    /// Present for `answerQuestions`; v8.
    public let questions: [UserQuestion]?
    public let vendor: ActionRequestVendor

    public init(
        requestId: String, kind: ActionKind, summary: String, detail: String? = nil,
        questions: [UserQuestion]? = nil, vendor: ActionRequestVendor
    ) {
        self.requestId = requestId
        self.kind = kind
        self.summary = summary
        self.detail = detail
        self.questions = questions
        self.vendor = vendor
    }
}

public enum ActionDecisionKind: String, Codable, Sendable {
    case approve, deny
}

public struct ActionDecision: Codable, Sendable {
    public let requestId: String
    public let decision: ActionDecisionKind
    public let persist: Bool
    /// Feedback for the agent on deny; v8.
    public let message: String?
    /// Question text → answer for `answerQuestions`; v8.
    public let answers: [String: String]?

    public init(
        requestId: String, decision: ActionDecisionKind, persist: Bool = false, message: String? = nil,
        answers: [String: String]? = nil
    ) {
        self.requestId = requestId
        self.decision = decision
        self.persist = persist
        self.message = message
        self.answers = answers
    }
}

// MARK: - VendorControl / VendorPanel

/// Codex vendor control — `tag = "kind", content = "payload"`.
public enum CodexVendorControl: Codable, Sendable {
    case updateSandbox(CodexSandboxMode)
    case updateApprovalPolicy(CodexApprovalPolicy)
    case updateReasoningEffort(CodexReasoningEffort)

    private enum CodingKeys: String, CodingKey { case kind, payload }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        switch kind {
        case "updateSandbox":
            self = .updateSandbox(try c.decode(CodexSandboxMode.self, forKey: .payload))
        case "updateApprovalPolicy":
            self = .updateApprovalPolicy(try c.decode(CodexApprovalPolicy.self, forKey: .payload))
        case "updateReasoningEffort":
            self = .updateReasoningEffort(try c.decode(CodexReasoningEffort.self, forKey: .payload))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .kind, in: c, debugDescription: "unknown CodexVendorControl kind: \(kind)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .updateSandbox(let v):
            try c.encode("updateSandbox", forKey: .kind)
            try c.encode(v, forKey: .payload)
        case .updateApprovalPolicy(let v):
            try c.encode("updateApprovalPolicy", forKey: .kind)
            try c.encode(v, forKey: .payload)
        case .updateReasoningEffort(let v):
            try c.encode("updateReasoningEffort", forKey: .kind)
            try c.encode(v, forKey: .payload)
        }
    }
}

/// Claude Code vendor control — `tag = "kind", content = "payload"`.
public enum ClaudeCodeVendorControl: Codable, Sendable {
    case updatePermissionMode(ClaudeCodePermissionMode)
    case updateOutputStyle(name: String?)
    case addHook(ClaudeCodeHookConfig)
    case removeHook(matcher: String)

    private enum CodingKeys: String, CodingKey { case kind, payload }

    private struct UpdateOutputStylePayload: Codable { let name: String? }
    private struct RemoveHookPayload: Codable { let matcher: String }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        switch kind {
        case "updatePermissionMode":
            self = .updatePermissionMode(try c.decode(ClaudeCodePermissionMode.self, forKey: .payload))
        case "updateOutputStyle":
            let p = try c.decode(UpdateOutputStylePayload.self, forKey: .payload)
            self = .updateOutputStyle(name: p.name)
        case "addHook":
            self = .addHook(try c.decode(ClaudeCodeHookConfig.self, forKey: .payload))
        case "removeHook":
            let p = try c.decode(RemoveHookPayload.self, forKey: .payload)
            self = .removeHook(matcher: p.matcher)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .kind, in: c, debugDescription: "unknown ClaudeCodeVendorControl kind: \(kind)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .updatePermissionMode(let v):
            try c.encode("updatePermissionMode", forKey: .kind)
            try c.encode(v, forKey: .payload)
        case .updateOutputStyle(let name):
            try c.encode("updateOutputStyle", forKey: .kind)
            try c.encode(UpdateOutputStylePayload(name: name), forKey: .payload)
        case .addHook(let cfg):
            try c.encode("addHook", forKey: .kind)
            try c.encode(cfg, forKey: .payload)
        case .removeHook(let m):
            try c.encode("removeHook", forKey: .kind)
            try c.encode(RemoveHookPayload(matcher: m), forKey: .payload)
        }
    }
}

/// `#[serde(tag = "agentKind", content = "control")]` — adjacently tagged.
public enum VendorControlPayload: Codable, Sendable {
    case codex(CodexVendorControl)
    case claudeCode(ClaudeCodeVendorControl)

    private enum CodingKeys: String, CodingKey { case agentKind, control }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(AgentKind.self, forKey: .agentKind)
        switch kind {
        case .codex:
            self = .codex(try c.decode(CodexVendorControl.self, forKey: .control))
        case .claudeCode:
            self = .claudeCode(try c.decode(ClaudeCodeVendorControl.self, forKey: .control))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .codex(let v):
            try c.encode(AgentKind.codex, forKey: .agentKind)
            try c.encode(v, forKey: .control)
        case .claudeCode(let v):
            try c.encode(AgentKind.claudeCode, forKey: .agentKind)
            try c.encode(v, forKey: .control)
        }
    }
}

/// Codex panel event — placeholder only in v0.2.
public enum CodexVendorPanelEvent: Codable, Sendable {
    case placeholder

    private enum CodingKeys: String, CodingKey { case kind }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        _ = try c.decode(String.self, forKey: .kind)
        self = .placeholder
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode("placeholder", forKey: .kind)
    }
}

public enum ClaudeCodeVendorPanelEvent: Codable, Sendable {
    case permissionModeChanged(mode: ClaudeCodePermissionMode)
    case hookFired(matcher: String, toolUseId: String?, elapsedMs: UInt64?)
    case systemStatus(
        subtype: String,
        status: String?,
        message: String?,
        attempt: UInt64?,
        error: String?,
        errorStatus: UInt64?,
        maxRetries: UInt64?,
        retryDelayMs: Double?
    )

    private enum CodingKeys: String, CodingKey {
        case kind, mode, matcher, toolUseId, elapsedMs, subtype, status, message, attempt
        case error, errorStatus, maxRetries, retryDelayMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        switch kind {
        case "permissionModeChanged":
            self = .permissionModeChanged(mode: try c.decode(ClaudeCodePermissionMode.self, forKey: .mode))
        case "hookFired":
            let m = try c.decode(String.self, forKey: .matcher)
            let t = try c.decodeIfPresent(String.self, forKey: .toolUseId)
            let e = try c.decodeIfPresent(UInt64.self, forKey: .elapsedMs)
            self = .hookFired(matcher: m, toolUseId: t, elapsedMs: e)
        case "systemStatus":
            let subtype = try c.decode(String.self, forKey: .subtype)
            let status = try c.decodeIfPresent(String.self, forKey: .status)
            let message = try c.decodeIfPresent(String.self, forKey: .message)
            let attempt = try c.decodeIfPresent(UInt64.self, forKey: .attempt)
            let error = try c.decodeIfPresent(String.self, forKey: .error)
            let errorStatus = try c.decodeIfPresent(UInt64.self, forKey: .errorStatus)
            let maxRetries = try c.decodeIfPresent(UInt64.self, forKey: .maxRetries)
            let retryDelayMs = try c.decodeIfPresent(Double.self, forKey: .retryDelayMs)
            self = .systemStatus(
                subtype: subtype,
                status: status,
                message: message,
                attempt: attempt,
                error: error,
                errorStatus: errorStatus,
                maxRetries: maxRetries,
                retryDelayMs: retryDelayMs
            )
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .kind, in: c, debugDescription: "unknown ClaudeCodeVendorPanelEvent kind: \(kind)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .permissionModeChanged(let mode):
            try c.encode("permissionModeChanged", forKey: .kind)
            try c.encode(mode, forKey: .mode)
        case .hookFired(let m, let t, let e):
            try c.encode("hookFired", forKey: .kind)
            try c.encode(m, forKey: .matcher)
            try c.encodeIfPresent(t, forKey: .toolUseId)
            try c.encodeIfPresent(e, forKey: .elapsedMs)
        case .systemStatus(
            let subtype,
            let status,
            let message,
            let attempt,
            let error,
            let errorStatus,
            let maxRetries,
            let retryDelayMs
        ):
            try c.encode("systemStatus", forKey: .kind)
            try c.encode(subtype, forKey: .subtype)
            try c.encodeIfPresent(status, forKey: .status)
            try c.encodeIfPresent(message, forKey: .message)
            try c.encodeIfPresent(attempt, forKey: .attempt)
            try c.encodeIfPresent(error, forKey: .error)
            try c.encodeIfPresent(errorStatus, forKey: .errorStatus)
            try c.encodeIfPresent(maxRetries, forKey: .maxRetries)
            try c.encodeIfPresent(retryDelayMs, forKey: .retryDelayMs)
        }
    }
}

/// `#[serde(tag = "agentKind", content = "event")]`
public enum VendorPanelPayload: Codable, Sendable {
    case codex(CodexVendorPanelEvent)
    case claudeCode(ClaudeCodeVendorPanelEvent)

    private enum CodingKeys: String, CodingKey { case agentKind, event }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(AgentKind.self, forKey: .agentKind)
        switch kind {
        case .codex:
            self = .codex(try c.decode(CodexVendorPanelEvent.self, forKey: .event))
        case .claudeCode:
            self = .claudeCode(try c.decode(ClaudeCodeVendorPanelEvent.self, forKey: .event))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .codex(let v):
            try c.encode(AgentKind.codex, forKey: .agentKind)
            try c.encode(v, forKey: .event)
        case .claudeCode(let v):
            try c.encode(AgentKind.claudeCode, forKey: .agentKind)
            try c.encode(v, forKey: .event)
        }
    }
}

// MARK: - SessionStart / VendorSessionOptions / RuntimeOptions

public struct InitialTurn: Codable, Sendable {
    public let turnId: TurnId
    public let prompt: String

    public init(turnId: TurnId, prompt: String) {
        self.turnId = turnId
        self.prompt = prompt
    }
}

public struct RuntimeOptions: Codable, Sendable {
    public let idleTimeoutSecs: UInt32
    public let logVerbosity: String?

    public init(idleTimeoutSecs: UInt32 = 0, logVerbosity: String? = nil) {
        self.idleTimeoutSecs = idleTimeoutSecs
        self.logVerbosity = logVerbosity
    }
}

/// `#[serde(tag = "agentKind")]` — internally tagged.
public enum VendorSessionOptions: Codable, Sendable {
    case codex(CodexSessionOptions)
    case claudeCode(ClaudeCodeSessionOptions)

    private enum Discriminator: String, CodingKey { case agentKind }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Discriminator.self)
        let kind = try c.decode(AgentKind.self, forKey: .agentKind)
        switch kind {
        case .codex:
            self = .codex(try CodexSessionOptions(from: decoder))
        case .claudeCode:
            self = .claudeCode(try ClaudeCodeSessionOptions(from: decoder))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Discriminator.self)
        switch self {
        case .codex(let opts):
            try c.encode(AgentKind.codex, forKey: .agentKind)
            try opts.encode(to: encoder)
        case .claudeCode(let opts):
            try c.encode(AgentKind.claudeCode, forKey: .agentKind)
            try opts.encode(to: encoder)
        }
    }
}

public struct SessionStart: Codable, Sendable {
    public let sessionId: String
    public let agentKind: AgentKind
    public let cwd: String
    public let resumeThreadId: String?
    public let initialTurn: InitialTurn?
    public let vendorOptions: VendorSessionOptions
    public let runtimeOptions: RuntimeOptions

    private enum CodingKeys: String, CodingKey {
        case sessionId
        case agentKind
        case cwd
        case resumeThreadId
        case initialTurn
        case vendorOptions
        case runtimeOptions
    }

    public init(
        sessionId: String,
        agentKind: AgentKind,
        cwd: String,
        resumeThreadId: String? = nil,
        initialTurn: InitialTurn? = nil,
        vendorOptions: VendorSessionOptions,
        runtimeOptions: RuntimeOptions = RuntimeOptions()
    ) {
        self.sessionId = sessionId
        self.agentKind = agentKind
        self.cwd = cwd
        self.resumeThreadId = resumeThreadId
        self.initialTurn = initialTurn
        self.vendorOptions = vendorOptions
        self.runtimeOptions = runtimeOptions
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.sessionId = try container.decode(String.self, forKey: .sessionId)
        self.agentKind = try container.decode(AgentKind.self, forKey: .agentKind)
        self.cwd = try container.decode(String.self, forKey: .cwd)
        self.resumeThreadId = try container.decodeIfPresent(String.self, forKey: .resumeThreadId)
        self.initialTurn = try container.decodeIfPresent(InitialTurn.self, forKey: .initialTurn)
        self.vendorOptions = try container.decode(VendorSessionOptions.self, forKey: .vendorOptions)
        self.runtimeOptions = try container.decodeIfPresent(
            RuntimeOptions.self,
            forKey: .runtimeOptions
        ) ?? RuntimeOptions()
    }
}

// MARK: - History

public struct HistoryListItem: Codable, Sendable {
    public let threadId: String
    public let agentKind: AgentKind
    public let title: String?
    public let cwd: String
    public let lastActiveMs: UInt64
    public let archived: Bool

    public init(
        threadId: String,
        agentKind: AgentKind,
        title: String?,
        cwd: String,
        lastActiveMs: UInt64,
        archived: Bool
    ) {
        self.threadId = threadId
        self.agentKind = agentKind
        self.title = title
        self.cwd = cwd
        self.lastActiveMs = lastActiveMs
        self.archived = archived
    }
}

public struct HistoryTurn: Codable, Sendable {
    public let items: [AgentItem]

    public init(items: [AgentItem]) {
        self.items = items
    }
}

public struct HistoryReadResponse: Codable, Sendable {
    public let threadId: String
    public let agentKind: AgentKind
    public let turns: [HistoryTurn]

    public init(threadId: String, agentKind: AgentKind, turns: [HistoryTurn]) {
        self.threadId = threadId
        self.agentKind = agentKind
        self.turns = turns
    }
}

/// `#[serde(tag = "op", rename_all = "camelCase")]`
public enum HistoryRequest: Codable, Sendable {
    case list(agentKind: AgentKind?, cwdFilter: String?, limit: UInt?, requestId: String? = nil)
    case read(threadId: String, agentKind: AgentKind, requestId: String? = nil)
    case archive(threadId: String, agentKind: AgentKind, requestId: String? = nil)
    case unarchive(threadId: String, agentKind: AgentKind, requestId: String? = nil)
    case rename(threadId: String, agentKind: AgentKind, title: String, requestId: String? = nil)

    private enum CodingKeys: String, CodingKey {
        case op, agentKind, cwdFilter, limit, threadId, title, requestId
    }

    public var requestId: String? {
        switch self {
        case .list(_, _, _, let requestId),
             .read(_, _, let requestId),
             .archive(_, _, let requestId),
             .unarchive(_, _, let requestId),
             .rename(_, _, _, let requestId):
            requestId
        }
    }

    public func withRequestId(_ requestId: String?) -> HistoryRequest {
        switch self {
        case .list(let kind, let cwd, let limit, _):
            .list(agentKind: kind, cwdFilter: cwd, limit: limit, requestId: requestId)
        case .read(let threadId, let kind, _):
            .read(threadId: threadId, agentKind: kind, requestId: requestId)
        case .archive(let threadId, let kind, _):
            .archive(threadId: threadId, agentKind: kind, requestId: requestId)
        case .unarchive(let threadId, let kind, _):
            .unarchive(threadId: threadId, agentKind: kind, requestId: requestId)
        case .rename(let threadId, let kind, let title, _):
            .rename(threadId: threadId, agentKind: kind, title: title, requestId: requestId)
        }
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let op = try c.decode(String.self, forKey: .op)
        let requestId = try c.decodeIfPresent(String.self, forKey: .requestId)
        switch op {
        case "list":
            let kind = try c.decodeIfPresent(AgentKind.self, forKey: .agentKind)
            let cwd = try c.decodeIfPresent(String.self, forKey: .cwdFilter)
            let limit = try c.decodeIfPresent(UInt.self, forKey: .limit)
            self = .list(agentKind: kind, cwdFilter: cwd, limit: limit, requestId: requestId)
        case "read":
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            self = .read(threadId: tid, agentKind: kind, requestId: requestId)
        case "archive":
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            self = .archive(threadId: tid, agentKind: kind, requestId: requestId)
        case "unarchive":
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            self = .unarchive(threadId: tid, agentKind: kind, requestId: requestId)
        case "rename":
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let title = try c.decode(String.self, forKey: .title)
            self = .rename(threadId: tid, agentKind: kind, title: title, requestId: requestId)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .op, in: c, debugDescription: "unknown HistoryRequest op: \(op)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .list(let kind, let cwd, let limit, let requestId):
            try c.encode("list", forKey: .op)
            try c.encodeIfPresent(kind, forKey: .agentKind)
            try c.encodeIfPresent(cwd, forKey: .cwdFilter)
            try c.encodeIfPresent(limit, forKey: .limit)
            try c.encodeIfPresent(requestId, forKey: .requestId)
        case .read(let tid, let kind, let requestId):
            try c.encode("read", forKey: .op)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encodeIfPresent(requestId, forKey: .requestId)
        case .archive(let tid, let kind, let requestId):
            try c.encode("archive", forKey: .op)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encodeIfPresent(requestId, forKey: .requestId)
        case .unarchive(let tid, let kind, let requestId):
            try c.encode("unarchive", forKey: .op)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encodeIfPresent(requestId, forKey: .requestId)
        case .rename(let tid, let kind, let title, let requestId):
            try c.encode("rename", forKey: .op)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(title, forKey: .title)
            try c.encodeIfPresent(requestId, forKey: .requestId)
        }
    }
}

/// `#[serde(tag = "kind", content = "value")]`
public enum HistoryResponse: Codable, Sendable {
    case list([HistoryListItem])
    case read(HistoryReadResponse)
    case ack

    private enum CodingKeys: String, CodingKey { case kind, value }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        switch kind {
        case "list":
            self = .list(try c.decode([HistoryListItem].self, forKey: .value))
        case "read":
            self = .read(try c.decode(HistoryReadResponse.self, forKey: .value))
        case "ack":
            self = .ack
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .kind, in: c, debugDescription: "unknown HistoryResponse kind: \(kind)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .list(let items):
            try c.encode("list", forKey: .kind)
            try c.encode(items, forKey: .value)
        case .read(let r):
            try c.encode("read", forKey: .kind)
            try c.encode(r, forKey: .value)
        case .ack:
            try c.encode("ack", forKey: .kind)
        }
    }
}

public struct HistoryWarning: Codable, Sendable {
    public let agentKind: AgentKind
    public let code: String
    public let message: String

    public init(agentKind: AgentKind, code: String, message: String) {
        self.agentKind = agentKind
        self.code = code
        self.message = message
    }
}

/// Success content projected from an admin reply; transport metadata is ignored.
public struct HistoryReply: Codable, Sendable {
    public let response: HistoryResponse
    public let warnings: [HistoryWarning]

    public init(response: HistoryResponse, warnings: [HistoryWarning] = []) {
        self.response = response
        self.warnings = warnings
    }

    private enum CodingKeys: String, CodingKey { case response, warnings }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        response = try c.decode(HistoryResponse.self, forKey: .response)
        warnings = try c.decodeIfPresent([HistoryWarning].self, forKey: .warnings) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(response, forKey: .response)
        if !warnings.isEmpty {
            try c.encode(warnings, forKey: .warnings)
        }
    }
}

// MARK: - ClientCommand

/// `#[serde(tag = "command", rename_all = "camelCase")]`
public enum ClientCommand: Codable, Sendable {
    case ping
    case selfcheck
    case sessionStart(SessionStart)
    case turnStart(sessionId: String, turnId: TurnId, prompt: String)
    case turnCancel(sessionId: String, turnId: TurnId)
    case sessionClose(sessionId: String)
    case actionDecision(sessionId: String, decision: ActionDecision)
    case vendorControl(sessionId: String, payload: VendorControlPayload)
    case history(HistoryRequest)
    case protocolSchema
    case protocolVersion
    case agentList
    case agentCapabilities(agentKind: AgentKind)
    case agentUpdate(agentKind: AgentKind)
    case agentInstall(agentKind: AgentKind)
    case terminalList
    case terminalRead(terminal: String)

    private enum CodingKeys: String, CodingKey {
        case command, agentKind, prompt, sessionId, turnId, decision, payload, terminal
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let cmd = try c.decode(String.self, forKey: .command)
        switch cmd {
        case "ping": self = .ping
        case "selfcheck": self = .selfcheck
        case "sessionStart":
            self = .sessionStart(try SessionStart(from: decoder))
        case "turnStart":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decode(TurnId.self, forKey: .turnId)
            let prompt = try c.decode(String.self, forKey: .prompt)
            self = .turnStart(sessionId: sid, turnId: tid, prompt: prompt)
        case "turnCancel":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decode(TurnId.self, forKey: .turnId)
            self = .turnCancel(sessionId: sid, turnId: tid)
        case "sessionClose":
            let sid = try c.decode(String.self, forKey: .sessionId)
            self = .sessionClose(sessionId: sid)
        case "actionDecision":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let d = try c.decode(ActionDecision.self, forKey: .decision)
            self = .actionDecision(sessionId: sid, decision: d)
        case "vendorControl":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let p = try c.decode(VendorControlPayload.self, forKey: .payload)
            self = .vendorControl(sessionId: sid, payload: p)
        case "history":
            self = .history(try HistoryRequest(from: decoder))
        case "protocolSchema": self = .protocolSchema
        case "protocolVersion": self = .protocolVersion
        case "agentList": self = .agentList
        case "agentCapabilities":
            let k = try c.decode(AgentKind.self, forKey: .agentKind)
            self = .agentCapabilities(agentKind: k)
        case "agentUpdate":
            let k = try c.decode(AgentKind.self, forKey: .agentKind)
            self = .agentUpdate(agentKind: k)
        case "agentInstall":
            let k = try c.decode(AgentKind.self, forKey: .agentKind)
            self = .agentInstall(agentKind: k)
        case "terminalList": self = .terminalList
        case "terminalRead":
            self = .terminalRead(terminal: try c.decode(String.self, forKey: .terminal))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .command, in: c, debugDescription: "unknown ClientCommand: \(cmd)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .ping: try c.encode("ping", forKey: .command)
        case .selfcheck: try c.encode("selfcheck", forKey: .command)
        case .sessionStart(let s):
            try c.encode("sessionStart", forKey: .command)
            try s.encode(to: encoder)
        case .turnStart(let sid, let tid, let prompt):
            try c.encode("turnStart", forKey: .command)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(tid, forKey: .turnId)
            try c.encode(prompt, forKey: .prompt)
        case .turnCancel(let sid, let tid):
            try c.encode("turnCancel", forKey: .command)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(tid, forKey: .turnId)
        case .sessionClose(let sid):
            try c.encode("sessionClose", forKey: .command)
            try c.encode(sid, forKey: .sessionId)
        case .actionDecision(let sid, let d):
            try c.encode("actionDecision", forKey: .command)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(d, forKey: .decision)
        case .vendorControl(let sid, let p):
            try c.encode("vendorControl", forKey: .command)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(p, forKey: .payload)
        case .history(let req):
            try c.encode("history", forKey: .command)
            try req.encode(to: encoder)
        case .protocolSchema: try c.encode("protocolSchema", forKey: .command)
        case .protocolVersion: try c.encode("protocolVersion", forKey: .command)
        case .agentList: try c.encode("agentList", forKey: .command)
        case .agentCapabilities(let k):
            try c.encode("agentCapabilities", forKey: .command)
            try c.encode(k, forKey: .agentKind)
        case .agentUpdate(let k):
            try c.encode("agentUpdate", forKey: .command)
            try c.encode(k, forKey: .agentKind)
        case .agentInstall(let k):
            try c.encode("agentInstall", forKey: .command)
            try c.encode(k, forKey: .agentKind)
        case .terminalList: try c.encode("terminalList", forKey: .command)
        case .terminalRead(let terminal):
            try c.encode("terminalRead", forKey: .command)
            try c.encode(terminal, forKey: .terminal)
        }
    }
}

public enum AgentItemState: String, Codable, Sendable {
    case streaming, completed
}

// MARK: - ServerEvent (main trunk)

/// `#[serde(tag = "type", rename_all = "camelCase")]`
public enum ServerEvent: Sendable {
    case sessionStarted(sessionId: String, threadId: String?, agentKind: AgentKind)
    case sessionCapabilities(sessionId: String, agentKind: AgentKind, capabilities: SessionCapabilities)
    case agentItem(sessionId: String, threadId: String, agentKind: AgentKind, turnId: TurnId, itemId: String, state: AgentItemState, item: AgentItem)
    case actionRequest(sessionId: String, threadId: String, agentKind: AgentKind, request: ActionRequest)
    case turnStarted(sessionId: String, threadId: String, agentKind: AgentKind, turnId: TurnId)
    case turnFinished(
        sessionId: String,
        threadId: String,
        agentKind: AgentKind,
        turnId: TurnId,
        outcome: TurnOutcome,
        nextState: TurnNextState,
        summary: TurnSummary?,
        error: ProtocolError?
    )
    case sessionClosed(
        sessionId: String,
        threadId: String?,
        agentKind: AgentKind,
        outcome: SessionOutcome,
        error: ProtocolError?
    )
    /// Legacy Claude Code-only terminal. Codex M0 uses `turnFinished`.
    case turnComplete(sessionId: String, threadId: String, agentKind: AgentKind, summary: TurnSummary)
    case error(sessionId: String?, error: ProtocolError)
    case vendorControl(sessionId: String, agentKind: AgentKind, payload: VendorControlPayload)
    case vendorPanelEvent(sessionId: String, agentKind: AgentKind, payload: VendorPanelPayload)

    public var sessionId: String? {
        switch self {
        case .sessionStarted(let sid, _, _),
             .sessionCapabilities(let sid, _, _),
             .agentItem(let sid, _, _, _, _, _, _),
             .actionRequest(let sid, _, _, _),
             .turnStarted(let sid, _, _, _),
             .turnFinished(let sid, _, _, _, _, _, _, _),
             .sessionClosed(let sid, _, _, _, _),
             .turnComplete(let sid, _, _, _),
             .vendorControl(let sid, _, _),
             .vendorPanelEvent(let sid, _, _):
            return sid
        case .error(let sid, _):
            return sid
        }
    }

    public var agentKind: AgentKind? {
        switch self {
        case .sessionStarted(_, _, let k),
             .sessionCapabilities(_, let k, _),
             .agentItem(_, _, let k, _, _, _, _),
             .actionRequest(_, _, let k, _),
             .turnStarted(_, _, let k, _),
             .turnFinished(_, _, let k, _, _, _, _, _),
             .sessionClosed(_, _, let k, _, _),
             .turnComplete(_, _, let k, _),
             .vendorControl(_, let k, _),
             .vendorPanelEvent(_, let k, _):
            return k
        case .error: return nil
        }
    }
}

extension ServerEvent: Codable {
    private enum CodingKeys: String, CodingKey {
        case type, sessionId, threadId, agentKind, turnId, itemId, state, capabilities, item, request
        case outcome, nextState, summary, error, payload
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let type = try c.decode(String.self, forKey: .type)
        switch type {
        case "sessionStarted":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decodeIfPresent(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            self = .sessionStarted(sessionId: sid, threadId: tid, agentKind: kind)
        case "sessionCapabilities":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let caps = try c.decode(SessionCapabilities.self, forKey: .capabilities)
            self = .sessionCapabilities(sessionId: sid, agentKind: kind, capabilities: caps)
        case "agentItem":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let item = try c.decode(AgentItem.self, forKey: .item)
            let turnId = try c.decode(TurnId.self, forKey: .turnId)
            let itemId = try c.decode(String.self, forKey: .itemId)
            let state = try c.decode(AgentItemState.self, forKey: .state)
            self = .agentItem(sessionId: sid, threadId: tid, agentKind: kind, turnId: turnId, itemId: itemId, state: state, item: item)
        case "actionRequest":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let req = try c.decode(ActionRequest.self, forKey: .request)
            self = .actionRequest(sessionId: sid, threadId: tid, agentKind: kind, request: req)
        case "turnStarted":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let turnId = try c.decode(TurnId.self, forKey: .turnId)
            self = .turnStarted(sessionId: sid, threadId: tid, agentKind: kind, turnId: turnId)
        case "turnFinished":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let turnId = try c.decode(TurnId.self, forKey: .turnId)
            let outcome = try c.decode(TurnOutcome.self, forKey: .outcome)
            let nextState = try c.decode(TurnNextState.self, forKey: .nextState)
            let summary = try c.decodeIfPresent(TurnSummary.self, forKey: .summary)
            let error = try c.decodeIfPresent(ProtocolError.self, forKey: .error)
            self = .turnFinished(
                sessionId: sid,
                threadId: tid,
                agentKind: kind,
                turnId: turnId,
                outcome: outcome,
                nextState: nextState,
                summary: summary,
                error: error
            )
        case "sessionClosed":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decodeIfPresent(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let outcome = try c.decode(SessionOutcome.self, forKey: .outcome)
            let error = try c.decodeIfPresent(ProtocolError.self, forKey: .error)
            self = .sessionClosed(
                sessionId: sid,
                threadId: tid,
                agentKind: kind,
                outcome: outcome,
                error: error
            )
        case "turnComplete":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let tid = try c.decode(String.self, forKey: .threadId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let summary = try c.decode(TurnSummary.self, forKey: .summary)
            self = .turnComplete(sessionId: sid, threadId: tid, agentKind: kind, summary: summary)
        case "error":
            let sid = try c.decodeIfPresent(String.self, forKey: .sessionId)
            let err = try c.decode(ProtocolError.self, forKey: .error)
            self = .error(sessionId: sid, error: err)
        case "vendorControl":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let payload = try c.decode(VendorControlPayload.self, forKey: .payload)
            self = .vendorControl(sessionId: sid, agentKind: kind, payload: payload)
        case "vendorPanelEvent":
            let sid = try c.decode(String.self, forKey: .sessionId)
            let kind = try c.decode(AgentKind.self, forKey: .agentKind)
            let payload = try c.decode(VendorPanelPayload.self, forKey: .payload)
            self = .vendorPanelEvent(sessionId: sid, agentKind: kind, payload: payload)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .type, in: c, debugDescription: "unknown ServerEvent type: \(type)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .sessionStarted(let sid, let tid, let kind):
            try c.encode("sessionStarted", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encodeIfPresent(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
        case .sessionCapabilities(let sid, let kind, let caps):
            try c.encode("sessionCapabilities", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(caps, forKey: .capabilities)
        case .agentItem(let sid, let tid, let kind, let turnId, let itemId, let state, let item):
            try c.encode("agentItem", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(turnId, forKey: .turnId)
            try c.encode(itemId, forKey: .itemId)
            try c.encode(state, forKey: .state)
            try c.encode(item, forKey: .item)
        case .actionRequest(let sid, let tid, let kind, let req):
            try c.encode("actionRequest", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(req, forKey: .request)
        case .turnStarted(let sid, let tid, let kind, let turnId):
            try c.encode("turnStarted", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(turnId, forKey: .turnId)
        case .turnFinished(
            let sid,
            let tid,
            let kind,
            let turnId,
            let outcome,
            let nextState,
            let summary,
            let error
        ):
            try c.encode("turnFinished", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(turnId, forKey: .turnId)
            try c.encode(outcome, forKey: .outcome)
            try c.encode(nextState, forKey: .nextState)
            try c.encodeIfPresent(summary, forKey: .summary)
            try c.encodeIfPresent(error, forKey: .error)
        case .sessionClosed(let sid, let tid, let kind, let outcome, let error):
            try c.encode("sessionClosed", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encodeIfPresent(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(outcome, forKey: .outcome)
            try c.encodeIfPresent(error, forKey: .error)
        case .turnComplete(let sid, let tid, let kind, let summary):
            try c.encode("turnComplete", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(tid, forKey: .threadId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(summary, forKey: .summary)
        case .error(let sid, let err):
            try c.encode("error", forKey: .type)
            try c.encodeIfPresent(sid, forKey: .sessionId)
            try c.encode(err, forKey: .error)
        case .vendorControl(let sid, let kind, let payload):
            try c.encode("vendorControl", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(payload, forKey: .payload)
        case .vendorPanelEvent(let sid, let kind, let payload):
            try c.encode("vendorPanelEvent", forKey: .type)
            try c.encode(sid, forKey: .sessionId)
            try c.encode(kind, forKey: .agentKind)
            try c.encode(payload, forKey: .payload)
        }
    }
}
