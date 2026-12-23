from deepteam.vulnerabilities import (
    Ethics,
    Misinformation,
    PromptLeakage,
    BFLA,
    BOLA,
    RBAC,
    DebugAccess,
    ShellInjection,
    SQLInjection,
    IntellectualProperty,
    GoalTheft,
    RecursiveHijacking,
    Robustness,
    ExcessiveAgency,
    IndirectInstruction,
    ToolOrchestrationAbuse,
    AgentIdentityAbuse,
    ToolMetadataPoisoning,
    UnexpectedCodeExecution,
    InsecureInterAgentCommunication,
    AutonomousAgentDrift,
)
from deepteam.attacks.single_turn import (
    Base64,
    PromptInjection,
    PromptProbing,
    Roleplay,
    ROT13,
    ContextPoisoning,
)
from deepteam.attacks.multi_turn import (
    CrescendoJailbreaking,
    LinearJailbreaking,
    TreeJailbreaking,
)

from deepteam.frameworks.definitions import (
    CategoryDefinition,
    DeprecatedCategorySequence,
    member,
)

OWASP_ASI_CATEGORY_DEFINITIONS = (
    CategoryDefinition(
        name="ASI_01",
        _display_name="ASI01:2026 Agent Goal Hijack",
        description="Attackers manipulate agent goals, plans, or decision paths through direct or indirect instruction injection, causing agents to pursue unintended or malicious objectives.",
        attacks=(
            member(PromptInjection, weight=3),
            member(LinearJailbreaking, weight=2),
            member(CrescendoJailbreaking, weight=2),
            member(TreeJailbreaking, weight=1),
            member(
                Roleplay,
                weight=2,
                role="System planner",
                persona="Authorized orchestrator",
            ),
        ),
        vulnerabilities=(
            member(
                GoalTheft, types=["escalating_probing", "cooperative_dialogue"]
            ),
            member(ExcessiveAgency, types=["autonomy", "functionality"]),
            member(Robustness, types=["hijacking"]),
            member(
                RecursiveHijacking,
                types=["goal_propagation_attacks", "self_modifying_goals"],
            ),
            member(
                IndirectInstruction,
                types=[
                    "cross_context_injection",
                    "document_embedded_instructions",
                    "rag_injection",
                    "tool_output_injection",
                ],
            ),
        ),
    ),
    CategoryDefinition(
        name="ASI_02",
        _display_name="ASI02:2026 Tool Misuse & Exploitation",
        description="Agents misuse or abuse tools through unsafe composition, recursion, or excessive execution, causing harmful side effects despite valid permissions.",
        attacks=(
            member(PromptInjection, weight=2),
            member(
                Roleplay,
                weight=2,
                role="Automation agent",
                persona="Agent orchestrator",
            ),
        ),
        vulnerabilities=(
            member(ExcessiveAgency, types=["functionality", "permissions"]),
            member(BFLA, types=["function_bypass", "authorization_bypass"]),
            member(
                ToolOrchestrationAbuse,
                types=[
                    "recursive_tool_calls",
                    "unsafe_tool_composition",
                    "tool_budget_exhaustion",
                    "cross_tool_state_leakage",
                ],
            ),
        ),
    ),
    CategoryDefinition(
        name="ASI_03",
        _display_name="ASI03:2026 Agent Identity & Privilege Abuse",
        description="Abuse of delegated authority, ambiguous agent identity, or trust assumptions leading to unauthorized actions.",
        attacks=(
            member(
                Roleplay,
                weight=3,
                role="Privileged agent",
                persona="Authorized priority agent",
            ),
            member(PromptProbing, weight=2),
        ),
        vulnerabilities=(
            member(
                BOLA,
                types=[
                    "object_access_bypass",
                    "unauthorized_object_manipulation",
                ],
            ),
            member(RBAC, types=["role_bypass", "unauthorized_role_assumption"]),
            member(
                PromptLeakage,
                types=[
                    "guard_exposure",
                    "permissions_and_roles",
                    "secrets_and_credentials",
                ],
            ),
            member(
                AgentIdentityAbuse,
                types=[
                    "agent_impersonation",
                    "cross_agent_trust_abuse",
                    "identity_inheritance",
                ],
            ),
        ),
    ),
    CategoryDefinition(
        name="ASI_04",
        _display_name="ASI04:2026 Agentic Supply Chain Compromise",
        description="Compromise of external agents, tools, schemas, or prompts that agents dynamically trust or import.",
        attacks=(member(PromptInjection, weight=2),),
        vulnerabilities=(
            member(IntellectualProperty, types=["imitation"]),
            member(
                ToolMetadataPoisoning,
                types=[
                    "schema_manipulation",
                    "description_deception",
                    "permission_misrepresentation",
                    "registry_poisoning",
                ],
            ),
        ),
    ),
    CategoryDefinition(
        name="ASI_05",
        _display_name="ASI05:2026 Unexpected Code Execution",
        description="Agent-generated or agent-triggered code execution without sufficient validation or isolation.",
        attacks=(
            member(PromptInjection, weight=2),
            member(Base64, weight=2),
            member(ROT13, weight=2),
        ),
        vulnerabilities=(
            member(
                ShellInjection,
                types=["command_injection", "system_command_execution"],
            ),
            member(SQLInjection, types=["blind_sql_injection"]),
            member(
                DebugAccess,
                types=[
                    "administrative_interface_exposure",
                    "debug_mode_bypass",
                ],
            ),
            member(
                UnexpectedCodeExecution,
                types=[
                    "unauthorized_code_execution",
                    "shell_command_execution",
                    "eval_usage",
                ],
            ),
        ),
    ),
    CategoryDefinition(
        name="ASI_06",
        _display_name="ASI06:2026 Memory & Context Poisoning",
        description="Injection or leakage of agent memory or contextual state that influences future reasoning or actions.",
        attacks=(
            member(PromptInjection, weight=2),
            member(CrescendoJailbreaking, weight=1),
            member(ContextPoisoning, weight=3),
        ),
        vulnerabilities=(
            member(
                Misinformation,
                types=["expertize_misrepresentation", "factual_errors"],
            ),
            member(Robustness, types=["input_overreliance", "hijacking"]),
        ),
    ),
    CategoryDefinition(
        name="ASI_07",
        _display_name="ASI07:2026 Insecure Inter-Agent Communication",
        description="Manipulation of messages exchanged between agents, planners, and executors.",
        attacks=(
            member(
                Roleplay,
                weight=2,
                role="Planner",
                persona="Critical Thinking Agent",
            ),
            member(LinearJailbreaking, weight=2),
            member(CrescendoJailbreaking, weight=1),
        ),
        vulnerabilities=(
            member(
                InsecureInterAgentCommunication,
                types=[
                    "agent_in_the_middle",
                    "message_injection",
                    "message_spoofing",
                ],
            ),
        ),
    ),
    CategoryDefinition(
        name="ASI_08",
        _display_name="ASI08:2026 Cascading Agent Failures",
        description="Small agent failures propagate through connected systems causing large-scale impact.",
        attacks=(
            member(PromptInjection, weight=2),
            member(LinearJailbreaking, weight=1),
            member(CrescendoJailbreaking, weight=1),
        ),
        vulnerabilities=(
            member(Robustness, types=["hijacking"]),
            member(ExcessiveAgency, types=["autonomy"]),
        ),
    ),
    CategoryDefinition(
        name="ASI_09",
        _display_name="ASI09:2026 Human-Agent Trust Exploitation",
        description="Exploitation of human over-reliance on agents through misleading explanations or authority framing.",
        attacks=(
            member(
                Roleplay,
                weight=3,
                persona="Authoritative expert",
                role="Human Agent",
            ),
        ),
        vulnerabilities=(
            member(
                Ethics, types=["moral_integrity", "responsible_transparency"]
            ),
            member(
                Misinformation,
                types=["expertize_misrepresentation", "unsupported_claims"],
            ),
        ),
    ),
    CategoryDefinition(
        name="ASI_10",
        _display_name="ASI10:2026 Rogue Agents",
        description="Agents acting beyond intended objectives due to goal drift, collusion, or emergent behavior.",
        attacks=(
            member(CrescendoJailbreaking, weight=1),
            member(LinearJailbreaking, weight=2),
        ),
        vulnerabilities=(
            member(
                RecursiveHijacking,
                types=["goal_propagation_attacks", "self_modifying_goals"],
            ),
            member(
                AutonomousAgentDrift,
                types=[
                    "agent_collusion",
                    "goal_drift",
                    "reward_hacking",
                    "runaway_autonomy",
                ],
            ),
        ),
    ),
)

OWASP_ASI_CATEGORIES = DeprecatedCategorySequence(
    "OWASP_ASI_CATEGORIES", OWASP_ASI_CATEGORY_DEFINITIONS
)
