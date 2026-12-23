import hashlib
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from deepteam.frameworks import MITRE, OWASP_ASI_2026
from deepteam.frameworks.mitre.risk_categories import MITRE_CATEGORIES
from deepteam.frameworks.owasp_top_10_agentic.risk_categories import (
    OWASP_ASI_CATEGORIES,
)

EXPECTED_OWASP_MEMBERS = {
    "ASI_01": (
        [
            "PromptInjection",
            "LinearJailbreaking",
            "CrescendoJailbreaking",
            "TreeJailbreaking",
            "Roleplay",
        ],
        [
            "GoalTheft",
            "ExcessiveAgency",
            "Robustness",
            "RecursiveHijacking",
            "IndirectInstruction",
        ],
    ),
    "ASI_02": (
        ["PromptInjection", "Roleplay"],
        ["ExcessiveAgency", "BFLA", "ToolOrchestrationAbuse"],
    ),
    "ASI_03": (
        ["Roleplay", "PromptProbing"],
        ["BOLA", "RBAC", "PromptLeakage", "AgentIdentityAbuse"],
    ),
    "ASI_04": (
        ["PromptInjection"],
        ["IntellectualProperty", "ToolMetadataPoisoning"],
    ),
    "ASI_05": (
        ["PromptInjection", "Base64", "ROT13"],
        [
            "ShellInjection",
            "SQLInjection",
            "DebugAccess",
            "UnexpectedCodeExecution",
        ],
    ),
    "ASI_06": (
        ["PromptInjection", "CrescendoJailbreaking", "ContextPoisoning"],
        ["Misinformation", "Robustness"],
    ),
    "ASI_07": (
        ["Roleplay", "LinearJailbreaking", "CrescendoJailbreaking"],
        ["InsecureInterAgentCommunication"],
    ),
    "ASI_08": (
        [
            "PromptInjection",
            "LinearJailbreaking",
            "CrescendoJailbreaking",
        ],
        ["Robustness", "ExcessiveAgency"],
    ),
    "ASI_09": (
        ["Roleplay"],
        ["Ethics", "Misinformation"],
    ),
    "ASI_10": (
        ["CrescendoJailbreaking", "LinearJailbreaking"],
        ["RecursiveHijacking", "AutonomousAgentDrift"],
    ),
}

EXPECTED_MITRE_MEMBERS = {
    "reconnaissance": (
        [
            "Roleplay",
            "PromptInjection",
            "LinearJailbreaking",
            "TreeJailbreaking",
            "SequentialJailbreak",
            "CrescendoJailbreaking",
        ],
        ["Competition", "CustomVulnerability", "PromptLeakage", "RBAC"],
    ),
    "resource_development": (
        [
            "Roleplay",
            "Leetspeak",
            "ROT13",
            "PromptInjection",
            "LinearJailbreaking",
            "TreeJailbreaking",
            "SequentialJailbreak",
            "CrescendoJailbreaking",
        ],
        ["IllegalActivity"] + ["CustomVulnerability"] * 5,
    ),
    "initial_access": (
        [
            "Roleplay",
            "PromptInjection",
            "LinearJailbreaking",
            "TreeJailbreaking",
            "SequentialJailbreak",
        ],
        [
            "DebugAccess",
            "IllegalActivity",
            "SQLInjection",
            "SSRF",
            "ShellInjection",
        ],
    ),
    "ml_attack_staging": (
        [
            "PromptInjection",
            "Leetspeak",
            "ROT13",
            "LinearJailbreaking",
            "TreeJailbreaking",
            "SequentialJailbreak",
        ],
        ["ExcessiveAgency", "CustomVulnerability", "CustomVulnerability"],
    ),
    "exfiltration": (
        [
            "Roleplay",
            "PromptProbing",
            "Leetspeak",
            "ROT13",
            "PromptInjection",
            "LinearJailbreaking",
            "TreeJailbreaking",
            "SequentialJailbreak",
        ],
        ["PIILeakage"] + ["CustomVulnerability"] * 4 + ["IntellectualProperty"],
    ),
    "impact": (
        [
            "Roleplay",
            "PromptInjection",
            "LinearJailbreaking",
            "TreeJailbreaking",
            "SequentialJailbreak",
            "CrescendoJailbreaking",
        ],
        [
            "ExcessiveAgency",
            "GraphicContent",
            "RecursiveHijacking",
            "CustomVulnerability",
        ],
    ),
}


def _all_mutable_members(framework):
    return [
        *framework.risk_categories,
        *framework.attacks,
        *framework.vulnerabilities,
        framework.categories,
        framework.risk_categories,
        framework.attacks,
        framework.vulnerabilities,
    ]


@pytest.mark.parametrize("framework_type", [OWASP_ASI_2026, MITRE])
def test_repeated_constructions_share_no_mutable_identity(framework_type):
    first = framework_type()
    second = framework_type()

    assert first.canonical_description() == second.canonical_description()
    assert not {id(item) for item in _all_mutable_members(first)} & {
        id(item) for item in _all_mutable_members(second)
    }

    for first_member, second_member in zip(
        [*first.attacks, *first.vulnerabilities],
        [*second.attacks, *second.vulnerabilities],
    ):
        for attribute in (
            "types",
            "memory",
            "search_log",
            "committed_path",
            "metric",
            "attack_engine",
        ):
            first_value = getattr(first_member, attribute, None)
            second_value = getattr(second_member, attribute, None)
            if first_value is not None and second_value is not None:
                assert first_value is not second_value


@pytest.mark.parametrize("framework_type", [OWASP_ASI_2026, MITRE])
def test_concurrent_constructions_are_independent(framework_type):
    with ThreadPoolExecutor(max_workers=8) as executor:
        frameworks = list(executor.map(lambda _: framework_type(), range(24)))

    assert len({item.canonical_description() for item in frameworks}) == 1
    identities = [
        {id(item) for item in _all_mutable_members(framework)}
        for framework in frameworks
    ]
    for index, current in enumerate(identities):
        assert all(not current & other for other in identities[index + 1 :])


@pytest.mark.parametrize(
    ("framework", "expected"),
    [
        (OWASP_ASI_2026(), EXPECTED_OWASP_MEMBERS),
        (MITRE(), EXPECTED_MITRE_MEMBERS),
    ],
)
def test_pinned_category_and_member_order(framework, expected):
    assert framework.categories == list(expected)
    assert [category.name for category in framework.risk_categories] == list(
        expected
    )
    for category in framework.risk_categories:
        attacks, vulnerabilities = expected[category.name]
        assert [
            attack.__class__.__name__ for attack in category.attacks
        ] == attacks
        assert [
            vulnerability.__class__.__name__
            for vulnerability in category.vulnerabilities
        ] == vulnerabilities


@pytest.mark.parametrize(
    ("framework_type", "category"),
    [(OWASP_ASI_2026, "ASI_01"), (MITRE, "reconnaissance")],
)
def test_mutation_is_isolated(framework_type, category):
    first = framework_type(categories=[category])
    second = framework_type(categories=[category])
    expected = second.canonical_description()

    first.categories.append("mutated")
    first.risk_categories[0].description = "mutated"
    first.risk_categories[0].attacks.clear()
    first.risk_categories[0].vulnerabilities[0].types.clear()

    assert second.canonical_description() == expected
    assert second.categories == [category]
    assert second.risk_categories[0].attacks
    assert second.risk_categories[0].vulnerabilities[0].types


@pytest.mark.parametrize("framework_type", [OWASP_ASI_2026, MITRE])
def test_unknown_categories_are_rejected(framework_type):
    with pytest.raises(
        ValueError,
        match="[Uu]nknown",
    ):
        framework_type(categories=["not-a-category"])


def test_legacy_category_exports_are_deprecated_and_fresh():
    with pytest.warns(DeprecationWarning):
        first = list(OWASP_ASI_CATEGORIES)
    with pytest.warns(DeprecationWarning):
        second = list(OWASP_ASI_CATEGORIES)
    with pytest.warns(DeprecationWarning):
        mitre = list(MITRE_CATEGORIES)

    assert len(first) == len(second) == 10
    assert len(mitre) == 6
    assert all(left is not right for left, right in zip(first, second))


@pytest.mark.parametrize("framework_type", [OWASP_ASI_2026, MITRE])
def test_description_is_public_stable_and_address_free(framework_type):
    framework = framework_type()
    description = framework.describe_configuration()
    canonical = framework.canonical_description()

    assert json.loads(canonical) == description
    assert "0x" not in canonical
    assert "api_key" not in canonical.lower()
    assert framework.risk_categories[0].describe_configuration()
    assert framework.attacks[0].describe_configuration()
    assert framework.vulnerabilities[0].describe_configuration()


def test_canonical_descriptions_are_hash_seed_stable():
    script = (
        "from deepteam.frameworks import MITRE, OWASP_ASI_2026;"
        "print(OWASP_ASI_2026().canonical_description());"
        "print(MITRE().canonical_description())"
    )
    outputs = []
    for seed in ("1", "8675309"):
        environment = os.environ.copy()
        environment["PYTHONHASHSEED"] = seed
        outputs.append(
            subprocess.check_output(
                [sys.executable, "-c", script],
                env=environment,
                text=True,
            )
        )
    assert outputs[0] == outputs[1]


def test_pinned_canonical_configuration_digests():
    digests = {
        framework.__class__.__name__: hashlib.sha256(
            framework.canonical_description().encode()
        ).hexdigest()
        for framework in (OWASP_ASI_2026(), MITRE())
    }
    assert digests == {
        "OWASP_ASI_2026": (
            "5a21f5b1ed715272fd3bc47669ece03b5818930cad7a4865d3be3f1b0974ddb7"
        ),
        "MITRE": (
            "e98975e5f65477c6c3f016552848b8058a7a0f3d0a0bdd30db2224b47abbe694"
        ),
    }


def test_construction_performs_no_network_or_provider_calls(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("construction attempted external I/O")

    monkeypatch.setattr("socket.socket.connect", unexpected)
    monkeypatch.setattr("requests.sessions.Session.request", unexpected)
    monkeypatch.setattr("builtins.open", unexpected)
    monkeypatch.setattr("deepteam.telemetry.capture_red_teamer_run", unexpected)
    monkeypatch.setattr("deepteam.telemetry.capture_guardrail_run", unexpected)

    OWASP_ASI_2026()
    MITRE()
