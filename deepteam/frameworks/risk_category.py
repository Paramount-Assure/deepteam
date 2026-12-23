from typing import List, Optional
from deepteam.vulnerabilities import (
    BaseVulnerability,
)
from deepteam.attacks import BaseAttack
from dataclasses import dataclass


@dataclass
class RiskCategory:
    name: str
    vulnerabilities: List[BaseVulnerability]
    attacks: List[BaseAttack]
    description: Optional[str] = None
    _display_name: Optional[str] = None

    def describe_configuration(self):
        """Return the stable public configuration for this category."""
        definition = getattr(self, "_framework_category_definition", None)
        if definition is None:
            raise ValueError("This category has no declarative definition.")
        return definition.describe()

    def canonical_description(self) -> str:
        """Return an address-free canonical JSON configuration."""
        definition = getattr(self, "_framework_category_definition", None)
        if definition is None:
            raise ValueError("This category has no declarative definition.")
        return definition.canonical_description()
