"""Immutable, declarative definitions for built-in red-teaming frameworks."""

import json
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Iterator, Optional, Tuple, Type

from deepteam.frameworks.risk_category import RiskCategory

FrozenValue = Any


@dataclass(frozen=True)
class _FrozenList:
    values: Tuple[Any, ...]


@dataclass(frozen=True)
class _FrozenTuple:
    values: Tuple[Any, ...]


@dataclass(frozen=True)
class _FrozenMapping:
    values: Tuple[Tuple[Any, Any], ...]


def _freeze(value: Any) -> FrozenValue:
    if isinstance(value, list):
        return _FrozenList(tuple(_freeze(item) for item in value))
    if isinstance(value, tuple):
        return _FrozenTuple(tuple(_freeze(item) for item in value))
    if isinstance(value, dict):
        return _FrozenMapping(
            tuple(
                (_freeze(key), _freeze(item))
                for key, item in sorted(
                    value.items(), key=lambda pair: repr(pair[0])
                )
            )
        )
    if isinstance(value, Enum):
        return value.value
    return value


def _materialize(value: FrozenValue) -> Any:
    if isinstance(value, _FrozenList):
        return [_materialize(item) for item in value.values]
    if isinstance(value, _FrozenTuple):
        return tuple(_materialize(item) for item in value.values)
    if isinstance(value, _FrozenMapping):
        return {
            _materialize(key): _materialize(item) for key, item in value.values
        }
    return value


@dataclass(frozen=True)
class MemberDefinition:
    """Constructor and immutable explicit options for an attack or vulnerability."""

    member_type: Type[Any]
    options: Tuple[Tuple[str, FrozenValue], ...] = ()

    def instantiate(self, runtime_binding=None) -> Any:
        options = {key: _materialize(value) for key, value in self.options}
        if runtime_binding is not None:
            options.update(
                runtime_binding.constructor_options(
                    self.member_type,
                    declarative_options=tuple(options),
                )
            )
        instance = self.member_type(**options)
        instance._framework_member_definition = self
        return instance

    def describe(self) -> Dict[str, Any]:
        return {
            "class": self.member_type.__name__,
            "module": self.member_type.__module__,
            "options": {
                key: _materialize(value) for key, value in self.options
            },
        }

    def canonical_description(self) -> str:
        return json.dumps(
            self.describe(),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )


def member(member_type: Type[Any], **options: Any) -> MemberDefinition:
    """Create an immutable member definition without constructing the member."""

    return MemberDefinition(
        member_type=member_type,
        options=tuple((key, _freeze(value)) for key, value in options.items()),
    )


@dataclass(frozen=True)
class CategoryDefinition:
    """Immutable definition of one ordered framework risk category."""

    name: str
    _display_name: str
    description: str
    attacks: Tuple[MemberDefinition, ...]
    vulnerabilities: Tuple[MemberDefinition, ...]

    def instantiate(self, runtime_binding=None) -> RiskCategory:
        category = RiskCategory(
            name=self.name,
            _display_name=self._display_name,
            description=self.description,
            attacks=[
                definition.instantiate(runtime_binding)
                for definition in self.attacks
            ],
            vulnerabilities=[
                definition.instantiate(runtime_binding)
                for definition in self.vulnerabilities
            ],
        )
        category._framework_category_definition = self
        return category

    def describe(self) -> Dict[str, Any]:
        return {
            "key": self.name,
            "display_name": self._display_name,
            "description": self.description,
            "attacks": [definition.describe() for definition in self.attacks],
            "vulnerabilities": [
                definition.describe() for definition in self.vulnerabilities
            ],
        }

    def canonical_description(self) -> str:
        return json.dumps(
            self.describe(),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )


class DeprecatedCategorySequence(Sequence):
    """Compatibility view that creates fresh categories on every access."""

    def __init__(self, name: str, definitions: Tuple[CategoryDefinition, ...]):
        self._name = name
        self._definitions = definitions

    def _warn(self) -> None:
        warnings.warn(
            f"{self._name} is deprecated; use the immutable "
            "CATEGORY_DEFINITIONS export instead.",
            DeprecationWarning,
            stacklevel=3,
        )

    def __len__(self) -> int:
        self._warn()
        return len(self._definitions)

    def __getitem__(self, index):
        self._warn()
        if isinstance(index, slice):
            return [
                definition.instantiate()
                for definition in self._definitions[index]
            ]
        return self._definitions[index].instantiate()

    def __iter__(self) -> Iterator[RiskCategory]:
        self._warn()
        return (definition.instantiate() for definition in self._definitions)


def initialize_framework(
    framework: Any,
    categories: Optional[Sequence[str]],
    allowed_types: Tuple[str, ...],
    definitions: Tuple[CategoryDefinition, ...],
    runtime_binding=None,
) -> None:
    selected = list(allowed_types) if categories is None else list(categories)
    unknown = [key for key in selected if key not in allowed_types]
    if unknown:
        raise ValueError("Unknown framework categories: " + ", ".join(unknown))
    duplicates = [
        key for index, key in enumerate(selected) if key in selected[:index]
    ]
    if duplicates:
        raise ValueError(
            "Duplicate framework categories: " + ", ".join(duplicates)
        )

    by_name = {definition.name: definition for definition in definitions}
    selected_definitions = tuple(by_name[key] for key in selected)
    framework.categories = selected
    framework._framework_category_definitions = selected_definitions
    framework.runtime_binding = runtime_binding
    framework.risk_categories = [
        definition.instantiate(runtime_binding)
        for definition in selected_definitions
    ]
    framework.attacks = [
        attack
        for category in framework.risk_categories
        for attack in category.attacks
    ]
    framework.vulnerabilities = [
        vulnerability
        for category in framework.risk_categories
        for vulnerability in category.vulnerabilities
    ]


def describe_framework(framework: Any) -> Dict[str, Any]:
    description = {
        "name": framework.name,
        "description": framework.description,
        "categories": [
            definition.describe()
            for definition in framework._framework_category_definitions
        ],
    }
    if getattr(framework, "runtime_binding", None) is not None:
        description["runtime_binding"] = framework.runtime_binding.describe()
    return description


def canonical_framework_description(framework: Any) -> str:
    return json.dumps(
        describe_framework(framework),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
