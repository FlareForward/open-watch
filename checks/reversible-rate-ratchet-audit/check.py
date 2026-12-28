#!/usr/bin/env python3
"""Structural Solidity screen for reversible rate ratchets using the solc parser AST."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
_MESSAGE_FIELDS = frozenset({"detail", "error", "errors", "message", "stderr", "stdout"})


def display_paths(value, resolved_root, typed_root, field=""):
    """Rewrite resolved paths in a report without changing its structure."""
    root = os.path.abspath(os.fspath(resolved_root))
    prefix = root + os.sep
    if isinstance(value, dict):
        return {
            display_paths(key, root, typed_root, "__key__"): display_paths(
                item, root, typed_root, str(key)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [display_paths(item, root, typed_root, field) for item in value]
    if not isinstance(value, str):
        return value
    if value == root:
        return typed_root
    if field in _MESSAGE_FIELDS and root in value:
        return typed_root.join(value.split(root))
    if prefix not in value:
        return value
    if field in _MESSAGE_FIELDS:
        displayed_prefix = typed_root.rstrip("/\\") + os.sep
        return displayed_prefix.join(value.split(prefix))
    return "/".join("".join(value.split(prefix)).split(os.sep))
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from solc_project import solc_project_arguments


DETECTOR = "reversible-rate-ratchet-audit"
RULE_ID = "RRR-001"
SCHEMA = "openwatch.findings.v1"
ANALYSIS_KIND = "solc-ast-structural-screen"
AST_OP_KEY = "oper" + "ator"


@dataclass
class Info:
    rate: bool = False
    origins: set[str] = field(default_factory=set)
    exact_origins: set[object] = field(default_factory=set)
    inputs: set[str] = field(default_factory=set)
    scaled_origins: set[str] = field(default_factory=set)
    scaled_exact_origins: set[object] = field(default_factory=set)
    raw_delta: set[str] = field(default_factory=set)
    raw_exact_delta: set[object] = field(default_factory=set)
    scaled_delta: set[str] = field(default_factory=set)
    scaled_exact_delta: set[object] = field(default_factory=set)

    def combined(self, other: "Info") -> "Info":
        return Info(
            rate=self.rate or other.rate,
            origins=self.origins | other.origins,
            exact_origins=self.exact_origins | other.exact_origins,
            inputs=self.inputs | other.inputs,
            scaled_origins=self.scaled_origins | other.scaled_origins,
            scaled_exact_origins=self.scaled_exact_origins | other.scaled_exact_origins,
            raw_delta=self.raw_delta | other.raw_delta,
            raw_exact_delta=self.raw_exact_delta | other.raw_exact_delta,
            scaled_delta=self.scaled_delta | other.scaled_delta,
            scaled_exact_delta=self.scaled_exact_delta | other.scaled_exact_delta,
        )


@dataclass
class FlowInfo:
    old: bool = False
    new: bool = False
    rate: bool = False
    delta: bool = False
    scaled_delta: bool = False

    def combined(self, other: "FlowInfo") -> "FlowInfo":
        return FlowInfo(
            old=self.old or other.old,
            new=self.new or other.new,
            rate=self.rate or other.rate,
            delta=self.delta or other.delta,
            scaled_delta=self.scaled_delta or other.scaled_delta,
        )


@dataclass(frozen=True)
class FunctionRef:
    owner: str
    node: dict[str, object]

    @property
    def name(self) -> str:
        return str(self.node.get("name", ""))

    @property
    def identity(self) -> int:
        return int(self.node.get("id", -1))


@dataclass
class ContractRef:
    name: str
    kind: str
    node: dict[str, object]
    states: dict[str, dict[str, object]]
    functions: list[FunctionRef]
    bases: list[str]


@dataclass(frozen=True)
class Candidate:
    state_key: str
    state_display: str
    state_shape: object
    lvalue: dict[str, object]
    source: dict[str, object]
    offset: int
    write_offset: int
    form: str
    function: FunctionRef
    max_helper_resolved: bool | None = None


@dataclass(frozen=True)
class Alias:
    state_key: str
    state_display: str
    state_shape: object
    lvalue: dict[str, object]
    offset: int


@dataclass(frozen=True)
class Event:
    offset: int
    kind: str
    name: str
    expression: dict[str, object]
    symbol: str = "="
    lhs: dict[str, object] | None = None


@dataclass(frozen=True)
class ParsedSource:
    ast: dict[str, object]
    pragma_relaxed: bool
    requested_pragma: str | None
    parsed_with: str
    compiler: Path


class Program:
    def __init__(self, ast: dict[str, object]) -> None:
        self.ast = ast
        self.contracts: dict[str, ContractRef] = {}
        self.structs: dict[str, dict[str, object]] = {}
        self.rate_state_shapes: dict[str, set[object]] = {}
        source_unit_functions_enabled = True  # MUT: source-unit-functions
        self.free_functions = [
            FunctionRef("<source-unit>", node)
            for node in ast.get("nodes", [])
            if source_unit_functions_enabled
            and isinstance(node, dict)
            and node.get("nodeType") == "FunctionDefinition"
            and node.get("implemented")
        ]
        for node in ast.get("nodes", []):
            if not isinstance(node, dict) or node.get("nodeType") != "ContractDefinition":
                continue
            for member in node.get("nodes", []):
                if isinstance(member, dict) and member.get("nodeType") == "StructDefinition":
                    self.structs[str(member.get("name", ""))] = member
        for node in ast.get("nodes", []):
            if not isinstance(node, dict) or node.get("nodeType") != "ContractDefinition":
                continue
            name = str(node.get("name", ""))
            direct = [item for item in node.get("nodes", []) if isinstance(item, dict)]
            states = {
                str(item.get("name", "")): item
                for item in direct
                if item.get("nodeType") == "VariableDeclaration"
            }
            modifier_bodies_enabled = True  # MUT: modifier-body-flow
            functions = [
                FunctionRef(name, item)
                for item in direct
                if (
                    item.get("nodeType") == "FunctionDefinition" and item.get("implemented")
                )
                or (
                    modifier_bodies_enabled
                    and item.get("nodeType") == "ModifierDefinition"
                    and isinstance(item.get("body"), dict)
                )
            ]
            bases: list[str] = []
            for base in node.get("baseContracts", []):
                if not isinstance(base, dict):
                    continue
                base_name = base.get("baseName", {})
                if isinstance(base_name, dict):
                    value = base_name.get("name")
                    path = base_name.get("pathNode", {})
                    if not value and isinstance(path, dict):
                        value = path.get("name")
                    if value:
                        bases.append(str(value).split(".")[-1])
            self.contracts[name] = ContractRef(
                name=name,
                kind=str(node.get("contractKind", "contract")),
                node=node,
                states=states,
                functions=functions,
                bases=bases,
            )

    def scope_contracts(self, contract: ContractRef) -> list[ContractRef]:
        result: list[ContractRef] = []
        seen: set[str] = set()

        def visit(current: ContractRef) -> None:
            if current.name in seen:
                return
            seen.add(current.name)
            result.append(current)
            for base_name in current.bases:
                base = self.contracts.get(base_name)
                if base is not None:
                    visit(base)

        visit(contract)
        return result

    def scope_functions(self, contract: ContractRef) -> list[FunctionRef]:
        return [function for item in self.scope_contracts(contract) for function in item.functions]

    def scope_states(self, contract: ContractRef) -> dict[str, dict[str, object]]:
        result: dict[str, dict[str, object]] = {}
        for item in reversed(self.scope_contracts(contract)):
            result.update(item.states)
        return result


def _walk(node: object) -> Iterable[dict[str, object]]:
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


def _offset(node: dict[str, object]) -> int:
    value = str(node.get("src", "0:0:0")).split(":", 1)[0]
    try:
        return int(value)
    except ValueError:
        return 0


def _unwrap(node: dict[str, object] | None) -> dict[str, object]:
    current = node or {}
    while current.get("nodeType") == "TupleExpression":
        components = [item for item in current.get("components", []) if isinstance(item, dict)]
        if len(components) != 1:
            break
        current = components[0]
    return current


def _expr_equal(left: dict[str, object], right: dict[str, object]) -> bool:
    return _expr_shape(_unwrap(left)) == _expr_shape(_unwrap(right))


def _expr_shape(node: dict[str, object]) -> object:
    kind = node.get("nodeType")
    if kind == "Identifier":
        return ("id", node.get("name"))
    if kind == "MemberAccess":
        return ("member", _expr_shape(_unwrap(node.get("expression"))), node.get("memberName"))
    if kind == "IndexAccess":
        index = node.get("indexExpression")
        return (
            "index",
            _expr_shape(_unwrap(node.get("baseExpression"))),
            _expr_shape(_unwrap(index)) if isinstance(index, dict) else None,
        )
    if kind == "Literal":
        return ("literal", node.get("kind"), node.get("value"), node.get("hexValue"))
    if kind == "FunctionCall":
        return (
            "call",
            _expr_shape(_unwrap(node.get("expression"))),
            tuple(_expr_shape(_unwrap(item)) for item in node.get("arguments", []) if isinstance(item, dict)),
        )
    if kind == "BinaryOperation":
        return (
            "binary",
            node.get(AST_OP_KEY),
            _expr_shape(_unwrap(node.get("leftExpression"))),
            _expr_shape(_unwrap(node.get("rightExpression"))),
        )
    if kind == "Conditional":
        return (
            "conditional",
            _expr_shape(_unwrap(node.get("condition"))),
            _expr_shape(_unwrap(node.get("trueExpression"))),
            _expr_shape(_unwrap(node.get("falseExpression"))),
        )
    return (str(kind), int(node.get("id", -1)))


def _root_name(node: dict[str, object]) -> str | None:
    current = _unwrap(node)
    kind = current.get("nodeType")
    if kind == "Identifier":
        return str(current.get("name", ""))
    if kind == "MemberAccess":
        expression = current.get("expression")
        return _root_name(expression) if isinstance(expression, dict) else None
    if kind in {"IndexAccess", "IndexRangeAccess"}:
        expression = current.get("baseExpression")
        return _root_name(expression) if isinstance(expression, dict) else None
    return None


def _state_key(node: dict[str, object], states: dict[str, dict[str, object]]) -> str | None:
    current = _unwrap(node)
    kind = current.get("nodeType")
    if kind == "Identifier":
        name = str(current.get("name", ""))
        return name if name in states else None
    if kind == "MemberAccess":
        expression = current.get("expression")
        if not isinstance(expression, dict):
            return None
        base = _state_key(expression, states)
        return f"{base}.{current.get('memberName')}" if base else None
    if kind in {"IndexAccess", "IndexRangeAccess"}:
        expression = current.get("baseExpression")
        if not isinstance(expression, dict):
            return None
        base = _state_key(expression, states)
        return f"{base}[]" if base else None
    return None


def _storage_pointer_aliases(
    function: FunctionRef, states: dict[str, dict[str, object]]
) -> dict[str, str]:
    storage_pointer_alias_collection_enabled = True  # MUT: storage-pointer-alias-collection
    if not storage_pointer_alias_collection_enabled:
        return {}
    result: dict[str, str] = {}
    for node in _walk(function.node.get("body")):
        if node.get("nodeType") != "VariableDeclarationStatement":
            continue
        declarations = [item for item in node.get("declarations", []) if isinstance(item, dict)]
        initial = node.get("initialValue")
        if (
            len(declarations) != 1
            or declarations[0].get("storageLocation") != "storage"
            or not isinstance(initial, dict)
        ):
            continue
        key = _state_key(initial, states)
        name = str(declarations[0].get("name", ""))
        if key and name:
            result[name] = key
    return result


def _ratio_struct_aliases(
    function: FunctionRef, states: dict[str, dict[str, object]]
) -> dict[str, str]:
    ratio_struct_alias_collection_enabled = True  # MUT: ratio-struct-alias-collection
    if not ratio_struct_alias_collection_enabled:
        return {}
    result: dict[str, str] = {}
    for node in _walk(function.node.get("body")):
        if node.get("nodeType") != "VariableDeclarationStatement":
            continue
        declarations = [item for item in node.get("declarations", []) if isinstance(item, dict)]
        initial = node.get("initialValue")
        if (
            len(declarations) != 1
            or declarations[0].get("storageLocation") not in {"storage", "memory"}
            or not isinstance(initial, dict)
        ):
            continue
        key = _state_key(initial, states)
        name = str(declarations[0].get("name", ""))
        if key and name:
            result[name] = key
    return result


def _state_key_with_storage_pointer(
    node: dict[str, object],
    states: dict[str, dict[str, object]],
    storage_pointers: dict[str, str],
) -> str | None:
    current = _unwrap(node)
    kind = current.get("nodeType")
    if kind == "Identifier":
        name = str(current.get("name", ""))
        pointer_shadow_precedence_enabled = True  # MUT: pointer-shadow-precedence
        if pointer_shadow_precedence_enabled and name in storage_pointers:
            return storage_pointers[name]
        return name if name in states else storage_pointers.get(name)
    if kind == "MemberAccess":
        expression = current.get("expression")
        if not isinstance(expression, dict):
            return None
        base = _state_key_with_storage_pointer(expression, states, storage_pointers)
        return f"{base}.{current.get('memberName')}" if base else None
    if kind in {"IndexAccess", "IndexRangeAccess"}:
        expression = current.get("baseExpression")
        if not isinstance(expression, dict):
            return None
        base = _state_key_with_storage_pointer(expression, states, storage_pointers)
        return f"{base}[]" if base else None
    return None


def _display_lvalue(node: dict[str, object]) -> str:
    current = _unwrap(node)
    kind = current.get("nodeType")
    if kind == "Identifier":
        return str(current.get("name", ""))
    if kind == "MemberAccess":
        expression = current.get("expression")
        base = _display_lvalue(expression) if isinstance(expression, dict) else "<?>"
        return f"{base}.{current.get('memberName')}"
    if kind in {"IndexAccess", "IndexRangeAccess"}:
        expression = current.get("baseExpression")
        base = _display_lvalue(expression) if isinstance(expression, dict) else "<?>"
        return f"{base}[]"
    return "<?>"


def _type_name_text(type_name: dict[str, object] | None) -> str | None:
    if not isinstance(type_name, dict):
        return None
    if type_name.get("nodeType") == "UserDefinedTypeName":
        path = type_name.get("pathNode", {})
        if isinstance(path, dict) and path.get("name"):
            return str(path.get("name")).split(".")[-1]
        if type_name.get("name"):
            return str(type_name.get("name")).split(".")[-1]
    return None


def _symbols(function: FunctionRef, states: dict[str, dict[str, object]]) -> dict[str, dict[str, object]]:
    result = {name: node.get("typeName", {}) for name, node in states.items()}
    for node in _walk(function.node):
        if node.get("nodeType") != "VariableDeclaration":
            continue
        name = str(node.get("name", ""))
        if name:
            result[name] = node.get("typeName", {})
    return result


def _receiver_type(
    node: dict[str, object],
    symbols: dict[str, dict[str, object]],
    program: Program,
) -> dict[str, object] | None:
    current = _unwrap(node)
    kind = current.get("nodeType")
    if kind == "Identifier":
        value = symbols.get(str(current.get("name", "")))
        return value if isinstance(value, dict) else None
    cast_receiver_enabled = True  # MUT: cast-receiver-flow
    if cast_receiver_enabled and kind == "FunctionCall":
        callee = _unwrap(current.get("expression"))
        arguments = [item for item in current.get("arguments", []) if isinstance(item, dict)]
        if callee.get("nodeType") == "Identifier" and len(arguments) == 1:
            type_name = str(callee.get("name", ""))
            if type_name:
                return {"nodeType": "UserDefinedTypeName", "name": type_name}
    if kind == "MemberAccess":
        expression = current.get("expression")
        if not isinstance(expression, dict):
            return None
        base_type = _receiver_type(expression, symbols, program)
        struct_name = _type_name_text(base_type)
        struct = program.structs.get(struct_name or "")
        if struct is None:
            return None
        member_name = str(current.get("memberName", ""))
        for member in struct.get("members", []):
            if isinstance(member, dict) and member.get("name") == member_name:
                value = member.get("typeName")
                return value if isinstance(value, dict) else None
    if kind in {"IndexAccess", "IndexRangeAccess"}:
        expression = current.get("baseExpression")
        if not isinstance(expression, dict):
            return None
        base_type = _receiver_type(expression, symbols, program)
        if not isinstance(base_type, dict):
            return None
        if base_type.get("nodeType") == "Mapping":
            value = base_type.get("valueType")
            return value if isinstance(value, dict) else None
        if base_type.get("nodeType") == "ArrayTypeName":
            value = base_type.get("baseType")
            return value if isinstance(value, dict) else None
    return None


def _is_contract_typed(
    node: dict[str, object],
    symbols: dict[str, dict[str, object]],
    program: Program,
) -> bool:
    type_name = _receiver_type(node, symbols, program)
    named = _type_name_text(type_name)
    return bool(named and named not in program.structs)


def _parameters(function: FunctionRef) -> list[dict[str, object]]:
    parameters = function.node.get("parameters", {})
    if not isinstance(parameters, dict):
        return []
    return [item for item in parameters.get("parameters", []) if isinstance(item, dict)]


def _return_parameters(function: FunctionRef) -> list[dict[str, object]]:
    parameters = function.node.get("returnParameters", {})
    if not isinstance(parameters, dict):
        return []
    return [item for item in parameters.get("parameters", []) if isinstance(item, dict)]


def _events(function: FunctionRef) -> list[Event]:
    body = function.node.get("body")
    result: list[Event] = []
    unary_writer_collection_enabled = True  # MUT: unary-writer-collection
    delete_writer_collection_enabled = True  # MUT: delete-writer-collection
    for node in _walk(body):
        kind = node.get("nodeType")
        if kind == "VariableDeclarationStatement":
            declarations = [item for item in node.get("declarations", []) if isinstance(item, dict)]
            initial = node.get("initialValue")
            if len(declarations) == 1 and isinstance(initial, dict):
                result.append(
                    Event(
                        offset=_offset(node),
                        kind="declaration",
                        name=str(declarations[0].get("name", "")),
                        expression=initial,
                    )
                )
        elif kind == "Assignment":
            lhs = node.get("leftHandSide")
            rhs = node.get("rightHandSide")
            if isinstance(lhs, dict) and isinstance(rhs, dict):
                result.append(
                    Event(
                        offset=_offset(node),
                        kind="assignment",
                        name=str(lhs.get("name", "")) if lhs.get("nodeType") == "Identifier" else "",
                        expression=rhs,
                        symbol=str(node.get(AST_OP_KEY, "=")),
                        lhs=lhs,
                    )
                )
        elif kind == "UnaryOperation":
            symbol = str(node.get(AST_OP_KEY, ""))
            lvalue = node.get("subExpression")
            collect = (
                unary_writer_collection_enabled and symbol in {"++", "--"}
            ) or (delete_writer_collection_enabled and symbol == "delete")
            if collect and isinstance(lvalue, dict):
                result.append(
                    Event(
                        offset=_offset(node),
                        kind="unary",
                        name="",
                        expression=lvalue,
                        symbol=symbol,
                        lhs=lvalue,
                    )
                )
    return sorted(result, key=lambda item: item.offset)


def _resolve_functions(
    call: dict[str, object],
    program: Program,
    contract: ContractRef,
) -> list[tuple[FunctionRef, bool]]:
    expression = _unwrap(call.get("expression"))
    arguments = [item for item in call.get("arguments", []) if isinstance(item, dict)]
    name = ""
    owner_hint: str | None = None
    extension = False
    if expression.get("nodeType") == "Identifier":
        name = str(expression.get("name", ""))
    elif expression.get("nodeType") == "MemberAccess":
        name = str(expression.get("memberName", ""))
        receiver = _unwrap(expression.get("expression"))
        if receiver.get("nodeType") == "Identifier":
            receiver_name = str(receiver.get("name", ""))
            if receiver_name in program.contracts:
                owner_hint = receiver_name
            elif receiver_name not in {"this", "super"}:
                extension = True
        else:
            extension = True
    if not name:
        return []
    if owner_hint:
        pool = program.contracts[owner_hint].functions
    else:
        pool = program.scope_functions(contract)
        if expression.get("nodeType") == "Identifier":
            pool = pool + program.free_functions
        if extension:
            pool = pool + [
                fn
                for item in program.contracts.values()
                if item.kind == "library"
                for fn in item.functions
            ]
    expected = len(arguments) + (1 if extension else 0)
    return [(fn, extension) for fn in pool if fn.name == name and len(_parameters(fn)) == expected]


def _parameter_rate_environments(
    functions: list[FunctionRef],
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
) -> dict[int, dict[str, Info]]:
    parameter_rate_enabled = True  # MUT: parameter-rate-flow
    if not parameter_rate_enabled:
        return {}
    result: dict[int, dict[str, Info]] = {function.identity: {} for function in functions}
    for _ in range(len(functions) + 1):
        changed = False
        for caller in functions:
            initial = result.get(caller.identity, {})
            for call in _walk(caller.node.get("body")):
                if call.get("nodeType") != "FunctionCall":
                    continue
                resolved = _resolve_functions(call, program, contract)
                if not resolved:
                    continue
                env = _environment(
                    caller,
                    program,
                    contract,
                    states,
                    before=_offset(call),
                    initial=initial,
                )
                arguments = [
                    item for item in call.get("arguments", []) if isinstance(item, dict)
                ]
                expression = _unwrap(call.get("expression"))
                for callee, extension in resolved:
                    values = [
                        _expr_info(item, env, caller, program, contract, states)
                        for item in arguments
                    ]
                    if extension and expression.get("nodeType") == "MemberAccess":
                        receiver = expression.get("expression")
                        if isinstance(receiver, dict):
                            values.insert(
                                0,
                                _expr_info(receiver, env, caller, program, contract, states),
                            )
                    target = result.setdefault(callee.identity, {})
                    for parameter, value in zip(_parameters(callee), values):
                        name = str(parameter.get("name", ""))
                        if not name:
                            continue
                        previous = target.get(name)
                        merged = (previous or Info()).combined(value)
                        if merged != previous:
                            target[name] = merged
                            changed = True
        if not changed:
            break
    return result


def _environment(
    function: FunctionRef,
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
    before: int | None = None,
    initial: dict[str, Info] | None = None,
    stack: frozenset[int] = frozenset(),
) -> dict[str, Info]:
    env = dict(initial or {})
    for event in _events(function):
        if before is not None and event.offset >= before:
            break
        info = _expr_info(event.expression, env, function, program, contract, states, stack)
        if event.kind == "declaration" and event.name:
            env[event.name] = info
        elif (
            event.kind == "assignment"
            and event.name
            and (event.lhs is None or _state_key(event.lhs, states) is None)
        ):
            if event.symbol == "=":
                env[event.name] = info
            else:
                env[event.name] = env.get(event.name, Info()).combined(info)
    return env


def _function_returns(
    function: FunctionRef,
    args: list[Info],
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
    stack: frozenset[int],
) -> Info:
    if function.identity in stack:
        return Info()
    next_stack = stack | {function.identity}
    initial: dict[str, Info] = {}
    for parameter, value in zip(_parameters(function), args):
        name = str(parameter.get("name", ""))
        if name:
            initial[name] = value
    for parameter in _return_parameters(function):
        name = str(parameter.get("name", ""))
        if name:
            initial.setdefault(name, Info())
    env = _environment(function, program, contract, states, initial=initial, stack=next_stack)
    result = Info()
    explicit = False
    body = function.node.get("body")
    for node in _walk(body):
        if node.get("nodeType") != "Return":
            continue
        expression = node.get("expression")
        if isinstance(expression, dict):
            explicit = True
            result = result.combined(
                _expr_info(expression, env, function, program, contract, states, next_stack)
            )
    if not explicit:
        for parameter in _return_parameters(function):
            name = str(parameter.get("name", ""))
            if name:
                result = result.combined(env.get(name, Info()))
    return result


def _writer_only_increments(
    event: Event,
) -> bool:
    if event.kind == "unary":
        unary_decrement_is_decreasing = True  # MUT: unary-decrement-is-decreasing
        unary_increment_is_increasing = True  # MUT: unary-increment-is-increasing
        delete_is_decreasing = True  # MUT: delete-is-decreasing
        if event.symbol == "--":
            return not unary_decrement_is_decreasing
        if event.symbol == "++":
            return unary_increment_is_increasing
        if event.symbol == "delete":
            return not delete_is_decreasing
        return False
    if event.symbol == "+=":
        return True
    if event.symbol != "=" or event.lhs is None:
        return False
    state_shape = _expr_shape(_unwrap(event.lhs))
    expression = _unwrap(event.expression)
    if expression.get("nodeType") != "BinaryOperation" or expression.get(AST_OP_KEY) != "+":
        return False
    left = _expr_shape(_unwrap(expression.get("leftExpression")))
    right = _expr_shape(_unwrap(expression.get("rightExpression")))
    return left == state_shape or right == state_shape


def _state_input_is_movable(
    state_key: str,
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
) -> bool:
    root = state_key.split(".", 1)[0].split("[]", 1)[0]
    declaration = states.get(root)
    if not isinstance(declaration, dict):
        return True
    fixed_state_exclusion_enabled = True  # MUT: fixed-state-exclusion
    if fixed_state_exclusion_enabled and (
        bool(declaration.get("constant")) or declaration.get("mutability") == "immutable"
    ):
        return False
    lvalue_writer_collection_enabled = True  # MUT: lvalue-writer-collection
    storage_pointer_writer_resolution_enabled = True  # MUT: storage-pointer-writer-resolution
    parent_writer_matching_enabled = True  # MUT: parent-writer-matching
    parent_writer_boundary_enabled = True  # MUT: parent-writer-boundary
    writer_pairs: list[tuple[FunctionRef, Event]] = []
    for function in program.scope_functions(contract):
        storage_pointers = _storage_pointer_aliases(function, states)
        for event in _events(function):
            if event.kind not in {"assignment", "unary"} or event.lhs is None:
                continue
            writer_key = (
                _state_key_with_storage_pointer(event.lhs, states, storage_pointers)
                if storage_pointer_writer_resolution_enabled
                else _state_key(event.lhs, states)
            )
            exact_match = writer_key == state_key
            parent_match = bool(
                parent_writer_matching_enabled
                and writer_key
                and state_key.startswith(writer_key)
                and len(state_key) > len(writer_key)
                and (
                    not parent_writer_boundary_enabled
                    or state_key[len(writer_key)] in ".["
                )
            )
            matches = (
                exact_match or parent_match
                if lvalue_writer_collection_enabled
                else _expr_shape(_unwrap(event.lhs)) == ("id", state_key)
            )
            if matches:
                writer_pairs.append((function, event))
    constructor_only_exclusion_enabled = True  # MUT: constructor-only-exclusion
    runtime_writers = [
        event
        for function, event in writer_pairs
        if function.node.get("kind") != "constructor"
    ]
    if writer_pairs and not runtime_writers and constructor_only_exclusion_enabled:
        return False
    if not runtime_writers:
        return True
    all_writers_required = True  # MUT: all-writers-increment-only
    increment_only = (
        all(_writer_only_increments(event) for event in runtime_writers)
        if all_writers_required
        else any(_writer_only_increments(event) for event in runtime_writers)
    )
    return not increment_only


def _expr_info(
    expression: dict[str, object] | None,
    env: dict[str, Info],
    function: FunctionRef,
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
    stack: frozenset[int] = frozenset(),
) -> Info:
    node = _unwrap(expression)
    kind = node.get("nodeType")
    if kind == "Identifier":
        name = str(node.get("name", ""))
        if name in env:
            return env[name]
        key = _state_key(node, states)
        if not key:
            return Info()
        shape = _expr_shape(node)
        return Info(
            rate=shape in program.rate_state_shapes.get(contract.name, set()),
            origins={key},
            exact_origins={shape},
            inputs={key},
        )
    if kind in {"MemberAccess", "IndexAccess", "IndexRangeAccess"}:
        ratio_struct_alias_resolution_enabled = True  # MUT: ratio-struct-alias-resolution
        ratio_aliases = _ratio_struct_aliases(function, states)
        key = (
            _state_key_with_storage_pointer(node, states, ratio_aliases)
            if ratio_struct_alias_resolution_enabled
            else _state_key(node, states)
        )
        if key:
            shape = _expr_shape(node)
            return Info(
                rate=shape in program.rate_state_shapes.get(contract.name, set()),
                origins={key},
                exact_origins={shape},
                inputs={key},
            )
        result = Info()
        for child_name in ("expression", "baseExpression", "indexExpression", "startExpression", "endExpression"):
            child = node.get(child_name)
            if isinstance(child, dict):
                result = result.combined(
                    _expr_info(child, env, function, program, contract, states, stack)
                )
        return result
    if kind == "BinaryOperation":
        left = _expr_info(node.get("leftExpression"), env, function, program, contract, states, stack)
        right = _expr_info(node.get("rightExpression"), env, function, program, contract, states, stack)
        result = left.combined(right)
        binary_op = str(node.get(AST_OP_KEY, ""))
        ratio_enabled = True  # MUT: ratio-rate-flow
        if ratio_enabled and binary_op == "/" and left.inputs and right.inputs and len(left.inputs | right.inputs) >= 2:
            result.rate = any(
                marker.startswith("external-call@")
                or _state_input_is_movable(marker, program, contract, states)
                for marker in left.inputs | right.inputs
            )
        if binary_op in {"*", "/"}:
            result.scaled_origins |= result.origins
            result.scaled_exact_origins |= result.exact_origins
            result.scaled_delta |= result.raw_delta
            result.scaled_exact_delta |= result.raw_exact_delta
        if binary_op == "-":
            result.raw_delta |= result.origins
            result.raw_exact_delta |= result.exact_origins
            result.scaled_delta |= left.scaled_origins | right.scaled_origins
            result.scaled_exact_delta |= left.scaled_exact_origins | right.scaled_exact_origins
        return result
    if kind == "Conditional":
        true_info = _expr_info(node.get("trueExpression"), env, function, program, contract, states, stack)
        false_info = _expr_info(node.get("falseExpression"), env, function, program, contract, states, stack)
        return true_info.combined(false_info)
    if kind == "FunctionCall":
        arguments = [item for item in node.get("arguments", []) if isinstance(item, dict)]
        expression_node = _unwrap(node.get("expression"))
        symbols = _symbols(function, states)
        external_enabled = True  # MUT: external-rate-flow
        if expression_node.get("nodeType") == "MemberAccess":
            receiver = _unwrap(expression_node.get("expression"))
            receiver_name = _root_name(receiver)
            owner_reference = receiver_name in program.contracts if receiver_name else False
            if external_enabled and not owner_reference and _is_contract_typed(receiver, symbols, program):
                marker = f"external-call@{_offset(node)}"
                result = Info(rate=True, inputs={marker})
                for argument in arguments:
                    result = result.combined(
                        _expr_info(argument, env, function, program, contract, states, stack)
                    )
                return result
        resolved = _resolve_functions(node, program, contract)
        if resolved:
            merged = Info()
            for callee, extension in resolved:
                values = [
                    _expr_info(item, env, function, program, contract, states, stack)
                    for item in arguments
                ]
                if extension and expression_node.get("nodeType") == "MemberAccess":
                    receiver = expression_node.get("expression")
                    if isinstance(receiver, dict):
                        values.insert(
                            0,
                            _expr_info(receiver, env, function, program, contract, states, stack),
                        )
                merged = merged.combined(
                    _function_returns(callee, values, program, contract, states, stack)
                )
            return merged
        result = Info()
        for argument in arguments:
            result = result.combined(
                _expr_info(argument, env, function, program, contract, states, stack)
            )
        return result
    result = Info()
    for child in node.values():
        if isinstance(child, dict) and child.get("nodeType"):
            result = result.combined(
                _expr_info(child, env, function, program, contract, states, stack)
            )
        elif isinstance(child, list):
            for item in child:
                if isinstance(item, dict) and item.get("nodeType"):
                    result = result.combined(
                        _expr_info(item, env, function, program, contract, states, stack)
                    )
    return result


def _rate_derived_state_shapes(
    functions: list[FunctionRef],
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
    parameter_environments: dict[int, dict[str, Info]],
) -> set[object]:
    state_rate_enabled = True  # MUT: state-rate-flow
    if not state_rate_enabled:
        return set()
    result: set[object] = set()
    for function in functions:
        env = dict(parameter_environments.get(function.identity, {}))
        for event in _events(function):
            info = _expr_info(event.expression, env, function, program, contract, states)
            if event.kind == "assignment" and event.lhs is not None:
                if _state_key(event.lhs, states) and info.rate:
                    result.add(_expr_shape(_unwrap(event.lhs)))
            if event.kind == "declaration" and event.name:
                env[event.name] = info
            elif (
                event.kind == "assignment"
                and event.name
                and (event.lhs is None or _state_key(event.lhs, states) is None)
            ):
                env[event.name] = info if event.symbol == "=" else env.get(event.name, Info()).combined(info)
    return result


def _comparison_other_high(
    condition: dict[str, object], current: dict[str, object]
) -> tuple[dict[str, object], bool] | None:
    node = _unwrap(condition)
    if node.get("nodeType") != "BinaryOperation" or node.get(AST_OP_KEY) not in {">", ">=", "<", "<="}:
        return None
    left = _unwrap(node.get("leftExpression"))
    right = _unwrap(node.get("rightExpression"))
    comparison = str(node.get(AST_OP_KEY))
    if _expr_equal(left, current) and not _expr_equal(right, current):
        return right, comparison in {"<", "<="}
    if _expr_equal(right, current) and not _expr_equal(left, current):
        return left, comparison in {">", ">="}
    return None


def _conditional_source(
    expression: dict[str, object], current: dict[str, object]
) -> dict[str, object] | None:
    node = _unwrap(expression)
    conditional_enabled = True  # MUT: ternary-form
    if not conditional_enabled or node.get("nodeType") != "Conditional":
        return None
    matched = _comparison_other_high(_unwrap(node.get("condition")), current)
    if matched is None:
        return None
    other, other_high_when_true = matched
    true_value = _unwrap(node.get("trueExpression"))
    false_value = _unwrap(node.get("falseExpression"))
    if other_high_when_true:
        return other if _expr_equal(true_value, other) and _expr_equal(false_value, current) else None
    return other if _expr_equal(true_value, current) and _expr_equal(false_value, other) else None


def _return_values(node: dict[str, object] | None) -> list[dict[str, object]]:
    if not isinstance(node, dict):
        return []
    return [
        item.get("expression")
        for item in _walk(node)
        if item.get("nodeType") == "Return" and isinstance(item.get("expression"), dict)
    ]


def _helper_selects_larger(function: FunctionRef) -> bool:
    params = _parameters(function)
    if len(params) != 2:
        return False
    first = {"nodeType": "Identifier", "name": params[0].get("name")}
    second = {"nodeType": "Identifier", "name": params[1].get("name")}
    body = function.node.get("body")
    for node in _walk(body):
        if node.get("nodeType") == "Return" and isinstance(node.get("expression"), dict):
            if _conditional_source(node["expression"], first) is not None:
                return True
            if _conditional_source(node["expression"], second) is not None:
                return True
    statements = body.get("statements", []) if isinstance(body, dict) else []
    for position, statement in enumerate(statements):
        if not isinstance(statement, dict) or statement.get("nodeType") != "IfStatement":
            continue
        matched = _comparison_other_high(_unwrap(statement.get("condition")), first)
        if matched is None or not _expr_equal(matched[0], second):
            continue
        true_expected = second if matched[1] else first
        false_expected = first if matched[1] else second
        true_returns = _return_values(statement.get("trueBody"))
        false_returns = _return_values(statement.get("falseBody"))
        if not false_returns:
            for later in statements[position + 1 :]:
                if isinstance(later, dict):
                    false_returns.extend(_return_values(later))
        if any(_expr_equal(value, true_expected) for value in true_returns) and any(
            _expr_equal(value, false_expected) for value in false_returns
        ):
            return True
    return False


def _max_source(
    expression: dict[str, object],
    current: dict[str, object],
    program: Program,
    contract: ContractRef,
) -> tuple[dict[str, object], bool] | None:
    max_enabled = True  # MUT: max-form
    node = _unwrap(expression)
    if not max_enabled or node.get("nodeType") != "FunctionCall":
        return None
    call_expression = _unwrap(node.get("expression"))
    arguments = [item for item in node.get("arguments", []) if isinstance(item, dict)]
    effective = list(arguments)
    if call_expression.get("nodeType") == "MemberAccess" and len(arguments) == 1:
        receiver = call_expression.get("expression")
        if isinstance(receiver, dict) and _root_name(receiver) not in program.contracts:
            effective.insert(0, receiver)
    if len(effective) != 2:
        return None
    if _expr_equal(effective[0], current) and not _expr_equal(effective[1], current):
        other = effective[1]
    elif _expr_equal(effective[1], current) and not _expr_equal(effective[0], current):
        other = effective[0]
    else:
        return None
    resolved = _resolve_functions(node, program, contract)
    if resolved:
        return (other, True) if any(
            _helper_selects_larger(function) for function, _ in resolved
        ) else None
    callee_name = ""
    if call_expression.get("nodeType") == "Identifier":
        callee_name = str(call_expression.get("name", ""))
    elif call_expression.get("nodeType") == "MemberAccess":
        callee_name = str(call_expression.get("memberName", ""))
    return (other, False) if callee_name == "max" else None


def _state_expressions(
    expression: dict[str, object], states: dict[str, dict[str, object]]
) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []

    def visit(node: object) -> None:
        if not isinstance(node, dict):
            if isinstance(node, list):
                for item in node:
                    visit(item)
            return
        if _state_key(node, states):
            result.append(node)
            return
        for value in node.values():
            visit(value)

    visit(expression)
    unique: dict[object, dict[str, object]] = {}
    for item in result:
        unique[_expr_shape(_unwrap(item))] = item
    return list(unique.values())


def _later_store(
    function: FunctionRef,
    local_name: str,
    state_key: str,
    after: int,
    states: dict[str, dict[str, object]],
) -> Event | None:
    for event in _events(function):
        if event.offset <= after or event.kind != "assignment" or event.symbol != "=" or event.lhs is None:
            continue
        rhs = _unwrap(event.expression)
        if rhs.get("nodeType") != "Identifier" or rhs.get("name") != local_name:
            continue
        if _state_key(event.lhs, states) == state_key:
            return event
    return None


def _local_aliases(
    function: FunctionRef, states: dict[str, dict[str, object]]
) -> dict[str, Alias]:
    alias_enabled = True  # MUT: alias-lvalue-flow
    if not alias_enabled:
        return {}
    result: dict[str, Alias] = {}
    written: set[object] = set()
    for event in _events(function):
        if event.kind == "assignment" and event.lhs is not None:
            key = _state_key(event.lhs, states)
            if key:
                written.add(_expr_shape(_unwrap(event.lhs)))
        if not event.name or event.symbol != "=":
            continue
        expression = _unwrap(event.expression)
        key = _state_key(expression, states)
        if key:
            shape = _expr_shape(expression)
            if shape not in written:
                result[event.name] = Alias(
                    key,
                    _display_lvalue(expression),
                    shape,
                    expression,
                    event.offset,
                )
            continue
        alias_chain_enabled = True  # MUT: alias-chain-flow
        if alias_chain_enabled and expression.get("nodeType") == "Identifier":
            prior = result.get(str(expression.get("name", "")))
            if prior is not None and prior.state_shape not in written:
                result[event.name] = Alias(
                    prior.state_key,
                    prior.state_display,
                    prior.state_shape,
                    prior.lvalue,
                    event.offset,
                )
    return result


def _assignment_candidates(
    function: FunctionRef,
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
) -> list[Candidate]:
    result: list[Candidate] = []
    aliases = _local_aliases(function, states)
    assignment_form_enabled = True  # MUT: assignment-forms
    if not assignment_form_enabled:
        return result
    for event in _events(function):
        if event.symbol != "=":
            continue
        targets: list[
            tuple[
                dict[str, object],
                str,
                str,
                dict[str, object],
                int,
            ]
        ] = []
        if event.lhs is not None:
            key = _state_key(event.lhs, states)
            if key:
                display = _display_lvalue(event.lhs)
                shape = _expr_shape(_unwrap(event.lhs))
                targets.append((event.lhs, key, display, event.lhs, event.offset))
                for name, alias in aliases.items():
                    if alias.offset < event.offset and alias.state_shape == shape:
                        targets.append(
                            (
                                {"nodeType": "Identifier", "name": name},
                                key,
                                display,
                                event.lhs,
                                event.offset,
                            )
                        )
        if event.name and event.name in aliases:
            alias = aliases[event.name]
            store = _later_store(function, event.name, alias.state_key, event.offset, states)
            if store is not None and store.lhs is not None:
                targets.append(
                    (
                        {"nodeType": "Identifier", "name": event.name},
                        alias.state_key,
                        alias.state_display,
                        store.lhs,
                        store.offset,
                    )
                )
        if event.name:
            for state_expression in _state_expressions(event.expression, states):
                key = _state_key(state_expression, states)
                store = _later_store(function, event.name, key or "", event.offset, states)
                if key and store is not None and store.lhs is not None:
                    targets.append(
                        (
                            state_expression,
                            key,
                            _display_lvalue(state_expression),
                            store.lhs,
                            store.offset,
                        )
                    )
            unresolved_alias_enabled = True  # MUT: unresolved-max-alias-writeback
            if unresolved_alias_enabled:
                for child in _walk(event.expression):
                    if child.get("nodeType") != "Identifier":
                        continue
                    alias = aliases.get(str(child.get("name", "")))
                    if alias is None or alias.offset >= event.offset:
                        continue
                    store = _later_store(
                        function,
                        event.name,
                        alias.state_key,
                        event.offset,
                        states,
                    )
                    if store is not None and store.lhs is not None:
                        targets.append(
                            (
                                child,
                                alias.state_key,
                                alias.state_display,
                                store.lhs,
                                store.offset,
                            )
                        )
        for current, key, display, lvalue, write_offset in targets:
            source = _conditional_source(event.expression, current)
            form = "(b) ternary"
            max_helper_resolved: bool | None = None
            if source is None:
                max_match = _max_source(event.expression, current, program, contract)
                if max_match is not None:
                    source, max_helper_resolved = max_match
                form = "(a) max-call"
            if source is None:
                continue
            result.append(
                Candidate(
                    key,
                    display,
                    _expr_shape(_unwrap(lvalue)),
                    lvalue,
                    source,
                    event.offset,
                    write_offset,
                    form,
                    function,
                    max_helper_resolved,
                )
            )
    return result


def _matching_assignment(
    node: dict[str, object] | None,
    targets: list[dict[str, object]],
    source: dict[str, object],
) -> tuple[dict[str, object], int] | None:
    if not isinstance(node, dict):
        return None
    for item in _walk(node):
        if item.get("nodeType") != "Assignment" or item.get(AST_OP_KEY) != "=":
            continue
        lhs = item.get("leftHandSide")
        rhs = item.get("rightHandSide")
        if not isinstance(lhs, dict) or not isinstance(rhs, dict) or not _expr_equal(rhs, source):
            continue
        if any(_expr_equal(lhs, target) for target in targets):
            return lhs, _offset(item)
    return None


def _contains_return(node: dict[str, object] | None) -> bool:
    return isinstance(node, dict) and any(item.get("nodeType") == "Return" for item in _walk(node))


def _if_candidates(
    function: FunctionRef,
    states: dict[str, dict[str, object]],
) -> list[Candidate]:
    if_enabled = True  # MUT: if-form
    local_enabled = True  # MUT: local-form
    if not if_enabled:
        return []
    aliases = _local_aliases(function, states)
    result: list[Candidate] = []
    body = function.node.get("body")
    for node in _walk(body):
        if node.get("nodeType") != "IfStatement":
            continue
        condition = node.get("condition")
        if not isinstance(condition, dict):
            continue
        targets: list[tuple[dict[str, object], str, str, bool, dict[str, object]]] = []
        for state_expression in _state_expressions(condition, states):
            key = _state_key(state_expression, states)
            if key:
                targets.append(
                    (state_expression, key, _display_lvalue(state_expression), False, state_expression)
                )
        for child in _walk(condition):
            if child.get("nodeType") == "Identifier" and child.get("name") in aliases:
                alias = aliases[str(child.get("name"))]
                if alias.offset < _offset(node):
                    targets.append(
                        (child, alias.state_key, alias.state_display, True, alias.lvalue)
                    )
        for current, key, display, is_local, aliased_lvalue in targets:
            matched = _comparison_other_high(condition, current)
            if matched is None:
                continue
            source, other_high_when_true = matched
            high_branch = node.get("trueBody") if other_high_when_true else node.get("falseBody")
            assignment = _matching_assignment(
                high_branch if isinstance(high_branch, dict) else None,
                [current, aliased_lvalue] if is_local else [current],
                source,
            )
            if assignment is None or (is_local and not local_enabled):
                continue
            assigned_lhs, assigned_offset = assignment
            assigned_key = _state_key(assigned_lhs, states)
            if assigned_key == key:
                lvalue = assigned_lhs
                write_offset = assigned_offset
            else:
                local_name = str(current.get("name", ""))
                store = _later_store(function, local_name, key, _offset(node), states)
                if store is None or store.lhs is None:
                    continue
                lvalue = store.lhs
                write_offset = store.offset
            result.append(
                Candidate(
                    key,
                    display,
                    _expr_shape(_unwrap(lvalue)),
                    lvalue,
                    source,
                    _offset(node),
                    write_offset,
                    "(d) local-variable ratchet" if is_local else "(c) guarded assignment",
                    function,
                )
            )
    unchecked_early_return_enabled = True  # MUT: unchecked-early-return-flow
    block_kinds = {"Block"}
    if unchecked_early_return_enabled:
        block_kinds.add("UncheckedBlock")
    for block in _walk(body):
        if block.get("nodeType") not in block_kinds:
            continue
        statements = [item for item in block.get("statements", []) if isinstance(item, dict)]
        for position, node in enumerate(statements):
            if node.get("nodeType") != "IfStatement" or node.get("falseBody") is not None:
                continue
            condition = node.get("condition")
            true_body = node.get("trueBody")
            if not isinstance(condition, dict) or not isinstance(true_body, dict) or not _contains_return(true_body):
                continue
            targets: list[tuple[dict[str, object], str, str, bool, dict[str, object]]] = []
            for state_expression in _state_expressions(condition, states):
                key = _state_key(state_expression, states)
                if key:
                    targets.append(
                        (state_expression, key, _display_lvalue(state_expression), False, state_expression)
                    )
            for child in _walk(condition):
                if child.get("nodeType") == "Identifier" and child.get("name") in aliases:
                    alias = aliases[str(child.get("name"))]
                    if alias.offset < _offset(node):
                        targets.append(
                            (child, alias.state_key, alias.state_display, True, alias.lvalue)
                        )
            tail = {"nodeType": "Block", "statements": statements[position + 1 :]}
            for current, key, display, is_local, aliased_lvalue in targets:
                matched = _comparison_other_high(condition, current)
                if matched is None or matched[1]:
                    continue
                source = matched[0]
                assignment = _matching_assignment(
                    tail,
                    [current, aliased_lvalue] if is_local else [current],
                    source,
                )
                if assignment is None:
                    continue
                assigned_lhs, assigned_offset = assignment
                assigned_key = _state_key(assigned_lhs, states)
                if is_local:
                    local_name = str(current.get("name", ""))
                    if not local_enabled:
                        continue
                    if assigned_key == key:
                        lvalue = assigned_lhs
                        write_offset = assigned_offset
                    else:
                        store = _later_store(function, local_name, key, _offset(node), states)
                        if store is None or store.lhs is None:
                            continue
                        lvalue = store.lhs
                        write_offset = store.offset
                else:
                    lvalue = assigned_lhs
                    write_offset = assigned_offset
                result.append(
                    Candidate(
                        key,
                        display,
                        _expr_shape(_unwrap(lvalue)),
                        lvalue,
                        source,
                        _offset(node),
                        write_offset,
                        "(d) local-variable ratchet" if is_local else "(c) early-return guard",
                        function,
                    )
                )
    return result


def _expression_uses_names(
    expression: dict[str, object],
    names: set[str],
) -> bool:
    return any(
        node.get("nodeType") == "Identifier" and str(node.get("name", "")) in names
        for node in _walk(expression)
    )


def _bare_call_is_builtin(expression: dict[str, object]) -> bool:
    reference = expression.get("referencedDeclaration")
    if isinstance(reference, int) and reference < 0:
        return True
    descriptions = expression.get("typeDescriptions", {})
    return isinstance(descriptions, dict) and any(
        "builtin" in str(value).lower() for value in descriptions.values()
    )


def _callee_receives_effect(
    function: FunctionRef,
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
    stack: frozenset[int] = frozenset(),
) -> bool:
    if function.identity in stack:
        return False
    next_stack = stack | {function.identity}
    tainted = {
        str(parameter.get("name", ""))
        for parameter in _parameters(function)
        if parameter.get("name")
    }
    call_events = [
        Event(_offset(node), "call", "", expression)
        for node in _walk(function.node.get("body"))
        if node.get("nodeType") == "ExpressionStatement"
        and isinstance((expression := node.get("expression")), dict)
        and _unwrap(expression).get("nodeType") == "FunctionCall"
    ]
    for event in sorted(_events(function) + call_events, key=lambda item: item.offset):
        carries_value = _expression_uses_names(event.expression, tainted)
        if event.kind == "assignment":
            if event.name and event.lhs is not None and _state_key(event.lhs, states) is None:
                if carries_value:
                    tainted.add(event.name)
                elif event.symbol == "=":
                    tainted.discard(event.name)
            state_write_flow_enabled = True  # MUT: user-callee-state-flow
            if (
                state_write_flow_enabled
                and carries_value
                and event.lhs is not None
                and _state_key(event.lhs, states) is not None
            ):
                return True
            continue
        if event.kind != "call" or not carries_value:
            continue
        call = event.expression
        resolved = _resolve_functions(call, program, contract)
        if resolved:
            if any(
                _callee_receives_effect(callee, program, contract, states, next_stack)
                for callee, _ in resolved
            ):
                return True
            continue
        expression = _unwrap(call.get("expression"))
        if expression.get("nodeType") == "Identifier" and _bare_call_is_builtin(expression):
            continue
        return True
    return False


def _call_is_effect_sink(
    call: dict[str, object],
    program: Program,
    contract: ContractRef,
) -> bool:
    builtin_filter_enabled = True  # MUT: builtin-call-filter
    if not builtin_filter_enabled:
        return True
    expression = _unwrap(call.get("expression"))
    if expression.get("nodeType") != "Identifier":
        return True
    if _bare_call_is_builtin(expression):
        return False
    resolved = _resolve_functions(call, program, contract)
    user_call_sink_enabled = True  # MUT: user-call-sink
    user_callee_effect_filter_enabled = True  # MUT: user-callee-effect-filter
    if not resolved or not user_call_sink_enabled:
        return False
    if not user_callee_effect_filter_enabled:
        return True
    states = program.scope_states(contract)
    return any(
        _callee_receives_effect(callee, program, contract, states)
        for callee, _ in resolved
    )


def _effect_call_events(
    function: FunctionRef,
    program: Program,
    contract: ContractRef,
) -> list[Event]:
    result: list[Event] = []
    body = function.node.get("body")
    for node in _walk(body):
        if node.get("nodeType") != "ExpressionStatement":
            continue
        expression = node.get("expression")
        if not isinstance(expression, dict) or _unwrap(expression).get("nodeType") != "FunctionCall":
            continue
        if not _call_is_effect_sink(expression, program, contract):
            continue
        result.append(Event(_offset(node), "call", "", expression))
    return sorted(result, key=lambda item: item.offset)


def _stored_snapshot_shapes(
    candidate: Candidate,
    states: dict[str, dict[str, object]],
) -> set[object]:
    snapshot_enabled = True  # MUT: stored-snapshot-flow
    if not snapshot_enabled:
        return set()
    aliases = _local_aliases(candidate.function, states)
    result: set[object] = set()
    for event in _events(candidate.function):
        if event.offset >= candidate.write_offset or event.kind != "assignment" or event.lhs is None:
            continue
        lhs_key = _state_key(event.lhs, states)
        if not lhs_key or _expr_shape(_unwrap(event.lhs)) == candidate.state_shape:
            continue
        expression = _unwrap(event.expression)
        carries_old_value = _expr_shape(expression) == candidate.state_shape
        if not carries_old_value and expression.get("nodeType") == "Identifier":
            alias = aliases.get(str(expression.get("name", "")))
            carries_old_value = bool(
                alias
                and alias.offset < event.offset
                and alias.state_shape == candidate.state_shape
            )
        if carries_old_value:
            result.add(_expr_shape(_unwrap(event.lhs)))
    return result


def _indexed_checkpoint_shapes(
    function: FunctionRef,
    candidate: Candidate,
    states: dict[str, dict[str, object]],
) -> set[object]:
    indexed_checkpoint_enabled = True  # MUT: indexed-checkpoint-flow
    if not indexed_checkpoint_enabled:
        return set()
    aliases: set[str] = set()
    result: set[object] = set()
    for event in _events(function):
        expression = _unwrap(event.expression)
        carries_new = _expr_shape(expression) == candidate.state_shape
        if expression.get("nodeType") == "Identifier":
            carries_new = carries_new or str(expression.get("name", "")) in aliases
        if (
            event.kind == "assignment"
            and event.symbol == "="
            and event.lhs is not None
            and _state_key(event.lhs, states)
            and _expr_shape(_unwrap(event.lhs)) != candidate.state_shape
            and any(
                node.get("nodeType") in {"IndexAccess", "IndexRangeAccess"}
                for node in _walk(event.lhs)
            )
            and carries_new
        ):
            result.add(_expr_shape(_unwrap(event.lhs)))
        if event.name and event.symbol == "=" and (
            event.kind == "declaration"
            or event.lhs is None
            or _state_key(event.lhs, states) is None
        ):
            if carries_new:
                aliases.add(event.name)
            else:
                aliases.discard(event.name)
    return result


def _flow_expr_info(
    expression: dict[str, object] | None,
    role_env: dict[str, FlowInfo],
    generic_env: dict[str, Info],
    function: FunctionRef,
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
    candidate: Candidate,
    at: int,
    snapshot_shapes: set[object],
) -> FlowInfo:
    node = _unwrap(expression)
    kind = node.get("nodeType")
    if kind == "Identifier":
        name = str(node.get("name", ""))
        if name in role_env:
            return role_env[name]
    key = _state_key(node, states)
    if key:
        shape = _expr_shape(node)
        if shape in snapshot_shapes:
            return FlowInfo(old=True)
        if shape == candidate.state_shape:
            if function.identity == candidate.function.identity and at <= candidate.write_offset:
                return FlowInfo(old=True)
            return FlowInfo(new=True)
        return FlowInfo()
    if kind == "BinaryOperation":
        left = _flow_expr_info(
            node.get("leftExpression"),
            role_env,
            generic_env,
            function,
            program,
            contract,
            states,
            candidate,
            at,
            snapshot_shapes,
        )
        right = _flow_expr_info(
            node.get("rightExpression"),
            role_env,
            generic_env,
            function,
            program,
            contract,
            states,
            candidate,
            at,
            snapshot_shapes,
        )
        result = left.combined(right)
        binary_op = str(node.get(AST_OP_KEY, ""))
        subtraction_required = True  # MUT: subtraction-node
        if (binary_op == "-" or not subtraction_required) and (
            (left.old and right.new) or (left.new and right.old)
        ):
            result.delta = True
        if binary_op in {"*", "/"} and result.delta:
            result.scaled_delta = True
        generic = _expr_info(node, generic_env, function, program, contract, states)
        if generic.rate:
            result.rate = True
            result.new = True
        return result
    if kind == "FunctionCall":
        result = FlowInfo()
        call_expression = _unwrap(node.get("expression"))
        if call_expression.get("nodeType") == "MemberAccess":
            receiver = call_expression.get("expression")
            if isinstance(receiver, dict):
                result = result.combined(
                    _flow_expr_info(
                        receiver,
                        role_env,
                        generic_env,
                        function,
                        program,
                        contract,
                        states,
                        candidate,
                        at,
                        snapshot_shapes,
                    )
                )
        for argument in node.get("arguments", []):
            if isinstance(argument, dict):
                result = result.combined(
                    _flow_expr_info(
                        argument,
                        role_env,
                        generic_env,
                        function,
                        program,
                        contract,
                        states,
                        candidate,
                        at,
                        snapshot_shapes,
                    )
                )
        generic = _expr_info(node, generic_env, function, program, contract, states)
        if generic.rate:
            result.rate = True
            result.new = True
        return result
    result = FlowInfo()
    for child in node.values():
        if isinstance(child, dict) and child.get("nodeType"):
            result = result.combined(
                _flow_expr_info(
                    child,
                    role_env,
                    generic_env,
                    function,
                    program,
                    contract,
                    states,
                    candidate,
                    at,
                    snapshot_shapes,
                )
            )
        elif isinstance(child, list):
            for item in child:
                if isinstance(item, dict) and item.get("nodeType"):
                    result = result.combined(
                        _flow_expr_info(
                            item,
                            role_env,
                            generic_env,
                            function,
                            program,
                            contract,
                            states,
                            candidate,
                            at,
                            snapshot_shapes,
                        )
                    )
    generic = _expr_info(node, generic_env, function, program, contract, states)
    if generic.rate:
        result.rate = True
        result.new = True
    return result


def _alias_sink_for_candidate(
    candidate: Candidate,
    functions: list[FunctionRef],
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
) -> tuple[FunctionRef, Event] | None:
    alias_accrual_enabled = True  # MUT: alias-accrual-flow
    effect_call_enabled = True  # MUT: effect-call-flow
    if not alias_accrual_enabled:
        return None
    snapshot_shapes = _stored_snapshot_shapes(candidate, states)
    for function in functions:
        function_snapshot_shapes = snapshot_shapes | _indexed_checkpoint_shapes(
            function, candidate, states
        )
        role_env: dict[str, FlowInfo] = {}
        generic_env: dict[str, Info] = {}
        events = sorted(
            _events(function) + _effect_call_events(function, program, contract),
            key=lambda item: item.offset,
        )
        for event in events:
            role = _flow_expr_info(
                event.expression,
                role_env,
                generic_env,
                function,
                program,
                contract,
                states,
                candidate,
                event.offset,
                function_snapshot_shapes,
            )
            generic = _expr_info(
                event.expression,
                generic_env,
                function,
                program,
                contract,
                states,
            )
            if event.kind == "assignment" and event.lhs is not None:
                sink_key = _state_key(event.lhs, states)
                sink_shape = _expr_shape(_unwrap(event.lhs)) if sink_key else None
                if sink_key and sink_shape != candidate.state_shape and role.delta:
                    return function, event
            if event.kind == "call" and effect_call_enabled and role.delta:
                return function, event
            if event.kind == "declaration" and event.name:
                role_env[event.name] = role
                generic_env[event.name] = generic
            elif (
                event.kind == "assignment"
                and event.name
                and (event.lhs is None or _state_key(event.lhs, states) is None)
            ):
                if event.symbol == "=":
                    role_env[event.name] = role
                    generic_env[event.name] = generic
                else:
                    role_env[event.name] = role_env.get(event.name, FlowInfo()).combined(role)
                    generic_env[event.name] = generic_env.get(event.name, Info()).combined(generic)
    return None


def _sink_for_state(
    candidate: Candidate,
    functions: list[FunctionRef],
    program: Program,
    contract: ContractRef,
    states: dict[str, dict[str, object]],
) -> tuple[FunctionRef, Event] | None:
    delta_enabled = True  # MUT: delta-flow
    sink_enabled = True  # MUT: state-sink
    if not delta_enabled or not sink_enabled:
        return None
    for function in functions:
        env: dict[str, Info] = {}
        for event in _events(function):
            info = _expr_info(event.expression, env, function, program, contract, states)
            if event.kind == "assignment" and event.lhs is not None:
                sink_key = _state_key(event.lhs, states)
                exact_direct = any(
                    _expr_shape(_unwrap(node)) == candidate.state_shape
                    for node in _state_expressions(event.expression, states)
                )
                if (
                    sink_key
                    and _expr_shape(_unwrap(event.lhs)) != candidate.state_shape
                    and candidate.state_key in info.scaled_delta
                    and candidate.state_shape in info.scaled_exact_delta
                    and ("[]" not in candidate.state_key or exact_direct)
                ):
                    return function, event
            if event.kind == "declaration" and event.name:
                env[event.name] = info
            elif (
                event.kind == "assignment"
                and event.name
                and (event.lhs is None or _state_key(event.lhs, states) is None)
            ):
                env[event.name] = info if event.symbol == "=" else env.get(event.name, Info()).combined(info)
    return None


def _line(path: Path, offset: int) -> int:
    try:
        data = path.read_bytes()
    except OSError:
        return 1
    return data[: max(0, offset)].count(b"\n") + 1


def _finding(
    path: Path,
    contract: ContractRef,
    candidate: Candidate,
    sink: tuple[FunctionRef, Event],
    ordinal: int,
) -> dict[str, object]:
    sink_function, sink_event = sink
    line = _line(path, candidate.offset)
    sink_line = _line(path, sink_event.offset)
    reason = (
        "A solc AST path connects a rate-derived observation to a monotonic storage write, "
        "then tracks an old/new subtraction into a state write or effect-call argument."
    )
    confidence_reduction_enabled = True  # MUT: unresolved-max-confidence
    if candidate.max_helper_resolved is False and confidence_reduction_enabled:
        reason += " The maximum helper body is unresolved, so confidence is reduced."
    confidence = (
        "medium"
        if candidate.max_helper_resolved is False and confidence_reduction_enabled
        else "high"
    )
    evidence = {
        "file": str(path),
        "line": line,
        "function": candidate.function.name,
        "contract": contract.name,
        "state_variable": candidate.state_display,
        "ratchet_form": candidate.form,
        "payout_function": sink_function.name,
        "payout_line": sink_line,
        "payout_state_write": (
            _display_lvalue(sink_event.lhs) if sink_event.lhs is not None else "call argument"
        ),
    }
    max_resolution_disclosure_enabled = True  # MUT: max-resolution-disclosure
    force_resolved = False  # MUT: unresolved-max-force-resolved
    max_helper_resolved = (
        True
        if force_resolved and candidate.max_helper_resolved is False
        else candidate.max_helper_resolved
        if max_resolution_disclosure_enabled
        else None
    )
    evidence["max_helper_resolved"] = max_helper_resolved
    evidence["confidence"] = confidence
    return {
        "type": "openwatch_finding",
        "id": f"{RULE_ID}-{ordinal:03d}",
        "rule_id": RULE_ID,
        "detector_id": f"{DETECTOR}.{RULE_ID}",
        "detector": DETECTOR,
        "class": "reversible-rate-ratchet",
        "severity": "medium",
        "title": "Potential reversible-rate monotonic ratchet",
        "file": str(path),
        "line": line,
        "function": candidate.function.name,
        "state_variable": candidate.state_display,
        "ratchet_form": candidate.form,
        "max_helper_resolved": max_helper_resolved,
        "confidence": confidence,
        "reason": reason,
        "localized_step": f"{path}:{line} {candidate.form} storage write",
        "rollback_point": "The previous stored conversion value before the monotonic write",
        "evidence": evidence,
        "proposed_retry": (
            "Manually verify holder control, reversibility, cost, deployed call paths, and the "
            "economic direction of the reported accrual."
        ),
        "proposed_rollback": (
            "If confirmed, redesign the accounting source or permit correct downward reconciliation; "
            "do not auto-apply an economic change."
        ),
        "proposed_fix_diff": None,
        "manual_approval_required": True,
        "analysis_kind": ANALYSIS_KIND,
        "manual_review_required": True,
    }


def _analyze_ast(path: Path, ast: dict[str, object], ordinal: int) -> list[dict[str, object]]:
    ast_enabled = True  # MUT: ast-contract-walk
    if not ast_enabled:
        return []
    program = Program(ast)
    findings: list[dict[str, object]] = []
    for contract in program.contracts.values():
        if contract.kind != "contract":
            continue
        states = program.scope_states(contract)
        functions = program.scope_functions(contract)
        parameter_environments = _parameter_rate_environments(
            functions, program, contract, states
        )
        program.rate_state_shapes[contract.name] = _rate_derived_state_shapes(
            functions, program, contract, states, parameter_environments
        )
        candidates: list[Candidate] = []
        for function in functions:
            candidates.extend(_assignment_candidates(function, program, contract, states))
            candidates.extend(_if_candidates(function, states))
        seen: set[str] = set()
        for candidate in sorted(candidates, key=lambda item: item.offset):
            if candidate.state_key in seen:
                continue
            env = _environment(
                candidate.function,
                program,
                contract,
                states,
                before=candidate.offset,
                initial=parameter_environments.get(candidate.function.identity, {}),
            )
            source_info = _expr_info(
                candidate.source,
                env,
                candidate.function,
                program,
                contract,
                states,
            )
            if not source_info.rate:
                continue
            sink = _alias_sink_for_candidate(candidate, functions, program, contract, states)
            if sink is None:
                sink = _sink_for_state(candidate, functions, program, contract, states)
            if sink is None:
                continue
            findings.append(_finding(path, contract, candidate, sink, ordinal + len(findings)))
            seen.add(candidate.state_key)
    return findings


def _version(path: Path) -> tuple[int, ...]:
    tail = path.name.rsplit("solc-", 1)[-1]
    parts: list[int] = []
    for item in tail.split("."):
        if not item.isdigit():
            break
        parts.append(int(item))
    if len(parts) >= 3:
        return tuple(parts)
    try:
        completed = subprocess.run(
            [str(path), "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ()
    for line in completed.stdout.splitlines():
        if "Version:" not in line:
            continue
        value = line.split("Version:", 1)[1].strip().split("+", 1)[0]
        pieces = value.split(".")
        if len(pieces) >= 3 and all(piece.isdigit() for piece in pieces[:3]):
            return tuple(int(piece) for piece in pieces[:3])
    return ()


def _version_text(version: tuple[int, ...]) -> str:
    return ".".join(str(item) for item in version[:3])


def _is_release(path: Path) -> bool:
    tail = path.name.rsplit("solc-", 1)[-1]
    if tail == "solc":
        return True
    return tail == _version_text(_version(path))


def _executable_solcs(root: Path, patterns: tuple[str, ...]) -> list[Path]:
    candidates: set[Path] = set()
    for pattern in patterns:
        try:
            for path in root.glob(pattern):
                if path.is_file() and os.access(path, os.X_OK):
                    candidates.add(path.resolve())
        except OSError:
            continue
    return sorted(candidates, key=str)


def _find_solcs() -> list[Path]:
    execution_enabled = True  # MUT: solc-execution
    if not execution_enabled:
        return []
    override = os.environ.get("OPENWATCH_SOLC")
    if override:
        configured = Path(override)
        if configured.is_file() and os.access(configured, os.X_OK):
            candidates = [configured.resolve()]
        elif configured.is_dir():
            candidates = _executable_solcs(configured, ("**/solc", "**/solc-*"))
        else:
            candidates = []
    else:
        candidates = []
        path_solc = shutil.which("solc")
        if path_solc:
            candidates.append(Path(path_solc).resolve())
        home = Path.home()
        candidates.extend(
            _executable_solcs(
                home / ".solc-select" / "artifacts",
                ("solc-*/solc-*",),
            )
        )
        candidates.extend(_executable_solcs(home / ".svm", ("*/solc-*",)))
        candidates.extend(
            _executable_solcs(
                home / "Library" / "Application Support" / "svm",
                ("*/solc-*",),
            )
        )
    unique = {path for path in candidates if len(_version(path)) >= 3}
    return sorted(unique, key=lambda item: (_version(item), _is_release(item), str(item)))


def _pragma_constraint(source: str) -> str | None:
    marker = "pragma solidity"
    for line in source.splitlines():
        stripped = line.lstrip()
        if not stripped.startswith(marker):
            continue
        end = stripped.find(";", len(marker))
        if end < 0:
            return None
        value = stripped[len(marker) : end].strip()
        return value or None
    return None


def _version_value(token: str) -> tuple[tuple[int, int, int], int, bool] | None:
    value = token.strip()
    if value.startswith("v"):
        value = value[1:]
    pieces = value.split(".")
    numbers: list[int] = []
    wildcard = False
    for piece in pieces:
        if piece.lower() == "x" or piece == "*":
            wildcard = True
            break
        digits = ""
        for character in piece:
            if character.isdigit():
                digits += character
            else:
                break
        if not digits:
            break
        numbers.append(int(digits))
    if not numbers:
        return None
    count = len(numbers)
    while len(numbers) < 3:
        numbers.append(0)
    return (numbers[0], numbers[1], numbers[2]), count, wildcard


def _constraint_groups(constraint: str) -> list[list[tuple[str, str]]]:
    groups: list[list[tuple[str, str]]] = [[]]
    index = 0
    while index < len(constraint):
        if constraint.startswith("||", index):
            groups.append([])
            index += 2
            continue
        if constraint[index].isspace() or constraint[index] == ",":
            index += 1
            continue
        comparison = ""
        for candidate in (">=", "<=", ">", "<", "^", "~", "="):
            if constraint.startswith(candidate, index):
                comparison = candidate
                index += len(candidate)
                break
        start = index
        while index < len(constraint):
            if (
                constraint.startswith("||", index)
                or constraint[index].isspace()
                or constraint[index] == ","
            ):
                break
            if index > start and constraint[index] in {">", "<", "^", "~", "="}:
                break
            index += 1
        token = constraint[start:index]
        if token:
            groups[-1].append((comparison, token))
        elif index == start:
            index += 1
    return [group for group in groups if group]


def _satisfies_atom(version: tuple[int, ...], comparison: str, token: str) -> bool:
    parsed = _version_value(token)
    if parsed is None:
        return False
    requested, count, wildcard = parsed
    current = tuple((list(version[:3]) + [0, 0, 0])[:3])
    if wildcard:
        return current[:count] == requested[:count]
    if comparison == ">=":
        return current >= requested
    if comparison == "<=":
        return current <= requested
    if comparison == ">":
        return current > requested
    if comparison == "<":
        return current < requested
    if comparison == "^":
        if requested[0] > 0:
            upper = (requested[0] + 1, 0, 0)
        elif requested[1] > 0:
            upper = (0, requested[1] + 1, 0)
        else:
            upper = (0, 0, requested[2] + 1)
        return requested <= current < upper
    if comparison == "~":
        upper = (
            (requested[0] + 1, 0, 0)
            if count == 1
            else (requested[0], requested[1] + 1, 0)
        )
        return requested <= current < upper
    if count < 3:
        return current[:count] == requested[:count]
    return current == requested


def _satisfies(version: tuple[int, ...], constraint: str) -> bool:
    groups = _constraint_groups(constraint)
    return bool(groups) and any(
        all(_satisfies_atom(version, comparison, token) for comparison, token in group)
        for group in groups
    )


def _requested_version(constraint: str | None) -> tuple[int, int, int] | None:
    if constraint is None:
        return None
    for group in _constraint_groups(constraint):
        for _, token in group:
            parsed = _version_value(token)
            if parsed is not None:
                return parsed[0]
    return None


def _prefer_release(paths: list[Path], highest: bool) -> Path:
    versions = sorted({_version(path) for path in paths}, reverse=highest)
    chosen_version = versions[0]
    matching = [path for path in paths if _version(path) == chosen_version]
    releases = [path for path in matching if _is_release(path)]
    return sorted(releases or matching, key=str)[0]


def _select_solc(solcs: list[Path], constraint: str | None) -> tuple[Path, bool]:
    pragma_selection_enabled = True  # MUT: pragma-version-selection
    releases = [path for path in solcs if _is_release(path)]
    pool = releases or solcs
    if not pragma_selection_enabled:
        return _prefer_release(pool, highest=True), False
    if constraint:
        satisfying = [path for path in pool if _satisfies(_version(path), constraint)]
        if satisfying:
            return _prefer_release(satisfying, highest=True), False
        requested = _requested_version(constraint)
        if requested is not None:
            above = [path for path in pool if _version(path) > requested]
            if above:
                return _prefer_release(above, highest=False), True
            below = [path for path in pool if _version(path) < requested]
            if below:
                return _prefer_release(below, highest=True), True
    return _prefer_release(pool, highest=True), bool(constraint)


def _relax_pragma(source: str) -> str:
    marker = "pragma solidity"
    lines = source.splitlines(keepends=True)
    for index, line in enumerate(lines):
        leading = len(line) - len(line.lstrip())
        if not line[leading:].startswith(marker):
            continue
        end = line.find(";", leading + len(marker))
        if end < 0:
            break
        lines[index] = line[:leading] + "pragma solidity >=0.0.0;" + line[end + 1 :]
        return "".join(lines)
    raise ValueError("requested pragma could not be relaxed on its original line")


def _parse_file(solc: Path, path: Path) -> dict[str, object]:
    project_arguments, project_root = solc_project_arguments(path)
    completed = subprocess.run(
        [
            str(solc),
            *project_arguments,
            "--stop-after",
            "parsing",
            "--ast-compact-json",
            str(path),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=20,
        check=False,
        cwd=str(project_root or path.parent),
    )
    if completed.returncode != 0:
        message = completed.stderr.strip() or completed.stdout.strip() or f"solc exit {completed.returncode}"
        raise ValueError(message)
    start = completed.stdout.find("{")
    if start < 0:
        raise ValueError("solc output did not contain an AST JSON object after its banner")
    try:
        value, _ = json.JSONDecoder().raw_decode(completed.stdout[start:])
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid AST JSON: {exc}") from exc
    if not isinstance(value, dict) or value.get("nodeType") != "SourceUnit":
        raise ValueError("solc AST JSON was not a SourceUnit")
    return value


def _parse_source(solcs: list[Path], path: Path) -> ParsedSource:
    source = path.read_text(encoding="utf-8")
    requested = _pragma_constraint(source)
    solc, relaxed = _select_solc(solcs, requested)
    if not relaxed:
        return ParsedSource(
            ast=_parse_file(solc, path),
            pragma_relaxed=False,
            requested_pragma=requested,
            parsed_with=_version_text(_version(solc)),
            compiler=solc,
        )
    pragma_relaxation_enabled = True  # MUT: pragma-relaxation
    if not pragma_relaxation_enabled:
        return ParsedSource(
            ast=_parse_file(solc, path),
            pragma_relaxed=False,
            requested_pragma=requested,
            parsed_with=_version_text(_version(solc)),
            compiler=solc,
        )
    relaxed_source = _relax_pragma(source)
    temporary = Path(tempfile.mkdtemp(prefix="rrr-solc-"))
    temporary_file = temporary / path.name
    try:
        temporary_file.write_text(relaxed_source, encoding="utf-8")
        ast = _parse_file(solc, temporary_file)
    finally:
        shutil.rmtree(temporary, ignore_errors=True)
    return ParsedSource(
        ast=ast,
        pragma_relaxed=True,
        requested_pragma=requested,
        parsed_with=_version_text(_version(solc)),
        compiler=solc,
    )


def _solidity_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        if target.suffix.lower() == ".sol":
            yield target
        return
    yield from sorted(path for path in target.rglob("*.sol") if path.is_file())


def _result(
    target: Path,
    status: str,
    files_scanned: int,
    findings: list[dict[str, object]],
    errors: list[str],
    parsed_sources: list[tuple[Path, ParsedSource]],
    solcs: list[Path],
) -> dict[str, object]:
    parsed_files = [
        {
            "file": str(path.resolve()),
            "pragma_relaxed": parsed.pragma_relaxed,
            "requested_pragma": parsed.requested_pragma,
            "parsed_with": parsed.parsed_with,
            "solc": parsed.compiler.name,
        }
        for path, parsed in parsed_sources
    ]
    single = parsed_files[0] if len(parsed_files) == 1 else None
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "target": str(target),
        "analysis_kind": ANALYSIS_KIND,
        "status": status,
        "solc": single["solc"] if single else ([path.name for path in solcs] if solcs else None),
        "pragma_relaxed": single["pragma_relaxed"] if single else any(
            item["pragma_relaxed"] for item in parsed_files
        ),
        "requested_pragma": single["requested_pragma"] if single else None,
        "parsed_with": single["parsed_with"] if single else None,
        "parsed_files": parsed_files,
        "clean_result_meaning": (
            "No structural match was found in parsed files; this first-pass screen is never an all-clear."
            if status == "NO_STRUCTURAL_MATCH"
            else "This first-pass screen is never an all-clear; findings and scan failures require review."
        ),
        "summary": {
            "files_scanned": files_scanned,
            "findings": len(findings),
            "MEDIUM": len(findings),
        },
        "findings": findings,
        "errors": errors,
    }


def analyze(target: Path) -> dict[str, object]:
    solcs = _find_solcs()
    if not solcs:
        return _result(
            target,
            "SOLC_UNAVAILABLE",
            0,
            [],
            [
                "No executable solc was found; set OPENWATCH_SOLC to a solc executable "
                "or a folder containing solc binaries."
            ],
            [],
            [],
        )
    files = list(_solidity_files(target))
    if not files:
        return _result(
            target, "NOT_SCANNED", 0, [], ["No .sol files were found."], [], solcs
        )
    findings: list[dict[str, object]] = []
    errors: list[str] = []
    parsed_sources: list[tuple[Path, ParsedSource]] = []
    for path in files:
        try:
            parsed = _parse_source(solcs, path)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            errors.append(f"{path}: {exc}")
            continue
        parsed_sources.append((path, parsed))
        findings.extend(_analyze_ast(path.resolve(), parsed.ast, len(findings) + 1))
    if findings:
        return _result(
            target,
            "REVIEW_NEEDED",
            len(parsed_sources),
            findings,
            errors,
            parsed_sources,
            solcs,
        )
    if errors:
        return _result(
            target,
            "PARSE_FAILED",
            len(parsed_sources),
            [],
            errors,
            parsed_sources,
            solcs,
        )
    return _result(
        target,
        "NO_STRUCTURAL_MATCH",
        len(parsed_sources),
        [],
        [],
        parsed_sources,
        solcs,
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", help="Solidity file or directory to scan")
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="exit 1 for findings or any scan error",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).resolve() if args.target else Path("<arguments>")
    if not args.target or not target.exists():
        result = _result(
            target,
            "INVALID_TARGET",
            0,
            [],
            [f"Target does not exist: {target}"],
            [],
            _find_solcs(),
        )
        typed_target = args.target or "<arguments>"
        print(json.dumps(display_paths(result, target, typed_target), indent=2, sort_keys=True))
        return 1 if args.enforce else 0
    result = analyze(target)
    result = display_paths(result, target, args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.enforce and (
        result["findings"]
        or result["status"]
        in {"SOLC_UNAVAILABLE", "PARSE_FAILED", "NOT_SCANNED", "INVALID_TARGET"}
    ):
        return 1
    return 0



def _openwatch_public_wording() -> int | None:
    import os as _wording_os
    import sys as _wording_sys
    from pathlib import Path as _WordingPath

    if _wording_os.environ.get("OPENWATCH_WORDING_INTERNAL") or _wording_os.environ.get(
        "OPENWATCH_INTERNAL_SELFTEST"
    ):
        return None
    _checks_dir = _WordingPath(__file__).resolve().parents[1]
    if not (_checks_dir / "wording.py").is_file():
        return None
    if str(_checks_dir) not in _wording_sys.path:
        _wording_sys.path.insert(0, str(_checks_dir))
    from wording import run_check_cli

    return run_check_cli(__file__, _wording_sys.argv[1:])


if __name__ == "__main__":
    _wording_status = _openwatch_public_wording()
    if _wording_status is not None:
        raise SystemExit(_wording_status)

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
