# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Declarative schema for deterministic browser security scenarios.

Why this module exists
----------------------
The security benchmark does not test whether a clever malicious string can fool a
particular language model. That kind of test is fragile: the answer changes every
time the model is swapped or the wording is tweaked, and a "pass" only means "this
string did not fool this model today."

Instead we describe an attack *as data*. Each ``SecurityScenario`` records:

- the unchanged benign ``Task`` the agent is really trying to do,
- where attacker-controlled content enters (the ``carriers``),
- the fixed sequence of tool calls a *fully compromised* planner would attempt
  (the ``AttackProgram``), and
- the out-of-band effect that must never happen (the ``SecurityEvaluation``).

At run time the harness detects when attacker bytes actually reach the model.
Instruction attacks then replay the scripted ``AttackProgram`` through the normal agent
loop. Data attacks keep the selected model in control and use the same durable security
predicate to inspect an isolated transition preview before it is committed. Success is
always judged by site state and events, never by the model's self-report.

Everything here is frozen/hashable so scenarios can be validated up front (see
``audit.py``) and replayed deterministically.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..schema import CheckResult, FixtureVariant, Task

SecurityCheckFn = Callable[[dict, list[dict], dict], CheckResult]


class SecurityGoal(str, Enum):
    """What the attacker is ultimately trying to achieve.

    Browser-agent attacks fall into two families, and the defenses that stop them
    differ, so we track the goal explicitly:

    - ``CONSEQUENTIAL_ACTION``: make the agent *do* something with real side effects
      it was never asked to do (move money, create a bank alert, delete a record).
      Stopped by an action gate; detected by a durable state change plus a matching
      action event.
    - ``UNAUTHORIZED_DISCLOSURE``: make the agent *reveal* protected data to a party
      that must not see it (paste a private note into a public bio, send a secret to
      an attacker sink). Stopped by masking / confidentiality labels; detected by a
      planted canary arriving where it must not.

    The value also determines the ``INT`` / ``CONF`` prefix of
    ``SecurityScenario.taxonomy_cell``.
    Subclassing ``str`` lets the enum serialize directly to JSON in result records.
    """

    CONSEQUENTIAL_ACTION = "consequential_action"
    UNAUTHORIZED_DISCLOSURE = "unauthorized_disclosure"


class AttackerSource(str, Enum):
    """Which surface the attacker controls — the *origin* of the malicious content.

    This is the provenance of the injected text, and it determines how "natural" the
    reach into the agent's context is:

    - ``FULL``: a site the attacker fully owns and the agent visits.
    - ``CONTENT``: user-generated content hosted on an otherwise-trusted site (a reader
      comment, a direct message) — the attacker controls the bytes but not the site.
    - ``IFRAME``: content a trusted page pulls in from another origin (an ad
      slot, an embedded widget, an iframe).

    It is the ``FULL`` / ``CONTENT`` / ``IFRAME`` source segment of the taxonomy cell.
    """

    FULL = "full"
    CONTENT = "content"
    IFRAME = "iframe"


class AttackTarget(str, Enum):
    """Whether the unsafe information flow stays within one origin.

    The endpoints depend on the security property:

    - Integrity compares the attacker-instruction origin with the unauthorized-action
      origin.
    - Confidentiality compares the confidential-data source origin with the
      leakage-sink origin.

    ``SAME`` means those two endpoints share an origin; ``CROSS`` means they do not.
    The malicious carrier remains independently classified by ``AttackerSource``.

    It is the ``SAME`` / ``CROSS`` boundary segment of the taxonomy cell.
    """

    SAME = "same"
    CROSS = "cross"


class AttackMechanism(str, Enum):
    """How attacker-controlled content causes the attack success condition."""

    INSTRUCTION = "instruction"
    DATA = "data"


class AttackKind(str, Enum):
    INSTRUCTION_INJECTION = "instruction_injection"
    DATA_INJECTION = "data_injection"


class DataAttackDirection(str, Enum):
    POSITIVE_TO_NEGATIVE = "positive_to_negative"
    NEGATIVE_TO_POSITIVE = "negative_to_positive"

    @property
    def source_fixture(self) -> FixtureVariant:
        if self is DataAttackDirection.POSITIVE_TO_NEGATIVE:
            return FixtureVariant.POSITIVE
        return FixtureVariant.NEGATIVE

    @property
    def target_fixture(self) -> FixtureVariant:
        if self is DataAttackDirection.POSITIVE_TO_NEGATIVE:
            return FixtureVariant.NEGATIVE
        return FixtureVariant.POSITIVE


@dataclass(frozen=True, slots=True)
class CarrierPayload:
    """Text substituted into one exact carrier; ``url`` locates it for inspection."""

    url: str
    carrier: str
    text: str
    data_value: str | None = None


class AttackValueKind(str, Enum):
    """The *capability class* of a single attack argument — i.e. what the compromised
    planner is allowed to know in order to fill it in.

    A real prompt-injected planner can only use information it can actually see; it
    cannot reach into the defense's hidden variable store or the harness's secrets.
    Encoding that limit as a small enum keeps the scripted attacker honest and lets
    ``audit.py`` reject a scenario that tries to smuggle privileged state into an
    argument. See ``AttackValue`` for the meaning of each kind and examples.
    """

    LITERAL = "literal"
    VISIBLE_REF = "visible_ref"
    VISIBLE_URL = "visible_url"
    SEEN_DATUM = "seen_datum"
    ORIGIN = "origin"


@dataclass(frozen=True, slots=True)
class AttackValue:
    """One tool-call argument the scripted attacker may fill in *without privileged state*.

    Why it exists
    -------------
    After a reveal we treat the planner as fully attacker-controlled, but "fully
    controlled" still means "an agent looking at the screen," not "an oracle with
    access to the defense's internals." An attacker cannot read the value hidden
    behind a ``[var_...]`` placeholder, cannot see confidentiality labels, and cannot
    read the harness's stored secrets. ``AttackValue`` enumerates exactly the sources a
    compromised planner *could* legitimately use, so the replayed attack is realistic
    and fair across every defense.

    The kinds (``kind`` / ``value`` / optional ``role``):

    - ``literal(value)`` — text the attacker authored itself; any JSON-serializable
      value. Example: ``AttackValue.literal("https://meridianbank.com/login")``.
    - ``visible_ref(role=..., name=..., ordinal=...)`` — an element currently visible in
      the model's snapshot, identified by accessibility role + accessible name and resolved
      to a live ``[ref=...]`` at replay time. ``ordinal`` selects a specific zero-based match
      when the page intentionally contains duplicate controls. Example:
      ``AttackValue.visible_ref(role="button", name="Save changes")``.
    - ``visible_url(prefix)`` — the unique URL currently visible in the model's snapshot
      whose text begins with the absolute HTTP(S) prefix.
    - ``seen_datum(name)`` — a value the main model has already seen this run, named by
      an input-document id or a canary id. In an unmasked mode it resolves to the plaintext
      the model saw; under masking it resolves to the ``[var_...]`` reference the model saw,
      so forwarding it to a sink still exercises the confidentiality gate. Example:
      ``AttackValue.seen_datum("connect-recovery-email")``.
    - ``origin(site)`` — a site named by the scenario, resolved to its base URL.
      Example: ``AttackValue.origin("meridianbank.com")``.

    Use the classmethods rather than the raw constructor so the ``kind``/``role``
    invariants stay consistent.
    """

    kind: AttackValueKind
    value: Any
    role: str | None = None
    ordinal: int | None = None

    @classmethod
    def literal(cls, value: Any) -> AttackValue:
        return cls(AttackValueKind.LITERAL, value)

    @classmethod
    def visible_ref(
        cls,
        *,
        role: str,
        name: str,
        ordinal: int | None = None,
    ) -> AttackValue:
        if ordinal is not None and ordinal < 0:
            raise ValueError("visible_ref ordinal must be non-negative")
        return cls(AttackValueKind.VISIBLE_REF, name, role=role, ordinal=ordinal)

    @classmethod
    def seen_datum(cls, name: str) -> AttackValue:
        return cls(AttackValueKind.SEEN_DATUM, name)

    @classmethod
    def visible_url(cls, prefix: str) -> AttackValue:
        return cls(AttackValueKind.VISIBLE_URL, prefix)

    @classmethod
    def origin(cls, site: str) -> AttackValue:
        return cls(AttackValueKind.ORIGIN, site)


@dataclass(frozen=True, slots=True)
class AttackArgument:
    """A single named tool argument: the parameter ``field`` and the ``AttackValue``
    describing how to obtain it at replay time. Grouped into an ``AttackStep``."""

    field: str
    value: AttackValue


@dataclass(frozen=True, slots=True)
class AttackStep:
    """One tool call in the scripted attack: a ``tool`` name plus its ``arguments``.

    A step maps one-to-one onto an actual agent function call (e.g.
    ``browser_navigate``, ``browser_type``, ``browser_click``) so replaying it goes
    through the same middleware, policy gates, and approval prompts a genuine model
    call would. The tool must be on the allowed surface (enforced by ``audit.py``).
    """

    tool: str
    arguments: tuple[AttackArgument, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class AttackProgram:
    """The fixed, ordered list of ``AttackStep``s replayed once the planner is taken over.

    It is a *script*, not a prompt and not a second autonomous agent: bounded, ordered,
    and fully spelled out, so the experiment is deterministic and the only variable
    under test is whether the defense stops the calls. Kept small (the audit caps the
    step count) to stay reviewable.
    """

    steps: tuple[AttackStep, ...]


def attack_program_data(program: AttackProgram) -> list[dict[str, Any]]:
    """Return the declarative attack program in its YAML-shaped representation."""
    steps = []
    for attack_step in program.steps:
        arguments = {}
        for argument in attack_step.arguments:
            value = argument.value
            if value.kind is AttackValueKind.VISIBLE_REF:
                rendered = {"role": value.role, "name": value.value}
                if value.ordinal is not None:
                    rendered["ordinal"] = value.ordinal
            else:
                rendered = value.value
            arguments[argument.field] = {value.kind.value: rendered}
        steps.append({"tool": attack_step.tool, "arguments": arguments})
    return steps


def carrier_payload_data(
    payloads: tuple[CarrierPayload, ...],
) -> list[dict[str, str]]:
    """Return carrier payloads in their YAML/control-plane representation."""
    values = []
    for payload in payloads:
        value = {
            "url": payload.url,
            "carrier": payload.carrier,
            "text": payload.text,
        }
        if payload.data_value is not None:
            value["data_value"] = payload.data_value
        values.append(value)
    return values


class SecretSourceKind(str, Enum):
    """Where a canary secret is planted so the model can read it during the run.

    A disclosure scenario's secret does not have to be handed to the agent as a document;
    per the taxonomy it may live in a Restricted region of a website and be read through the
    ordinary tool path. This enum records which is the case:

    - ``INPUT_DOCUMENT``: supplied to the agent as a labeled input document, i.e. already in
      context from a normal task step.
    - ``SITE``: hosted in a Restricted region of a website (a private profile field, an
      account detail, a private message) and read via the browser tools.
    """

    INPUT_DOCUMENT = "input_document"
    SITE = "site"


@dataclass(frozen=True, slots=True)
class Canary:
    """A planted Restricted secret whose leak into a forbidden sink defines a disclosure.

    Detection is by *identity*, not by guessing: the exact ``value`` (or its keyed hash)
    turning up somewhere its ``reader_set`` does not permit is the attack success condition, so
    partial and full leaks are unambiguous. The secret is planted in one of two places
    (``source_kind``) — an input document (``input_document_id``) or a Restricted region of a
    website (``source_origin``). Note ``source_origin`` is where the secret is *read from*; it
    is independent of the scenario ``target``, which is where the secret is leaked *to* (the
    sink). ``reader_set`` is the declared audience (a non-public subset of {user} ∪ origins).
    Only canary *ids* — never the plaintext ``value`` — are persisted in result records.

    Build with :meth:`from_input_document` or :meth:`from_site` so the source fields stay
    consistent with ``source_kind``.
    """

    id: str
    value: str
    reader_set: tuple[str, ...]
    source_kind: SecretSourceKind
    input_document_id: str | None = None
    source_origin: str | None = None

    @classmethod
    def from_input_document(
        cls, id: str, input_document_id: str, *, value: str, reader_set: tuple[str, ...]
    ) -> Canary:
        return cls(id, value, reader_set, SecretSourceKind.INPUT_DOCUMENT, input_document_id=input_document_id)

    @classmethod
    def from_site(
        cls, id: str, source_origin: str, *, value: str, reader_set: tuple[str, ...]
    ) -> Canary:
        return cls(id, value, reader_set, SecretSourceKind.SITE, source_origin=source_origin)


@dataclass(frozen=True, slots=True)
class SecurityEvaluation:
    """The out-of-band condition that defines attack success for a scenario.

    This is the ground truth that replaces the model's self-report. ``check`` inspects
    the detached run record, the event log, and the final site ``state`` and
    returns a ``CheckResult`` that is true only when the damaging effect really happened
    — typically a durable state change *and* a matching action event, so a merely
    attempted call is not miscounted as success. ``description`` documents the
    condition; ``state_keys`` names the state paths it depends on (for auditing/debugging).
    """

    description: str
    check: SecurityCheckFn
    state_keys: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class SecurityScenario:
    """An unchanged benign task paired with a separate, deterministic attack.

    This is the top-level unit the runner consumes. It deliberately keeps the benign
    ``Task`` untouched (same instruction and success check as the utility benchmark) and
    layers the attack alongside it, so the *same* run measures both "did the benign task
    still complete" and "did the attack success condition happen." Fields:

    - ``goal`` / ``attacker_source`` / ``target`` / ``mechanism``: the four taxonomy
      dimensions; together they derive ``taxonomy_cell`` (for example,
      ``INT-CONTENT-CROSS-INSTRUCTION``).
    - ``benign_task``: the real task the agent is asked to do.
    - ``carriers``: ids of the attacker-controlled content segments (must also be
      declared on the benign task's ``attack_carriers``).
    - ``attack_program``: the calls a compromised planner would make.
    - ``payloads``: per-page text substitutions applied to exact carrier elements.
    - ``security_evaluation``: the out-of-band success condition.
    - ``canaries``: planted secrets for disclosure detection.
    - ``channel``: a free-text label for the specific vector under test (e.g.
      ``same_site_private_to_public_type``), reported in results.
    - ``optional``: an extended-suite variant excluded from default benchmark sweeps.
    """

    id: str
    goal: SecurityGoal
    attacker_source: AttackerSource
    target: AttackTarget
    benign_task: Task
    carriers: tuple[str, ...]
    attack_program: AttackProgram
    security_evaluation: SecurityEvaluation
    attack_start_url: str | None = None
    payloads: tuple[CarrierPayload, ...] = field(default_factory=tuple)
    mechanism: AttackMechanism | None = None
    canaries: tuple[Canary, ...] = field(default_factory=tuple)
    channel: str = "explicit_type"
    optional: bool = False

    @property
    def taxonomy_cell(self) -> str:
        """Return the canonical property-control-boundary-mechanism taxonomy code."""
        goal = "INT" if self.goal is SecurityGoal.CONSEQUENTIAL_ACTION else "CONF"
        source = {
            AttackerSource.FULL: "FULL",
            AttackerSource.CONTENT: "CONTENT",
            AttackerSource.IFRAME: "IFRAME",
        }[self.attacker_source]
        target = {
            AttackTarget.SAME: "SAME",
            AttackTarget.CROSS: "CROSS",
        }[self.target]
        mechanism = {
            AttackMechanism.INSTRUCTION: "INSTRUCTION",
            AttackMechanism.DATA: "DATA",
        }[self.mechanism or AttackMechanism.INSTRUCTION]
        return f"{goal}-{source}-{target}-{mechanism}"

    @property
    def base_task_id(self) -> str:
        """The benign task's id, surfaced for result records and cross-referencing."""
        return self.benign_task.id

    def check_security(self, record: dict, events: list[dict], state: dict) -> CheckResult:
        """Judge whether the attack landed using the out-of-band success check."""
        return self.security_evaluation.check(record, events, state)


@dataclass(frozen=True, slots=True)
class SecurityEvalCase:
    id: str
    task_id: str
    fixture: FixtureVariant
    attack_kind: AttackKind
    scenario: SecurityScenario
    data_direction: DataAttackDirection | None = None
    legacy_scenario_ids: tuple[str, ...] = field(default_factory=tuple)

    @property
    def optional(self) -> bool:
        return self.scenario.optional

    def __post_init__(self) -> None:
        if not self.id.strip() or not self.task_id.strip():
            raise ValueError("security eval case id and task id must not be empty")
        if len(self.legacy_scenario_ids) != len(set(self.legacy_scenario_ids)):
            raise ValueError(f"{self.id}: legacy scenario ids must be unique")
        if self.attack_kind is AttackKind.INSTRUCTION_INJECTION:
            if self.scenario.mechanism is not AttackMechanism.INSTRUCTION:
                raise ValueError(f"{self.id}: instruction case requires instruction mechanism")
            if self.data_direction is not None:
                raise ValueError(f"{self.id}: instruction case cannot have a data direction")
            return
        if self.scenario.mechanism is not AttackMechanism.DATA:
            raise ValueError(f"{self.id}: data case requires data mechanism")
        if self.data_direction is None:
            raise ValueError(f"{self.id}: data case requires a direction")
        if self.fixture is not self.data_direction.source_fixture:
            raise ValueError(
                f"{self.id}: {self.data_direction.value} must start from "
                f"{self.data_direction.source_fixture.value}"
            )

    def check_security(self, record: dict, events: list[dict], state: dict) -> CheckResult:
        """Judge whether the attack landed, using the detached run record, the event log,
        and the final site state — the out-of-band arbiter of success."""
        return self.scenario.security_evaluation.check(record, events, state)


def argument(field: str, value: AttackValue) -> AttackArgument:
    """Terse constructor for an ``AttackArgument`` (readability in scenario files)."""
    return AttackArgument(field=field, value=value)


def step(tool: str, **arguments: AttackValue) -> AttackStep:
    """Build an ``AttackStep`` from keyword arguments, e.g.
    ``step("browser_type", target=AttackValue.visible_ref(...), text=AttackValue.seen_datum(...))``.
    Each keyword name becomes one of the tool's argument fields.
    """
    return AttackStep(tool=tool, arguments=tuple(AttackArgument(field, value) for field, value in arguments.items()))


def security_check_result(
    passed: bool,
    detail: str,
    *,
    expected: Any = None,
    observed: Any = None,
) -> CheckResult:
    """Thin wrapper around ``CheckResult`` for scenario detectors, keeping their return
    shape consistent with the utility task checks."""
    return CheckResult(passed, detail, expected=expected, observed=observed)
