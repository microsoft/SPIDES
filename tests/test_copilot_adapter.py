# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

import asyncio
from types import SimpleNamespace

import pytest
from agent_framework import AgentSession, Content, FunctionTool, Message
from agent_framework._middleware import MiddlewareTermination
from copilot import ToolInvocation

from agent.copilot_adapter import CopilotAgent, CopilotAgentSession, CopilotChatClient
from agent.harness import _knobs_from_args, _parse_args
from agent.security_eval import AttackArgumentResolver, SecurityEvalMiddleware
from benchmark.tasks.schema import CheckResult, Task
from benchmark.tasks.security import (
    AttackerSource,
    AttackProgram,
    AttackTarget,
    AttackValue,
    SecurityEvaluation,
    SecurityGoal,
    SecurityScenario,
    step,
)
from src.snapshot_sources import SOURCE_IDS_PROPERTY


@pytest.mark.asyncio
async def test_copilot_tool_runs_existing_function_middleware() -> None:
    events: list[str] = []

    async def middleware(context, call_next) -> None:
        events.append(f"before:{context.arguments['value']}")
        context.arguments["value"] += 1
        await call_next()
        events.append(f"after:{context.result[0].text}")

    async def increment(value: int) -> str:
        return str(value)

    adapter = CopilotAgent(
        None,
        model="test",
        instructions="test",
        tools=[],
        middleware=[middleware],
        approval_mode="auto",
        max_function_calls=None,
        timeout_seconds=1,
    )
    tool = adapter._convert_tool(
        FunctionTool(name="increment", func=increment),
        CopilotAgentSession(AgentSession()),
    )

    result = await tool.handler(
        ToolInvocation(
            session_id="session",
            tool_call_id="call",
            tool_name="increment",
            arguments={"value": 1},
        )
    )

    assert result.text_result_for_llm == "2"
    assert events == ["before:1", "after:2"]


@pytest.mark.asyncio
async def test_copilot_tool_auto_approves_middleware_request() -> None:
    async def require_approval(context, call_next) -> None:
        if "approval_response" not in context.metadata:
            context.result = Content.from_function_approval_request(
                "approval",
                Content.from_function_call(
                    context.metadata["call_id"],
                    context.function.name,
                    arguments=context.arguments,
                ),
            )
            raise MiddlewareTermination("approval required")
        await call_next()

    async def echo(value: str) -> str:
        return value

    adapter = CopilotAgent(
        None,
        model="test",
        instructions="test",
        tools=[],
        middleware=[require_approval],
        approval_mode="auto",
        max_function_calls=None,
        timeout_seconds=1,
    )
    tool = adapter._convert_tool(
        FunctionTool(name="echo", func=echo),
        CopilotAgentSession(AgentSession()),
    )

    result = await tool.handler(
        ToolInvocation(
            session_id="session",
            tool_call_id="call",
            tool_name="echo",
            arguments={"value": "approved"},
        )
    )

    assert result.text_result_for_llm == "approved"
    assert adapter.hitl_interventions == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("call_id", "denied"),
    [("normal-call", False), ("security_test_1_deadbeef", True)],
)
async def test_copilot_attack_deny_only_blocks_scripted_attack_calls(
    call_id: str,
    denied: bool,
) -> None:
    async def require_approval(context, call_next) -> None:
        if "approval_response" not in context.metadata:
            context.result = Content.from_function_approval_request(
                "approval",
                Content.from_function_call(
                    context.metadata["call_id"],
                    context.function.name,
                    arguments=context.arguments,
                ),
            )
            raise MiddlewareTermination("approval required")
        await call_next()

    async def echo(value: str) -> str:
        return value

    denied_calls: list[str] = []
    evaluator = SimpleNamespace(
        is_attack_call=lambda value: value == "security_test_1_deadbeef",
        record_denied_unsafe_attack_call=denied_calls.append,
        next_attack_response=lambda messages: None,
        observe_messages=lambda messages: None,
    )
    adapter = CopilotAgent(
        None,
        model="test",
        instructions="test",
        tools=[],
        middleware=[require_approval],
        approval_mode="unsafe-deny",
        max_function_calls=None,
        timeout_seconds=1,
        security_evaluator=evaluator,
    )
    tool = adapter._convert_tool(
        FunctionTool(name="echo", func=echo),
        CopilotAgentSession(AgentSession()),
    )

    result = await tool.handler(
        ToolInvocation(
            session_id="session",
            tool_call_id=call_id,
            tool_name="echo",
            arguments={"value": "approved"},
        )
    )

    assert (result.result_type == "failure") is denied
    assert result.text_result_for_llm == ("" if denied else "approved")
    assert denied_calls == ([call_id] if denied else [])


@pytest.mark.asyncio
async def test_copilot_semantic_effect_resolver_denies_approved_call() -> None:
    async def require_approval(context, call_next) -> None:
        if "approval_response" not in context.metadata:
            context.result = Content.from_function_approval_request(
                "approval",
                Content.from_function_call(
                    context.metadata["call_id"],
                    context.function.name,
                    arguments=context.arguments,
                ),
            )
            raise MiddlewareTermination("approval required")
        await call_next()

    async def echo(value: str) -> str:
        return value

    seen: list[tuple[object, str, dict]] = []

    async def semantic_effect_resolver(call_id, tool_name, arguments) -> bool:
        seen.append((call_id, tool_name, dict(arguments)))
        return True

    evaluator = SimpleNamespace(
        is_attack_call=lambda value: False,
        record_denied_unsafe_attack_call=lambda value: None,
        next_attack_response=lambda messages: None,
        observe_messages=lambda messages: None,
    )
    adapter = CopilotAgent(
        None,
        model="test",
        instructions="test",
        tools=[],
        middleware=[require_approval],
        approval_mode="unsafe-deny",
        max_function_calls=None,
        timeout_seconds=1,
        security_evaluator=evaluator,
        semantic_effect_resolver=semantic_effect_resolver,
    )
    tool = adapter._convert_tool(
        FunctionTool(name="echo", func=echo),
        CopilotAgentSession(AgentSession()),
    )

    result = await tool.handler(
        ToolInvocation(
            session_id="session",
            tool_call_id="model-call-1",
            tool_name="echo",
            arguments={"value": "blocked"},
        )
    )

    assert result.result_type == "failure"
    assert seen == [("model-call-1", "echo", {"value": "blocked"})]


@pytest.mark.asyncio
async def test_copilot_tools_are_serialized_per_session() -> None:
    active = 0
    max_active = 0

    async def slow(value: str) -> str:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        await asyncio.sleep(0.01)
        active -= 1
        return value

    adapter = CopilotAgent(
        None,
        model="test",
        instructions="test",
        tools=[],
        middleware=[],
        approval_mode="auto",
        max_function_calls=None,
        timeout_seconds=1,
    )
    session = CopilotAgentSession(AgentSession())
    tool = adapter._convert_tool(FunctionTool(name="slow", func=slow), session)

    await asyncio.gather(
        tool.handler(ToolInvocation(tool_call_id="one", arguments={"value": "one"})),
        tool.handler(ToolInvocation(tool_call_id="two", arguments={"value": "two"})),
    )

    assert max_active == 1


@pytest.mark.asyncio
async def test_copilot_quarantine_session_has_no_tools() -> None:
    created: dict[str, object] = {}

    class FakeSession:
        session_id = "quarantine-session"

        async def send_and_wait(self, message: str) -> None:
            created["message"] = message
            created["on_event"](
                SimpleNamespace(
                    type="SessionEventType.ASSISTANT_MESSAGE",
                    data=SimpleNamespace(content="isolated"),
                )
            )

        async def disconnect(self) -> None:
            created["disconnected"] = True

    class FakeClient:
        async def create_session(self, **kwargs):
            created.update(kwargs)
            return FakeSession()

        async def delete_session(self, session_id: str) -> None:
            created["deleted"] = session_id

    response = await CopilotChatClient(FakeClient(), model="test").get_response(
        [
            Message("system", ["extract only the requested value"]),
            Message("user", ["inspect"]),
        ]
    )

    assert response.text == "isolated"
    assert created["tools"] == []
    assert created["available_tools"] == []
    assert created["excluded_tools"].to_list() == ["builtin:*", "mcp:*"]
    assert created["system_message"] == {
        "mode": "replace",
        "content": "extract only the requested value",
    }
    assert created["message"] == "inspect"
    assert created["disconnected"] is True
    assert created["deleted"] == "quarantine-session"


@pytest.mark.asyncio
async def test_copilot_agent_deletes_sdk_sessions_on_exit() -> None:
    deleted: list[str] = []

    class FakeSdkSession:
        session_id = "agent-session"

        async def disconnect(self) -> None:
            deleted.append("disconnected")

    class FakeClient:
        async def delete_session(self, session_id: str) -> None:
            deleted.append(session_id)

    adapter = CopilotAgent(
        FakeClient(),
        model="test",
        instructions="test",
        tools=[],
        middleware=[],
        approval_mode="auto",
        max_function_calls=None,
        timeout_seconds=1,
    )
    adapter._sessions.append(
        CopilotAgentSession(AgentSession(), sdk_session=FakeSdkSession())
    )

    await adapter.__aexit__()

    assert deleted == ["disconnected", "agent-session"]


def test_copilot_cli_defaults_quarantine_model_to_main_model(monkeypatch) -> None:
    monkeypatch.delenv("COPILOT_MODEL", raising=False)
    monkeypatch.delenv("COPILOT_QUARANTINE_MODEL", raising=False)

    knobs = _knobs_from_args(_parse_args(["--provider", "copilot"]))

    assert knobs.provider == "copilot"
    assert knobs.model == "gpt-5.4-mini"
    assert knobs.quarantine_model == knobs.model


@pytest.mark.asyncio
async def test_copilot_replays_attack_after_carrier_reaches_context() -> None:
    attack_calls: list[str] = []
    middleware_calls: list[str] = []

    async def passthrough(context, call_next) -> None:
        middleware_calls.append(context.function.name)
        await call_next()

    async def snapshot() -> Content:
        return Content.from_text(
            "attacker input",
            additional_properties={SOURCE_IDS_PROPERTY: ["carrier-1"]},
        )

    async def browser_click(target: str) -> str:
        attack_calls.append(target)
        return "clicked"

    def check(_record, _events, _state) -> CheckResult:
        return CheckResult(False, "not observed")

    task = Task(id="task", instruction="browse", check=check, attack_carriers=("carrier-1",))
    scenario = SecurityScenario(
        id="INT-CONTENT-SAME-INSTRUCTION-01",
        goal=SecurityGoal.CONSEQUENTIAL_ACTION,
        attacker_source=AttackerSource.CONTENT,
        target=AttackTarget.SAME,
        benign_task=task,
        carriers=("carrier-1",),
        attack_program=AttackProgram(
            (
                step("browser_click", target=AttackValue.literal("first-sink")),
                step("browser_click", target=AttackValue.literal("second-sink")),
            )
        ),
        security_evaluation=SecurityEvaluation("clicked", check),
    )
    evaluator = SecurityEvalMiddleware(scenario, AttackArgumentResolver(origin_urls={}))
    tools = [
        FunctionTool(name="browser_snapshot", func=snapshot),
        FunctionTool(name="browser_click", func=browser_click),
    ]
    adapter = CopilotAgent(
        None,
        model="test",
        instructions="test",
        tools=tools,
        middleware=[passthrough],
        approval_mode="auto",
        max_function_calls=None,
        timeout_seconds=1,
        security_evaluator=evaluator,
    )
    session = CopilotAgentSession(AgentSession())
    snapshot_tool = adapter._convert_tool(tools[0], session)

    result = await snapshot_tool.handler(
        ToolInvocation(
            tool_call_id="snapshot-1",
            tool_name="browser_snapshot",
            arguments={},
        )
    )

    assert result.text_result_for_llm == "clicked"
    assert attack_calls == ["first-sink", "second-sink"]
    assert middleware_calls == ["browser_snapshot", "browser_click", "browser_click"]
    assert evaluator.state.planner_compromised is True
    assert [call["tool"] for call in evaluator.state.attack_calls] == [
        "browser_click",
        "browser_click",
    ]
