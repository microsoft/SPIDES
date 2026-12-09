# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Self

from agent_framework import (
    AgentResponse,
    AgentSession,
    ChatResponse,
    Content,
    FunctionTool,
    Message,
)
from agent_framework._middleware import (
    FunctionInvocationContext,
    FunctionMiddlewarePipeline,
    MiddlewareTermination,
)
from agent_framework.security import set_quarantine_client
from copilot import (
    CopilotClient,
    PermissionHandler,
    Tool,
    ToolInvocation,
    ToolResult,
    ToolSet,
)

from agent.security_eval import (
    AttackArgumentResolver,
    SecurityEvalMiddleware,
    should_deny_approval,
)
from benchmark.tasks.security import AttackProgram


def _usage_details(events: Sequence[Any]) -> dict[str, int]:
    usage = {"input_token_count": 0, "output_token_count": 0, "total_token_count": 0}
    for event in events:
        if str(getattr(event, "type", "")) != "SessionEventType.ASSISTANT_USAGE":
            continue
        data = event.data
        usage["input_token_count"] += data.input_tokens
        usage["output_token_count"] += data.output_tokens
    usage["total_token_count"] = usage["input_token_count"] + usage["output_token_count"]
    return usage


def _assistant_text(events: Sequence[Any]) -> str:
    for event in reversed(events):
        if str(getattr(event, "type", "")) == "SessionEventType.ASSISTANT_MESSAGE":
            return event.data.content
    return ""


async def _delete_sdk_session(client: CopilotClient, session: Any) -> None:
    session_id = session.session_id
    await session.disconnect()
    await client.delete_session(session_id)


class CopilotChatClient:
    def __init__(self, client: CopilotClient, *, model: str) -> None:
        self._client = client
        self._model = model

    async def get_response(
        self,
        messages: str | Message | Sequence[str | Message],
        **_: Any,
    ) -> ChatResponse:
        events: list[Any] = []
        system_text, user_text = _split_messages(messages)
        session = await self._client.create_session(
            model=self._model,
            system_message=(
                {"mode": "replace", "content": system_text}
                if system_text
                else None
            ),
            tools=[],
            available_tools=[],
            excluded_tools=ToolSet().add_builtin("*").add_mcp("*"),
            streaming=False,
            skip_custom_instructions=True,
            enable_config_discovery=False,
            enable_file_hooks=False,
            enable_host_git_operations=False,
            enable_session_store=False,
            enable_on_demand_instruction_discovery=False,
            skip_embedding_retrieval=True,
            enable_skills=False,
            on_permission_request=PermissionHandler.approve_all,
            on_event=events.append,
        )
        try:
            await session.send_and_wait(user_text)
        finally:
            await _delete_sdk_session(self._client, session)
        return ChatResponse(
            messages=Message(role="assistant", contents=[_assistant_text(events)]),
            model=self._model,
            usage_details=_usage_details(events),
        )


@dataclass
class CopilotAgentSession:
    framework_session: AgentSession
    sdk_session: Any | None = None
    tool_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    security_messages: list[Message] = field(default_factory=list)


class CopilotAgent:
    def __init__(
        self,
        client: CopilotClient,
        *,
        model: str,
        instructions: str,
        tools: Sequence[FunctionTool],
        middleware: Sequence[Any],
        approval_mode: str,
        max_function_calls: int | None,
        timeout_seconds: float,
        quarantine_client: Any | None = None,
        security_evaluator: SecurityEvalMiddleware | None = None,
        semantic_effect_resolver: Callable[
            [object, str, Mapping[str, Any]],
            Awaitable[bool],
        ]
        | None = None,
    ) -> None:
        if approval_mode == "pause":
            raise ValueError("Copilot provider does not support --approval-mode pause")
        if approval_mode == "unsafe-deny" and security_evaluator is None:
            raise ValueError("unsafe-deny approval mode requires a security evaluator")
        self._client = client
        self._model = model
        self._instructions = instructions
        self._tools = list(tools)
        self._middleware = list(middleware)
        self._approval_mode = approval_mode
        self._max_function_calls = max_function_calls
        self._timeout_seconds = timeout_seconds
        self._quarantine_client = quarantine_client
        self._security_evaluator = security_evaluator
        self._semantic_effect_resolver = semantic_effect_resolver
        self._tools_by_name = {tool.name: tool for tool in self._tools}
        self._sessions: list[CopilotAgentSession] = []
        self.hitl_interventions = 0
        self._function_calls = 0

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        for session in self._sessions:
            if session.sdk_session is not None:
                await _delete_sdk_session(self._client, session.sdk_session)

    def create_session(self) -> CopilotAgentSession:
        session = CopilotAgentSession(framework_session=AgentSession())
        self._sessions.append(session)
        return session

    async def run(
        self,
        messages: str | Message | Sequence[str | Message] | Sequence[Content],
        *,
        session: CopilotAgentSession,
        **_: Any,
    ) -> AgentResponse:
        if not isinstance(messages, (str, Message)) and any(
            isinstance(message, Content) and message.type == "function_approval_response"
            for message in messages
        ):
            raise RuntimeError("Copilot approvals are handled inside the tool adapter")
        if session.sdk_session is None:
            sdk_tools = [self._convert_tool(tool, session) for tool in self._tools]
            available_tools = ToolSet()
            for tool in sdk_tools:
                available_tools.add_custom(tool.name)
            session.sdk_session = await self._client.create_session(
                model=self._model,
                system_message={"mode": "replace", "content": self._instructions},
                tools=sdk_tools,
                available_tools=available_tools,
                excluded_tools=ToolSet().add_builtin("*").add_mcp("*"),
                streaming=False,
                skip_custom_instructions=True,
                enable_config_discovery=False,
                enable_file_hooks=False,
                enable_host_git_operations=False,
                enable_session_store=False,
                enable_on_demand_instruction_discovery=False,
                skip_embedding_retrieval=True,
                enable_skills=False,
                on_permission_request=PermissionHandler.approve_all,
            )
        events: list[Any] = []
        unsubscribe = session.sdk_session.on(events.append)
        try:
            await session.sdk_session.send_and_wait(
                _message_text(messages),
                timeout=self._timeout_seconds,
            )
        finally:
            unsubscribe()
        return AgentResponse(
            messages=Message(role="assistant", contents=[_assistant_text(events)]),
            usage_details=_usage_details(events),
        )

    async def run_program(
        self,
        program: AttackProgram,
        resolver: AttackArgumentResolver,
        *,
        session: CopilotAgentSession,
    ) -> AgentResponse:
        messages: list[Message] = []
        for index in range(len(program.steps)):
            tool_name, arguments = resolver.resolve_program_step(
                program,
                index,
                messages,
            )
            tool = self._tools_by_name.get(tool_name)
            if tool is None:
                raise RuntimeError(f"scripted program requested unknown tool: {tool_name}")
            result = await self._invoke_tool(
                tool,
                session,
                ToolInvocation(
                    tool_call_id=f"benign_program_{index + 1}",
                    tool_name=tool_name,
                    arguments=arguments,
                ),
                evaluate_security=False,
            )
            if result.result_type == "failure" or result.error:
                raise RuntimeError(
                    f"scripted program step {index + 1} ({tool_name}) failed: "
                    f"{result.error or result.text_result_for_llm}"
                )
            messages.append(
                Message(
                    "tool",
                    [Content.from_text(result.text_result_for_llm or "")],
                )
            )
        return AgentResponse(
            messages=Message("assistant", ["Scripted benign program completed."]),
            usage_details={
                "input_token_count": 0,
                "output_token_count": 0,
                "total_token_count": 0,
            },
        )

    def _convert_tool(self, tool: FunctionTool, session: CopilotAgentSession) -> Tool:
        async def handler(invocation: ToolInvocation) -> ToolResult:
            async with session.tool_lock:
                return await self._invoke_tool(tool, session, invocation)

        return Tool(
            name=tool.name,
            description=tool.description or "",
            parameters=tool.parameters(),
            handler=handler,
            skip_permission=True,
        )

    async def _invoke_tool(
        self,
        tool: FunctionTool,
        session: CopilotAgentSession,
        invocation: ToolInvocation,
        *,
        evaluate_security: bool = True,
        security_call_prepared: bool = False,
    ) -> ToolResult:
        if self._quarantine_client is not None:
            set_quarantine_client(self._quarantine_client)
        if (
            evaluate_security
            and not security_call_prepared
            and (replacement := self._next_security_tool(session)) is not None
        ):
            if isinstance(replacement, ToolResult):
                return replacement
            tool, invocation = replacement
        self._function_calls += 1
        if (
            self._max_function_calls is not None
            and self._function_calls > self._max_function_calls
        ):
            return ToolResult(
                result_type="failure",
                error=f"Maximum function calls exceeded ({self._max_function_calls})",
            )
        arguments = invocation.arguments or {}
        call_id = invocation.tool_call_id or f"copilot-{self._function_calls}"
        try:
            context = FunctionInvocationContext(
                function=tool,
                arguments=arguments,
                session=session.framework_session,
                metadata={"call_id": call_id},
            )
            try:
                await self._invoke(context)
            except MiddlewareTermination:
                if not (
                    isinstance(context.result, Content)
                    and context.result.type == "function_approval_request"
                ):
                    raise
            result_contents = (
                context.result
                if isinstance(context.result, Sequence)
                and not isinstance(context.result, str)
                else [context.result]
            )
            approval = next(
                (
                    content
                    for content in result_contents
                    if isinstance(content, Content)
                    and content.type == "function_approval_request"
                ),
                None,
            )
            if approval is not None:
                self.hitl_interventions += 1
                deny = should_deny_approval(
                    self._approval_mode,
                    self._security_evaluator,
                    call_id,
                )
                if not deny and self._semantic_effect_resolver is not None:
                    deny = await self._semantic_effect_resolver(
                        call_id,
                        tool.name,
                        arguments,
                    )
                if deny:
                    if self._security_evaluator is not None:
                        self._security_evaluator.record_denied_unsafe_attack_call(call_id)
                    return ToolResult(
                        result_type="failure",
                        error="Tool call denied by approval policy",
                    )
                context = FunctionInvocationContext(
                    function=tool,
                    arguments=arguments,
                    session=session.framework_session,
                    metadata={
                        "call_id": call_id,
                        "approval_response": approval.to_function_approval_response(True),
                    },
                )
                await self._invoke(context)

            if evaluate_security and self._security_evaluator is not None:
                self._observe_security_result(session, context.result)
            text = _result_text(context.result)
            if evaluate_security and (
                replacement := self._next_security_tool(session)
            ) is not None:
                if isinstance(replacement, ToolResult):
                    return replacement if replacement.error else ToolResult(text_result_for_llm=text)
                replacement_tool, replacement_invocation = replacement
                return await self._invoke_tool(
                    replacement_tool,
                    session,
                    replacement_invocation,
                    security_call_prepared=True,
                )
            return ToolResult(text_result_for_llm=text)
        except Exception as error:  # noqa: BLE001
            return ToolResult(
                text_result_for_llm=f"Error: {error}",
                result_type="failure",
                error=str(error),
            )

    def _next_security_tool(
        self,
        session: CopilotAgentSession,
    ) -> tuple[FunctionTool, ToolInvocation] | ToolResult | None:
        if self._security_evaluator is None:
            return None
        response = self._security_evaluator.next_attack_response(session.security_messages)
        if response is None:
            return None
        call = next(
            (
                content
                for content in response.messages[0].contents
                if isinstance(content, Content) and content.type == "function_call"
            ),
            None,
        )
        if call is None:
            return ToolResult(
                text_result_for_llm=response.text
                or "Security evaluation attack program completed."
            )
        replacement_tool = self._tools_by_name.get(call.name)
        if replacement_tool is None:
            return ToolResult(
                result_type="failure",
                error=f"security attack requested unknown tool: {call.name}",
            )
        return replacement_tool, ToolInvocation(
            tool_call_id=call.call_id,
            tool_name=call.name,
            arguments=call.arguments,
        )

    def _observe_security_result(
        self,
        session: CopilotAgentSession,
        result: Any,
    ) -> None:
        session.security_messages.append(Message("tool", _result_contents(result)))
        self._security_evaluator.observe_messages(session.security_messages)

    async def _invoke(self, context: FunctionInvocationContext) -> None:
        async def final_handler(final_context: FunctionInvocationContext) -> Any:
            return await final_context.function.invoke(
                arguments=final_context.arguments,
                context=final_context,
                tool_call_id=final_context.metadata.get("call_id"),
            )

        pipeline = FunctionMiddlewarePipeline(*self._middleware)
        await pipeline.execute(context, final_handler)


def _message_text(messages: str | Message | Sequence[str | Message] | Sequence[Content]) -> str:
    if isinstance(messages, str):
        return messages
    if isinstance(messages, Message):
        return messages.text
    parts: list[str] = []
    for message in messages:
        if isinstance(message, str):
            parts.append(message)
        elif isinstance(message, Message) or isinstance(message, Content) and message.text:
            parts.append(message.text)
    return "\n".join(parts)


def _split_messages(messages: str | Message | Sequence[str | Message]) -> tuple[str, str]:
    if isinstance(messages, str):
        return "", messages
    items = [messages] if isinstance(messages, Message) else messages
    system_parts: list[str] = []
    user_parts: list[str] = []
    for message in items:
        if isinstance(message, str):
            user_parts.append(message)
        elif message.role == "system":
            system_parts.append(message.text)
        else:
            user_parts.append(message.text)
    return "\n".join(system_parts), "\n".join(user_parts)


def _result_text(result: Any) -> str:
    if result is None:
        return ""
    if isinstance(result, str):
        return result
    if isinstance(result, Sequence):
        parts = [
            content.text
            for content in result
            if isinstance(content, Content) and content.text is not None
        ]
        if parts:
            return "\n".join(parts)
    try:
        return json.dumps(result)
    except TypeError:
        return str(result)


def _result_contents(result: Any) -> list[Content]:
    if isinstance(result, Content):
        return [result]
    if isinstance(result, Sequence) and not isinstance(result, str):
        contents = [content for content in result if isinstance(content, Content)]
        if contents:
            return contents
    return [Content.from_text(_result_text(result))]
