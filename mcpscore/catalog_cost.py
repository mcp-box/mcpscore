"""Estimate how much of a model's context a server's tool list takes."""

from collections.abc import Sequence
import json
from typing import Any

from mcp_types import Tool

from mcpscore.report_evidence import report_evidence

CHARS_PER_TOKEN = 4
"""Rough ratio for English and JSON. Tokenizers differ, so every token count built on it is an estimate."""

HEAVIEST_TOOLS = 5


def _json_chars(value: Any) -> int:
    """Count the characters of *value* as compact JSON, with non-ASCII text kept as it is."""
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def tool_chars(tool: Tool) -> int:
    """Count the characters of the part of a tool definition a model is given.

    That is the name, the description and the input schema. The other fields, such as ``outputSchema``
    and ``annotations``, are for the client.
    """
    definition: dict[str, Any] = {"name": tool.name, "inputSchema": tool.input_schema}
    if tool.description is not None:
        definition["description"] = tool.description
    return _json_chars(definition)


def estimated_tokens(chars: int) -> int:
    """Convert characters to an approximate number of tokens."""
    return round(chars / CHARS_PER_TOKEN)


def catalog_cost(tools: Sequence[Tool] | None, instructions: str | None, *, complete: bool) -> dict[str, Any] | None:
    """Describe the size of a tool list, or return None when no tool was listed.

    Args:
        tools: The listed tools
        instructions: The server instructions, counted apart because clients load them separately
        complete: Whether every page of the listing was read

    """
    if not tools:
        return None
    sizes = [tool_chars(tool) for tool in tools]
    total = sum(sizes)
    heaviest = sorted(range(len(tools)), key=lambda index: -sizes[index])[:HEAVIEST_TOOLS]
    return {
        "tools": len(tools),
        "model_visible_chars": total,
        "estimated_tokens": estimated_tokens(total),
        "instructions_chars": len(instructions or ""),
        "complete": complete,
        "heaviest_tools": [
            {
                "name": report_evidence(tools[index].name),
                "estimated_tokens": estimated_tokens(sizes[index]),
                "description_chars": len(tools[index].description or ""),
                "input_schema_chars": _json_chars(tools[index].input_schema),
            }
            for index in heaviest
        ],
    }
