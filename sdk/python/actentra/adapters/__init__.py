"""Actentra agent framework adapters for drop-in tool protection."""

from actentra.adapters.anthropic import AnthropicToolAdapter
from actentra.adapters.function_calling import FunctionCallAdapter, ProtectedTool
from actentra.adapters.google_genai import GoogleGenAIToolAdapter
from actentra.adapters.langchain import (
    LangChainToolWrapper,
    LangGraphToolAdapter,
    wrap_langchain_tool,
    wrap_langgraph_tools,
)
from actentra.adapters.llamaindex import LlamaIndexToolWrapper, wrap_llamaindex_tool

__all__ = [
    "AnthropicToolAdapter",
    "FunctionCallAdapter",
    "GoogleGenAIToolAdapter",
    "LangChainToolWrapper",
    "LangGraphToolAdapter",
    "LlamaIndexToolWrapper",
    "ProtectedTool",
    "wrap_langchain_tool",
    "wrap_langgraph_tools",
    "wrap_llamaindex_tool",
]
