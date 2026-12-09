"""Deep Agents graph for kagent BYO (part 09).

Changes from the LangGraph currency sample (python/samples/langgraph/currency):
- create_deep_agent replaces create_react_agent. It returns a compiled LangGraph graph with
  planning (write_todos), a virtual file system kept in graph state, and subagents (task).
- The model goes through agentgateway. OPENAI_BASE_URL and MODEL_NAME are literal Harness env
  values. OPENAI_API_KEY is a placeholder: the Agent Substrate egress gateway replaces the
  Authorization header with the session owner's token (kagent token propagation).
- The checkpointer lives under /data, the only directory kept across the per-turn suspend.
  Deep Agents keeps todos and files in graph state, so they survive with the checkpoint.

Check create_deep_agent's signature for the deepagents version you lock: older releases take
`instructions=` where newer ones take `system_prompt=`.
"""

import os
import sqlite3

from deepagents import create_deep_agent
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.sqlite import SqliteSaver

checkpointer = SqliteSaver(
    sqlite3.connect(os.getenv("KAGENT_CHECKPOINT_DB", "/data/deep-research.sqlite"), check_same_thread=False)
)

model = ChatOpenAI(
    model=os.getenv("MODEL_NAME", "auto"),
    base_url=os.environ["OPENAI_BASE_URL"],
    api_key=os.getenv("OPENAI_API_KEY", "kagent-credential-injected"),
)

SYSTEM_PROMPT = (
    "You are a careful research assistant. Plan with your todo list, keep notes in files, "
    "and answer briefly. If you cannot answer from what you have, say so."
)

graph = create_deep_agent(
    model=model,
    tools=[],
    system_prompt=SYSTEM_PROMPT,
    checkpointer=checkpointer,
)
