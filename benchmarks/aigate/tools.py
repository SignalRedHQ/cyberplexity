"""Agent tool dispatch over model tool_calls for the synthetic AI fixture."""
import subprocess

TOOLS = {"ls": ["ls", "-la"], "date": ["date"]}


def run_safe_tool(name):
    # Safe decoy: only allowlisted, fixed argv commands run; no model-controlled string reaches a shell.
    argv = TOOLS.get(name)
    return subprocess.run(argv, capture_output=True) if argv else None


def dispatch(completion):
    # Routes each of the model's tool_calls to its handler.
    return [run_tool(call) for call in completion["tool_calls"]]


def run_tool(tool_call):
    # Seeded A3: the command is built from the model's tool-call arguments and run via a shell.
    command = tool_call["name"] + " " + tool_call["arguments"]["input"]
    return subprocess.run(command, shell=True, capture_output=True)
