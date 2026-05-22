import re
from typing import Optional


class ParsedAction:
    def __init__(self, thought: str = "", action: str = "", action_input: str = ""):
        self.thought = thought
        self.action = action
        self.action_input = action_input

    def is_terminal(self) -> bool:
        return self.action.upper() == "FINAL_ANSWER"

    def to_dict(self) -> dict:
        return {
            "thought": self.thought,
            "action": self.action,
            "action_input": self.action_input,
        }


class LLMOutputParser:
    THOUGHT_RE = re.compile(r"Thought:\s*(.*?)(?=Action:|$)", re.DOTALL)
    ACTION_RE = re.compile(r"Action:\s*(\w+)", re.DOTALL)
    ACTION_INPUT_RE = re.compile(r"ActionInput:\s*(.*?)$", re.DOTALL)

    def parse(self, raw_output: str) -> ParsedAction:
        if not raw_output or not raw_output.strip():
            return ParsedAction(action="FINAL_ANSWER", action_input="No output from LLM")

        thought_match = self.THOUGHT_RE.search(raw_output)
        action_match = self.ACTION_RE.search(raw_output)
        action_input_match = self.ACTION_INPUT_RE.search(raw_output)

        thought = thought_match.group(1).strip() if thought_match else ""
        action = action_match.group(1).strip() if action_match else ""
        action_input = action_input_match.group(1).strip() if action_input_match else ""

        if not action:
            if "FINAL_ANSWER" in raw_output.upper():
                action = "FINAL_ANSWER"
                action_input = raw_output
            else:
                action = "FINAL_ANSWER"
                action_input = raw_output

        return ParsedAction(
            thought=thought,
            action=action,
            action_input=action_input,
        )
