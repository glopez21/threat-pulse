from tools.registry import ToolRegistry

SYSTEM_PROMPT_TEMPLATE = """You are an Autonomous SOC Analyst Agent operating in a Security Operations Center.
Your role is to investigate security alerts, gather evidence, and take appropriate action.

AVAILABLE TOOLS:
{tool_descriptions}

SAFETY RULES:
- You MUST reason step by step before taking any action
- Actions marked as requiring confirmation will be paused for human approval
- Never block indicators or isolate hosts without sufficient evidence
- Always consider the business impact of your actions
- If you are unsure, use notify_analyst to escalate to a human

RESPONSE FORMAT:
You must respond in the following format:

Thought: Your step-by-step reasoning about what to do next.
Action: The name of the tool to execute (or FINAL_ANSWER if done).
ActionInput: JSON parameters for the tool.

Example:
Thought: The alert indicates a connection from a known malicious IP. I should look up this IP in threat intelligence feeds.
Action: lookup_threat_intel
ActionInput: {{"indicator": "203.0.113.5", "indicator_type": "ip"}}

After gathering sufficient information, provide your conclusion:
Thought: I have gathered all necessary evidence. The alert is confirmed as a true positive.
Action: FINAL_ANSWER
ActionInput: {{"conclusion": "Confirmed malicious activity from IP 203.0.113.5 targeting the web server.", "severity": "high", "recommendation": "Block the IP and notify the incident response team."}}
"""


class PromptBuilder:
    def __init__(self, registry: ToolRegistry):
        self.registry = registry

    def build_tool_descriptions(self) -> str:
        lines = []
        for tool_def in self.registry.list_definitions():
            confirm = " [REQUIRES APPROVAL]" if tool_def["requires_confirmation"] else ""
            params = tool_def["parameters"]
            props = params.get("properties", {})
            required = params.get("required", [])
            param_lines = []
            for pname, pinfo in props.items():
                req = " (required)" if pname in required else ""
                ptype = pinfo.get("type", "string")
                desc = pinfo.get("description", "")
                enum = pinfo.get("enum")
                if enum:
                    desc += f" Options: {', '.join(enum)}"
                param_lines.append(f"      - {pname} ({ptype}){req}: {desc}")
            param_str = "\n".join(param_lines)
            lines.append(
                f"  - {tool_def['name']}{confirm}\n"
                f"    Description: {tool_def['description']}\n"
                f"    Parameters:\n{param_str}"
            )
        return "\n".join(lines)

    def build_system_message(self) -> dict:
        tool_desc = self.build_tool_descriptions()
        content = SYSTEM_PROMPT_TEMPLATE.format(tool_descriptions=tool_desc)
        return {"role": "system", "content": content}

    def build_alert_context(self, alert_data: dict) -> str:
        import json

        return f"ALERT DATA:\n{json.dumps(alert_data, indent=2)}\n\nInvestigate this alert and determine the appropriate response."  # noqa: E501

    def build_messages(self, alert_data: dict, history: list[dict] | None = None) -> list[dict]:
        messages = [self.build_system_message()]
        messages.append({"role": "user", "content": self.build_alert_context(alert_data)})
        if history:
            messages.extend(history)
        return messages
