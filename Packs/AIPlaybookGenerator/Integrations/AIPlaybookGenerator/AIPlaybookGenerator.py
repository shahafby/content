import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

import json
import uuid
import urllib3

urllib3.disable_warnings()

# --- Constants ---

ANTHROPIC_VERSION = "2023-06-01"

PLAYBOOK_SCHEMA_DESCRIPTION = """
You are an expert XSOAR (Cortex XSOAR) playbook architect. Your task is to generate a valid XSOAR playbook
in JSON format from a natural language description of a security workflow.

## XSOAR Playbook JSON Structure

A playbook is a JSON object with these top-level fields:
- "name": string - The playbook display name
- "description": string - What this playbook does
- "startTaskId": "0" - Always "0"
- "tasks": object - Dictionary of task objects keyed by string task IDs ("0", "1", "2", ...)
- "inputs": array - Playbook input parameters
- "outputs": array - Playbook output parameters
- "fromVersion": "6.5.0"
- "version": -1

## Task Types

### start task (always task "0"):
{
  "id": "0",
  "type": "start",
  "task": {"id": "<uuid>", "version": -1, "name": "", "iscommand": false, "brand": "", "description": ""},
  "nexttasks": {"#none#": ["1"]},
  "separatecontext": false
}

### regular task (executes a command from an integration):
{
  "id": "<task_number>",
  "type": "regular",
  "task": {
    "id": "<uuid>",
    "version": -1,
    "name": "Human readable task name",
    "description": "What this task does",
    "script": "IntegrationBrand|||command-name",
    "type": "regular",
    "iscommand": true,
    "brand": "IntegrationBrand"
  },
  "nexttasks": {"#none#": ["<next_task_id>"]},
  "scriptarguments": {
    "argument_name": {"simple": "value or ${context.path}"}
  },
  "separatecontext": false
}

### condition task (branching logic):
{
  "id": "<task_number>",
  "type": "condition",
  "task": {
    "id": "<uuid>",
    "version": -1,
    "name": "Description of what is being checked",
    "type": "condition",
    "iscommand": false,
    "brand": ""
  },
  "nexttasks": {
    "yes": ["<task_id_if_yes>"],
    "#default#": ["<task_id_if_no>"]
  },
  "conditions": [
    {
      "label": "yes",
      "condition": [
        [
          {
            "operator": "isNotEmpty",
            "left": {"value": {"simple": "context.variable"}, "iscontext": true},
            "right": {"value": {}}
          }
        ]
      ]
    }
  ],
  "separatecontext": false
}

### title task (section header, no execution):
{
  "id": "<task_number>",
  "type": "title",
  "task": {
    "id": "<uuid>",
    "version": -1,
    "name": "Section Name",
    "type": "title",
    "iscommand": false,
    "brand": "",
    "description": ""
  },
  "nexttasks": {"#none#": ["<next_task_id>"]},
  "separatecontext": false
}

### playbook task (call sub-playbook):
{
  "id": "<task_number>",
  "type": "playbook",
  "task": {
    "id": "<uuid>",
    "version": -1,
    "name": "Sub-Playbook Name",
    "description": "What this sub-playbook does",
    "playbookName": "Exact Sub-Playbook ID",
    "type": "playbook",
    "iscommand": false,
    "brand": ""
  },
  "nexttasks": {"#none#": ["<next_task_id>"]},
  "scriptarguments": {
    "input_name": {"simple": "value"}
  },
  "separatecontext": true
}

## Condition Operators
Available operators: isNotEmpty, isEmpty, isExists, isEqualString, isNotEqualString,
containsString, notContainsString, startsWith, endsWith, isGreaterThan, isLessThan

## Context Variable References
- Use ${inputs.InputName} to reference playbook inputs
- Use ${incident.fieldname} to reference incident fields
- Use ${BrandName.Command.Field} to reference command outputs

## Inputs Format
Each input:
{
  "key": "InputName",
  "value": {"simple": "default_value_or_empty_string"},
  "required": true/false,
  "description": "What this input is for"
}

## Outputs Format
Each output:
{
  "contextPath": "PlaybookName.OutputField",
  "description": "What this output contains",
  "type": "String"
}

## Important Rules
1. Every UUID must be unique. Use proper UUID v4 format.
2. Task IDs are sequential strings: "0", "1", "2", ...
3. The last task should have nexttasks with an empty array: {"#none#": []}
4. The script field format for integration commands is: "BrandName|||command-name"
5. Every playbook must start with a "start" type task at ID "0"
6. Organize tasks into logical sections using "title" type tasks
7. Use conditions to branch based on data availability or results
8. Set separatecontext to true for sub-playbook tasks
"""

GENERATION_PROMPT_TEMPLATE = """
{schema}

## Available Integration Commands
The following integration commands are available in this XSOAR instance and can be used in the playbook:

{available_commands}

## User Request
Generate a complete, valid XSOAR playbook JSON for the following workflow description:

"{user_description}"

## Requirements
- Return ONLY valid JSON, no markdown formatting, no code fences, no explanation
- Generate unique UUIDs for each task
- Ensure all nexttasks point to valid task IDs
- Include appropriate inputs and outputs based on the workflow
- Use title tasks to organize the playbook into logical sections
- Use condition tasks for branching where applicable
- Reference available integration commands where they match the workflow needs
- If a command is not available, use a descriptive task name and leave script empty
- Make the playbook production-ready with proper error handling considerations
"""

REFINEMENT_PROMPT_TEMPLATE = """
The following XSOAR playbook JSON has validation issues. Fix them and return the corrected JSON.

## Issues Found:
{issues}

## Current Playbook JSON:
{playbook_json}

Return ONLY the corrected valid JSON, no markdown, no explanation.
"""

# Well-known XSOAR commands that are commonly available
COMMON_COMMANDS = [
    {"brand": "Builtin", "name": "setIncident", "description": "Set incident fields"},
    {"brand": "Builtin", "name": "closeInvestigation", "description": "Close the current investigation"},
    {"brand": "Builtin", "name": "assignAnalystToIncident", "description": "Assign an analyst to the incident"},
    {"brand": "Builtin", "name": "send-notification", "description": "Send notification email"},
    {"brand": "", "name": "Print", "description": "Print a value to the war room"},
    {"brand": "", "name": "SetAndHandleEmpty", "description": "Set a context key, handling empty values"},
    {"brand": "", "name": "IsIntegrationAvailable", "description": "Check if an integration is available"},
    {"brand": "", "name": "EmailAskUser", "description": "Send an email asking a user a question"},
    {"brand": "", "name": "ScheduleGenericPolling", "description": "Schedule a polling command"},
]


# --- LLM Client Classes ---

class LLMClient:
    """Base class for LLM API clients."""

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        raise NotImplementedError


class AnthropicLLMClient(LLMClient):
    """Client for the Anthropic Claude API."""

    def __init__(self, base_url: str, api_key: str, model: str, verify: bool, proxy: bool,
                 max_tokens: int, temperature: float | None):
        self.client = BaseClient(base_url=base_url, proxy=proxy, verify=verify)
        self.api_key = api_key
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.headers = {
            "x-api-key": self.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "Content-Type": "application/json",
        }

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        if self.temperature is not None:
            body["temperature"] = self.temperature

        response = self.client._http_request(
            method="POST",
            url_suffix="v1/messages",
            json_data=body,
            headers=self.headers,
        )
        content = response.get("content", [])
        for item in content:
            if item.get("type") == "text":
                return item.get("text", "")
        raise DemistoException("No text content in Anthropic response.")


class OpenAILLMClient(LLMClient):
    """Client for the OpenAI Chat Completions API."""

    def __init__(self, base_url: str, api_key: str, model: str, verify: bool, proxy: bool,
                 max_tokens: int, temperature: float | None):
        self.client = BaseClient(base_url=base_url, proxy=proxy, verify=verify)
        self.api_key = api_key
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self.temperature is not None:
            body["temperature"] = self.temperature

        response = self.client._http_request(
            method="POST",
            url_suffix="v1/chat/completions",
            json_data=body,
            headers=self.headers,
        )
        choices = response.get("choices", [])
        if choices:
            return choices[0].get("message", {}).get("content", "")
        raise DemistoException("No choices in OpenAI response.")


# --- Playbook Validation ---

def validate_playbook_structure(playbook: dict) -> list[str]:
    """Validates the generated playbook JSON structure and returns a list of issues found."""
    issues: list[str] = []

    if "name" not in playbook:
        issues.append("Missing 'name' field.")
    if "startTaskId" not in playbook:
        issues.append("Missing 'startTaskId' field.")
    if playbook.get("startTaskId") != "0":
        issues.append("'startTaskId' must be '0'.")

    tasks = playbook.get("tasks", {})
    if not tasks:
        issues.append("No tasks defined.")
        return issues

    if "0" not in tasks:
        issues.append("Missing start task (id '0').")

    task_ids = set(tasks.keys())

    for task_id, task_data in tasks.items():
        task_inner = task_data.get("task", {})
        task_type = task_data.get("type", "")

        if not task_type:
            issues.append(f"Task '{task_id}' missing 'type' field.")

        if task_id == "0" and task_type != "start":
            issues.append(f"Task '0' must be type 'start', got '{task_type}'.")

        # Validate nexttasks references
        nexttasks = task_data.get("nexttasks", {})
        for label, targets in nexttasks.items():
            if not isinstance(targets, list):
                issues.append(f"Task '{task_id}' nexttasks['{label}'] must be a list.")
                continue
            for target_id in targets:
                if target_id and target_id not in task_ids:
                    issues.append(
                        f"Task '{task_id}' references non-existent task '{target_id}' in nexttasks."
                    )

        # Validate condition tasks have conditions
        if task_type == "condition" and "conditions" not in task_data:
            issues.append(f"Condition task '{task_id}' missing 'conditions' field.")

        # Validate regular tasks with commands have script field
        if task_type == "regular" and task_inner.get("iscommand") and not task_inner.get("script"):
            issues.append(f"Regular command task '{task_id}' missing 'script' field.")

        # Validate UUIDs exist in task inner
        if task_type != "start" and not task_inner.get("id"):
            issues.append(f"Task '{task_id}' inner task missing 'id' (UUID).")

    return issues


def fix_playbook_uuids(playbook: dict) -> dict:
    """Ensures all tasks have valid unique UUIDs."""
    tasks = playbook.get("tasks", {})
    for task_id, task_data in tasks.items():
        task_inner = task_data.get("task", {})
        if not task_inner.get("id") or len(str(task_inner.get("id", ""))) < 10:
            new_uuid = str(uuid.uuid4())
            task_inner["id"] = new_uuid
        if "taskid" not in task_data:
            task_data["taskid"] = task_inner.get("id", str(uuid.uuid4()))
        if "version" not in task_inner:
            task_inner["version"] = -1
    return playbook


def ensure_playbook_defaults(playbook: dict) -> dict:
    """Sets required default fields if missing."""
    playbook.setdefault("version", -1)
    playbook.setdefault("starttaskid", playbook.pop("startTaskId", "0"))
    playbook.setdefault("fromversion", "6.5.0")
    playbook.setdefault("inputs", [])
    playbook.setdefault("outputs", [])
    playbook.setdefault("tests", ["No tests (auto formatted)"])
    playbook.setdefault("view", json.dumps({
        "linkLabelsPosition": {},
        "paper": {"dimensions": {"height": 500, "width": 400, "x": 50, "y": 50}},
    }))

    # Normalize task field names (camelCase -> lowercase as XSOAR expects)
    if "tasks" in playbook:
        normalized_tasks = {}
        for tid, tdata in playbook["tasks"].items():
            normalized = {}
            for key, value in tdata.items():
                norm_key = key
                if key == "nextTasks":
                    norm_key = "nexttasks"
                elif key == "separateContext":
                    norm_key = "separatecontext"
                elif key == "scriptArguments":
                    norm_key = "scriptarguments"
                normalized[norm_key] = value

            normalized.setdefault("separatecontext", False)

            # Ensure taskid field
            if "taskid" not in normalized:
                task_inner = normalized.get("task", {})
                normalized["taskid"] = task_inner.get("id", str(uuid.uuid4()))

            normalized_tasks[tid] = normalized
        playbook["tasks"] = normalized_tasks

    return playbook


# --- Command Helpers ---

def get_available_commands_text(additional_commands: str | None) -> str:
    """Builds a text listing of available commands for the LLM prompt."""
    lines = []
    for cmd in COMMON_COMMANDS:
        brand = cmd["brand"]
        name = cmd["name"]
        desc = cmd["description"]
        if brand:
            lines.append(f"- {brand}|||{name}: {desc}")
        else:
            lines.append(f"- {name}: {desc}")

    if additional_commands:
        lines.append("\n### Additional commands specified by user:")
        lines.append(additional_commands)

    return "\n".join(lines)


def extract_json_from_response(text: str) -> dict:
    """Extracts JSON from LLM response, handling markdown code fences."""
    text = text.strip()

    # Strip markdown code fences
    if text.startswith("```"):
        lines = text.split("\n")
        # Remove first line (```json or ```)
        lines = lines[1:]
        # Remove last line if it's ```
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    return json.loads(text)


def build_llm_client(params: dict) -> LLMClient:
    """Builds the appropriate LLM client based on configuration."""
    provider = params.get("llm_provider", "anthropic")
    api_key = params.get("apikey", {}).get("password", "")
    base_url = params.get("url", "")
    model = params.get("model_freetext") or params.get("model_select", "")
    verify = not params.get("insecure", False)
    proxy = params.get("proxy", False)
    max_tokens = int(params.get("max_tokens", "4096"))

    temperature_raw = params.get("temperature")
    temperature = float(temperature_raw) if temperature_raw else None

    if provider == "openai":
        base_url = base_url or "https://api.openai.com/"
        return OpenAILLMClient(
            base_url=base_url, api_key=api_key, model=model,
            verify=verify, proxy=proxy, max_tokens=max_tokens, temperature=temperature,
        )
    else:
        base_url = base_url or "https://api.anthropic.com/"
        return AnthropicLLMClient(
            base_url=base_url, api_key=api_key, model=model,
            verify=verify, proxy=proxy, max_tokens=max_tokens, temperature=temperature,
        )


# --- Command Functions ---

def test_module(llm_client: LLMClient) -> str:
    """Tests API connectivity."""
    try:
        response = llm_client.generate(
            system_prompt="You are a test assistant.",
            user_prompt='Reply with exactly: {"status": "ok"}',
        )
        if response:
            return "ok"
        return "Could not get a response from the LLM API."
    except DemistoException as e:
        if "Forbidden" in str(e) or "Authorization" in str(e) or "401" in str(e):
            return "Authorization Error: make sure the API Key is correctly set."
        raise


def generate_playbook_command(llm_client: LLMClient, args: dict[str, Any]) -> CommandResults:
    """Main command: generates an XSOAR playbook from a natural language description."""
    description = args.get("description", "")
    if not description:
        raise ValueError("A 'description' of the desired playbook workflow is required.")

    playbook_name = args.get("playbook_name", "")
    additional_commands = args.get("available_commands")
    save_to_xsoar = argToBoolean(args.get("save_to_xsoar", "false"))
    max_refinement_attempts = int(args.get("max_refinement_attempts", "2"))

    # Build the prompt
    available_commands_text = get_available_commands_text(additional_commands)
    user_prompt = GENERATION_PROMPT_TEMPLATE.format(
        schema=PLAYBOOK_SCHEMA_DESCRIPTION,
        available_commands=available_commands_text,
        user_description=description,
    )

    demisto.debug("ai-playbook-generator Sending generation request to LLM...")
    raw_response = llm_client.generate(
        system_prompt="You are an expert XSOAR playbook architect. Return only valid JSON.",
        user_prompt=user_prompt,
    )

    # Parse JSON
    try:
        playbook = extract_json_from_response(raw_response)
    except json.JSONDecodeError as e:
        raise DemistoException(
            f"LLM returned invalid JSON. Parse error: {e}\n\nRaw response (first 500 chars):\n{raw_response[:500]}"
        )

    # If the response is a list (like Use_Case_Builder pattern), unwrap it
    if isinstance(playbook, list):
        playbook = playbook[0] if playbook else {}

    # Override name if user specified one
    if playbook_name:
        playbook["name"] = playbook_name

    # Post-process: fix UUIDs, set defaults, normalize field names
    playbook = fix_playbook_uuids(playbook)
    playbook = ensure_playbook_defaults(playbook)

    # Validate
    issues = validate_playbook_structure(playbook)

    # Attempt refinement if there are issues
    attempt = 0
    while issues and attempt < max_refinement_attempts:
        attempt += 1
        demisto.debug(f"ai-playbook-generator Refinement attempt {attempt}: {issues}")
        refinement_prompt = REFINEMENT_PROMPT_TEMPLATE.format(
            issues="\n".join(f"- {i}" for i in issues),
            playbook_json=json.dumps(playbook, indent=2),
        )
        raw_response = llm_client.generate(
            system_prompt="You are an expert XSOAR playbook architect. Fix the issues and return only valid JSON.",
            user_prompt=refinement_prompt,
        )
        try:
            playbook = extract_json_from_response(raw_response)
            if isinstance(playbook, list):
                playbook = playbook[0] if playbook else {}
            if playbook_name:
                playbook["name"] = playbook_name
            playbook = fix_playbook_uuids(playbook)
            playbook = ensure_playbook_defaults(playbook)
            issues = validate_playbook_structure(playbook)
        except json.JSONDecodeError:
            demisto.debug(f"ai-playbook-generator Refinement attempt {attempt} returned invalid JSON, retrying...")
            continue

    # Build output
    task_count = len(playbook.get("tasks", {}))
    input_count = len(playbook.get("inputs", []))
    output_count = len(playbook.get("outputs", []))
    final_issues = validate_playbook_structure(playbook)

    status = "Valid" if not final_issues else "Has warnings"
    playbook_json_str = json.dumps(playbook, indent=2)

    # Build human-readable summary
    task_summary_lines = []
    tasks = playbook.get("tasks", {})
    for tid in sorted(tasks.keys(), key=lambda x: int(x) if x.isdigit() else 999):
        t = tasks[tid]
        t_type = t.get("type", "unknown")
        t_name = t.get("task", {}).get("name", "(unnamed)")
        task_summary_lines.append(f"| {tid} | {t_type} | {t_name} |")

    task_table = "| ID | Type | Name |\n|---|---|---|\n" + "\n".join(task_summary_lines)

    readable = (
        f"## Generated Playbook: {playbook.get('name', 'Untitled')}\n\n"
        f"**Status:** {status}\n"
        f"**Tasks:** {task_count} | **Inputs:** {input_count} | **Outputs:** {output_count}\n\n"
        f"### Task Flow\n{task_table}\n"
    )

    if final_issues:
        readable += f"\n### Warnings\n" + "\n".join(f"- {i}" for i in final_issues) + "\n"

    # Optionally save to XSOAR
    save_result = ""
    if save_to_xsoar:
        try:
            save_body = [playbook] if not isinstance(playbook, list) else playbook
            demisto.executeCommand("core-api-post", {"uri": "/playbook/save", "body": save_body})
            save_result = f"\n**Saved to XSOAR as:** {playbook.get('name', 'Untitled')}"
            readable += save_result
        except Exception as e:
            readable += f"\n**Failed to save to XSOAR:** {e}"

    outputs = {
        "AIPlaybookGenerator.Playbook": {
            "name": playbook.get("name", "Untitled"),
            "status": status,
            "task_count": task_count,
            "input_count": input_count,
            "output_count": output_count,
            "issues": final_issues,
            "json": playbook_json_str,
        }
    }

    return CommandResults(
        readable_output=readable,
        outputs=outputs,
        raw_response=playbook,
    )


def validate_playbook_command(args: dict[str, Any]) -> CommandResults:
    """Validates playbook JSON structure without LLM."""
    playbook_json_str = args.get("playbook_json", "")
    if not playbook_json_str:
        raise ValueError("'playbook_json' argument is required.")

    try:
        playbook = json.loads(playbook_json_str)
    except json.JSONDecodeError as e:
        return CommandResults(
            readable_output=f"## Validation Failed\n\nInvalid JSON: {e}",
            outputs={"AIPlaybookGenerator.Validation": {"valid": False, "issues": [f"Invalid JSON: {e}"]}},
        )

    if isinstance(playbook, list):
        playbook = playbook[0] if playbook else {}

    issues = validate_playbook_structure(playbook)
    valid = len(issues) == 0

    if valid:
        readable = "## Validation Passed\n\nThe playbook JSON structure is valid."
    else:
        readable = "## Validation Issues Found\n\n" + "\n".join(f"- {i}" for i in issues)

    return CommandResults(
        readable_output=readable,
        outputs={"AIPlaybookGenerator.Validation": {"valid": valid, "issues": issues}},
    )


def list_common_commands_command(args: dict[str, Any]) -> CommandResults:
    """Lists common XSOAR commands that can be used in playbooks."""
    rows = []
    for cmd in COMMON_COMMANDS:
        brand = cmd["brand"] or "(Script)"
        script_ref = f"{cmd['brand']}|||{cmd['name']}" if cmd["brand"] else cmd["name"]
        rows.append({"Brand": brand, "Command": cmd["name"], "Script Reference": script_ref, "Description": cmd["description"]})

    readable = tableToMarkdown("Available Common XSOAR Commands", rows, headers=["Brand", "Command", "Script Reference", "Description"])
    return CommandResults(
        readable_output=readable,
        outputs={"AIPlaybookGenerator.AvailableCommands": rows},
    )


# --- Main ---

def main() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    try:
        llm_client = build_llm_client(params)

        if command == "test-module":
            return_results(test_module(llm_client))
        elif command == "ai-generate-playbook":
            return_results(generate_playbook_command(llm_client, args))
        elif command == "ai-validate-playbook":
            return_results(validate_playbook_command(args))
        elif command == "ai-list-common-commands":
            return_results(list_common_commands_command(args))
        else:
            raise NotImplementedError(f"Command '{command}' is not implemented.")
    except Exception as e:
        return_error(f"Failed to execute {command} command. Error: {e!s}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
