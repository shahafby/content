import json
import pytest

from AIPlaybookGenerator import (
    validate_playbook_structure,
    fix_playbook_uuids,
    ensure_playbook_defaults,
    extract_json_from_response,
    get_available_commands_text,
    COMMON_COMMANDS,
)


# --- Test Data ---

VALID_PLAYBOOK = {
    "name": "Test Playbook",
    "startTaskId": "0",
    "tasks": {
        "0": {
            "id": "0",
            "type": "start",
            "task": {"id": "aaaa-bbbb-cccc-dddd", "version": -1, "name": "", "iscommand": False, "brand": ""},
            "nexttasks": {"#none#": ["1"]},
        },
        "1": {
            "id": "1",
            "type": "title",
            "task": {"id": "1111-2222-3333-4444", "version": -1, "name": "Investigation", "type": "title", "iscommand": False, "brand": ""},
            "nexttasks": {"#none#": ["2"]},
        },
        "2": {
            "id": "2",
            "type": "regular",
            "task": {
                "id": "5555-6666-7777-8888",
                "version": -1,
                "name": "Enrich IP",
                "description": "Enrich an IP address",
                "script": "VirusTotal|||ip",
                "type": "regular",
                "iscommand": True,
                "brand": "VirusTotal",
            },
            "nexttasks": {"#none#": ["3"]},
            "scriptarguments": {"ip": {"simple": "${inputs.IPAddress}"}},
        },
        "3": {
            "id": "3",
            "type": "title",
            "task": {"id": "9999-aaaa-bbbb-cccc", "version": -1, "name": "Done", "type": "title", "iscommand": False, "brand": ""},
            "nexttasks": {"#none#": []},
        },
    },
    "inputs": [
        {"key": "IPAddress", "value": {"simple": ""}, "required": True, "description": "IP to investigate"}
    ],
    "outputs": [],
}

MINIMAL_PLAYBOOK = {
    "name": "Minimal",
    "startTaskId": "0",
    "tasks": {
        "0": {
            "id": "0",
            "type": "start",
            "task": {"id": "start-uuid"},
            "nexttasks": {"#none#": ["1"]},
        },
        "1": {
            "id": "1",
            "type": "title",
            "task": {"id": "end-uuid", "name": "Done", "type": "title"},
            "nexttasks": {"#none#": []},
        },
    },
}


# --- validate_playbook_structure tests ---

class TestValidatePlaybookStructure:
    def test_valid_playbook(self):
        issues = validate_playbook_structure(VALID_PLAYBOOK)
        assert issues == []

    def test_missing_name(self):
        pb = {**VALID_PLAYBOOK}
        del pb["name"]
        issues = validate_playbook_structure(pb)
        assert any("name" in i for i in issues)

    def test_missing_start_task_id(self):
        pb = {**VALID_PLAYBOOK, "startTaskId": "99"}
        issues = validate_playbook_structure(pb)
        assert any("'0'" in i for i in issues)

    def test_missing_tasks(self):
        pb = {"name": "Test", "startTaskId": "0", "tasks": {}}
        issues = validate_playbook_structure(pb)
        assert any("No tasks" in i for i in issues)

    def test_broken_nexttask_reference(self):
        pb = {
            "name": "Test",
            "startTaskId": "0",
            "tasks": {
                "0": {
                    "id": "0",
                    "type": "start",
                    "task": {"id": "uuid"},
                    "nexttasks": {"#none#": ["99"]},
                },
            },
        }
        issues = validate_playbook_structure(pb)
        assert any("non-existent task '99'" in i for i in issues)

    def test_condition_without_conditions_field(self):
        pb = {
            "name": "Test",
            "startTaskId": "0",
            "tasks": {
                "0": {
                    "id": "0",
                    "type": "start",
                    "task": {"id": "uuid"},
                    "nexttasks": {"#none#": ["1"]},
                },
                "1": {
                    "id": "1",
                    "type": "condition",
                    "task": {"id": "uuid2", "type": "condition", "iscommand": False},
                    "nexttasks": {"#default#": []},
                },
            },
        }
        issues = validate_playbook_structure(pb)
        assert any("conditions" in i for i in issues)

    def test_start_task_wrong_type(self):
        pb = {
            "name": "Test",
            "startTaskId": "0",
            "tasks": {
                "0": {
                    "id": "0",
                    "type": "regular",
                    "task": {"id": "uuid"},
                    "nexttasks": {"#none#": []},
                },
            },
        }
        issues = validate_playbook_structure(pb)
        assert any("type 'start'" in i for i in issues)

    def test_command_task_missing_script(self):
        pb = {
            "name": "Test",
            "startTaskId": "0",
            "tasks": {
                "0": {
                    "id": "0",
                    "type": "start",
                    "task": {"id": "uuid"},
                    "nexttasks": {"#none#": ["1"]},
                },
                "1": {
                    "id": "1",
                    "type": "regular",
                    "task": {"id": "uuid2", "iscommand": True, "script": ""},
                    "nexttasks": {"#none#": []},
                },
            },
        }
        issues = validate_playbook_structure(pb)
        assert any("script" in i for i in issues)


# --- fix_playbook_uuids tests ---

class TestFixPlaybookUuids:
    def test_adds_missing_uuids(self):
        pb = {
            "tasks": {
                "0": {"id": "0", "type": "start", "task": {"id": ""}},
                "1": {"id": "1", "type": "title", "task": {"name": "Done"}},
            }
        }
        result = fix_playbook_uuids(pb)
        assert len(result["tasks"]["0"]["task"]["id"]) > 10
        assert "taskid" in result["tasks"]["0"]

    def test_preserves_existing_uuids(self):
        existing_uuid = "aaaa-bbbb-cccc-dddd-eeeeffffgggg"
        pb = {
            "tasks": {
                "0": {"id": "0", "type": "start", "task": {"id": existing_uuid}},
            }
        }
        result = fix_playbook_uuids(pb)
        assert result["tasks"]["0"]["task"]["id"] == existing_uuid


# --- ensure_playbook_defaults tests ---

class TestEnsurePlaybookDefaults:
    def test_sets_defaults(self):
        pb = {"name": "Test", "startTaskId": "0", "tasks": {}}
        result = ensure_playbook_defaults(pb)
        assert result.get("version") == -1
        assert result.get("starttaskid") == "0"
        assert result.get("fromversion") == "6.5.0"
        assert "inputs" in result
        assert "outputs" in result
        assert "tests" in result

    def test_normalizes_camel_case_keys(self):
        pb = {
            "name": "Test",
            "startTaskId": "0",
            "tasks": {
                "0": {
                    "id": "0",
                    "type": "start",
                    "task": {"id": "uuid"},
                    "nextTasks": {"#none#": ["1"]},
                    "separateContext": False,
                },
                "1": {
                    "id": "1",
                    "type": "title",
                    "task": {"id": "uuid2", "name": "Done"},
                    "nextTasks": {"#none#": []},
                },
            },
        }
        result = ensure_playbook_defaults(pb)
        assert "nexttasks" in result["tasks"]["0"]
        assert "nextTasks" not in result["tasks"]["0"]
        assert "separatecontext" in result["tasks"]["0"]


# --- extract_json_from_response tests ---

class TestExtractJsonFromResponse:
    def test_plain_json(self):
        result = extract_json_from_response('{"name": "Test"}')
        assert result == {"name": "Test"}

    def test_json_with_code_fences(self):
        text = '```json\n{"name": "Test"}\n```'
        result = extract_json_from_response(text)
        assert result == {"name": "Test"}

    def test_json_with_bare_code_fences(self):
        text = '```\n{"name": "Test"}\n```'
        result = extract_json_from_response(text)
        assert result == {"name": "Test"}

    def test_invalid_json_raises(self):
        with pytest.raises(json.JSONDecodeError):
            extract_json_from_response("not json at all")

    def test_json_array(self):
        text = '[{"name": "Test"}]'
        result = extract_json_from_response(text)
        assert isinstance(result, list)
        assert result[0]["name"] == "Test"


# --- get_available_commands_text tests ---

class TestGetAvailableCommandsText:
    def test_includes_common_commands(self):
        text = get_available_commands_text(None)
        assert "setIncident" in text
        assert "closeInvestigation" in text

    def test_includes_additional_commands(self):
        additional = "VirusTotal|||ip: Check an IP\nAbuseIPDB|||check-ip: Check abuse reports"
        text = get_available_commands_text(additional)
        assert "VirusTotal|||ip" in text
        assert "AbuseIPDB|||check-ip" in text
        assert "Additional commands" in text

    def test_no_additional_commands(self):
        text = get_available_commands_text(None)
        assert "Additional commands" not in text


# --- Integration test for full pipeline ---

class TestFullPipeline:
    def test_valid_playbook_passes_all_stages(self):
        """Simulate what happens after LLM returns a valid playbook."""
        pb = VALID_PLAYBOOK.copy()
        pb = fix_playbook_uuids(pb)
        pb = ensure_playbook_defaults(pb)
        issues = validate_playbook_structure(pb)
        assert issues == []
        assert pb.get("starttaskid") == "0"
        assert pb.get("version") == -1

    def test_minimal_playbook_gets_enriched(self):
        """A minimal playbook should get all required defaults."""
        pb = MINIMAL_PLAYBOOK.copy()
        pb = fix_playbook_uuids(pb)
        pb = ensure_playbook_defaults(pb)
        issues = validate_playbook_structure(pb)
        assert issues == []
        assert pb.get("fromversion") == "6.5.0"
        assert "separatecontext" in pb["tasks"]["0"]

    def test_extract_then_validate_cycle(self):
        """Simulate extracting from LLM response and validating."""
        raw_json = json.dumps(VALID_PLAYBOOK)
        wrapped = f"```json\n{raw_json}\n```"
        pb = extract_json_from_response(wrapped)
        pb = fix_playbook_uuids(pb)
        pb = ensure_playbook_defaults(pb)
        issues = validate_playbook_structure(pb)
        assert issues == []
