import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401


def main() -> None:
    """War-room script wrapper for the ai-generate-playbook command.

    Reads arguments from the script invocation and delegates to the
    AIPlaybookGenerator integration command.
    """
    try:
        args = demisto.args()
        description = args.get("description", "")
        if not description:
            raise ValueError(
                "Please provide a 'description' argument with the natural language "
                "description of the playbook you want to generate."
            )

        command_args: dict[str, Any] = {"description": description}

        if args.get("playbook_name"):
            command_args["playbook_name"] = args["playbook_name"]
        if args.get("save_to_xsoar"):
            command_args["save_to_xsoar"] = args["save_to_xsoar"]
        if args.get("available_commands"):
            command_args["available_commands"] = args["available_commands"]

        results = demisto.executeCommand("ai-generate-playbook", command_args)
        return_results(results)

    except Exception as e:
        return_error(f"Failed to generate playbook: {e!s}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
