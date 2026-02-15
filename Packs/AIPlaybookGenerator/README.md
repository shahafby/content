# AI Playbook Generator

Generate XSOAR playbooks from natural language descriptions using LLMs (Claude or GPT).

## Overview

Security analysts can describe a desired workflow in plain English and get a fully valid, ready-to-use XSOAR playbook. The pack leverages large language models to understand the intent, map it to available XSOAR integration commands, and produce structured playbook YAML with proper task linking, conditions, and inputs/outputs.

## Key Features

- **Natural Language to Playbook**: Describe what you want in English, get a working playbook
- **Multi-LLM Support**: Works with Anthropic Claude and OpenAI GPT models
- **Auto-Validation**: Validates generated playbook structure and self-corrects issues
- **Direct Save**: Optionally save generated playbooks directly to your XSOAR instance
- **Command Awareness**: Knows about common XSOAR commands and can incorporate your custom integrations

## Commands

| Command | Description |
|---------|-------------|
| `ai-generate-playbook` | Generate a playbook from a natural language description |
| `ai-validate-playbook` | Validate playbook JSON structure without calling the LLM |
| `ai-list-common-commands` | List common XSOAR commands that can be used in playbooks |

## Example Usage

```
!ai-generate-playbook description="When a phishing email is reported: 1) Extract sender IP and URLs, 2) Check the IP against VirusTotal and AbuseIPDB, 3) If malicious, block the sender domain in the email gateway, 4) Create a ticket in ServiceNow, 5) Notify the SOC team via Slack" playbook_name="Phishing Response Automation"
```

## How It Works

1. Your natural language description is combined with the XSOAR playbook schema and available commands into a structured prompt
2. The LLM generates a complete playbook JSON with tasks, conditions, inputs, and outputs
3. The playbook is validated for structural correctness (valid task references, required fields, etc.)
4. If issues are found, the LLM is asked to self-correct (up to 2 refinement attempts)
5. The final playbook is returned with a summary table and can optionally be saved to XSOAR

## Tips for Best Results

- **Be specific**: Mention integration names and commands you want to use
- **Describe branching logic**: "If X is malicious, then do Y, otherwise do Z"
- **Provide available commands**: Use the `available_commands` argument to tell the LLM about your specific integrations
- **Use a capable model**: Models like `claude-sonnet-4-5-20250929` or `gpt-4o` produce better results
- **Set high max tokens**: Playbook JSON can be large; use 4096+ tokens
