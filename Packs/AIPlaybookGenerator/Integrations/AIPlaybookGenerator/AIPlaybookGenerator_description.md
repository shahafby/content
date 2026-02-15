## AI Playbook Generator

Generate XSOAR playbooks from natural language descriptions using LLMs.

### Setup

1. **Choose an LLM Provider**: Select either Anthropic (Claude) or OpenAI (GPT) as your backend.
2. **API Key**: Provide your API key for the selected provider.
3. **Model**: Choose a model. For best results with playbook generation, use a capable model like `claude-sonnet-4-5-20250929` or `gpt-4o`.
4. **Max Tokens**: Set to at least 4096 for playbook generation (playbooks can be large JSON documents).

### Usage

Describe the security workflow you want to automate in plain English:

```
!ai-generate-playbook description="When a phishing email is reported, extract the sender IP, check it against VirusTotal, and if malicious, block the sender in the email gateway and notify the SOC team."
```

### Tips for Best Results

- **Be specific**: Mention the integrations and commands you want to use.
- **Describe the logic**: Explain conditions and branching (e.g., "if the IP is malicious, then...").
- **Name your playbook**: Use the `playbook_name` argument for a custom name.
- **Provide available commands**: Use `available_commands` to tell the LLM about your specific integrations.
