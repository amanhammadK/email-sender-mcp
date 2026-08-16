# Email Sender MCP

MCP server for email — tone analysis, thread analysis, reply suggestions, email composition, and SendGrid sending.

## Features

- **5 tools** — analyze_tone, analyze_thread, suggest_reply, compose_email, send_email
- **Tone detection** — formal, casual, urgent, follow-up detection
- **Sentiment analysis** — positive/negative/neutral scoring
- **Thread analysis** — sentiment trends, unresolved questions, action items
- **Reply suggestions** — intent detection and response time estimates
- **Email composition** — professional templates with multiple tones
- **SendGrid integration** — send emails directly via SendGrid API

## Install

```bash
npm install
npm run build
```

## Configure

```bash
cp .env.example .env
# Add your SendGrid credentials
```

## Usage

### With Claude Desktop

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "email": {
      "command": "node",
      "args": ["/path/to/email-sender-mcp/dist/index.js"],
      "env": {
        "SENDGRID_API_KEY": "SG.xxx",
        "SENDGRID_FROM_EMAIL": "you@example.com"
      }
    }
  }
}
```

## Tools

| Tool | Description |
|------|-------------|
| `analyze_tone` | Analyze email tone, sentiment, urgency, and topics |
| `analyze_thread` | Analyze email thread for trends and action items |
| `suggest_reply` | Suggest a reply based on intent analysis |
| `compose_email` | Compose a professional email from intent and key points |
| `send_email` | Send an email via SendGrid |

## License

MIT
