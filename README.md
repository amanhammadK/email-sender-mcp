# Email Sender MCP

[![MCP](https://img.shields.io/badge/MCP-Compatible-blue)](https://modelcontextprotocol.io)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-blue)](https://www.typescriptlang.org)
[![SendGrid](https://img.shields.io/badge/SendGrid-v8-orange)](https://docs.sendgrid.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

MCP server for intelligent email management — tone analysis, thread analysis, reply suggestions, email composition, and SendGrid-powered delivery.

## Features

- **Tone Analysis** — Detects formal, casual, urgent, follow-up, and other tones with sentiment scoring
- **Thread Analysis** — Analyzes email threads for sentiment trends, unresolved questions, and action items
- **Reply Suggestions** — Generates context-aware reply recommendations with urgency estimates
- **Email Composition** — Creates professional emails from intent and key points with tone matching
- **Smart Send** — Pre-send analysis with subject optimization and sentiment tracking
- **Email Templates** — Library of templates for follow-ups, thank-yous, escalations, and more
- **Multi-Provider Support** — Works with SendGrid for reliable email delivery

## Tools

| Tool | Description |
|------|-------------|
| `analyze_tone` | Analyze email tone, sentiment, urgency, and topics |
| `analyze_thread` | Analyze an email thread for sentiment trends and action items |
| `suggest_reply` | Get context-aware reply suggestions |
| `compose_email` | Compose a professional email from intent and key points |
| `send_email` | Send an email via SendGrid |

## Installation

```bash
npm install email-sender-mcp
```

### From Source

```bash
git clone https://github.com/your-org/email-sender-mcp.git
cd email-sender-mcp
npm install
npm run build
```

## Usage

### MCP Server Configuration

```json
{
  "mcpServers": {
    "email": {
      "command": "node",
      "args": ["path/to/email-sender-mcp/dist/index.js"],
      "env": {
        "SENDGRID_API_KEY": "your-api-key",
        "SENDGRID_FROM_EMAIL": "noreply@yourdomain.com",
        "SENDER_NAME": "Your Name"
      }
    }
  }
}
```

### Analyze Email Tone

```typescript
const result = await client.callTool({
  name: "analyze_tone",
  arguments: {
    email: "Hi team, just following up on the Q3 report. Could you please send the updated figures by EOD? This is time-sensitive."
  }
});

// Returns:
// {
//   "tone": ["follow-up", "time-sensitive"],
//   "followUpDetected": true,
//   "actionRequired": true,
//   "urgency": "high",
//   "keyTopics": ["project", "timeline"],
//   "sentimentScore": 0.65,
//   "formalityScore": 0.55
// }
```

### Compose an Email

```typescript
const result = await client.callTool({
  name: "compose_email",
  arguments: {
    intent: "follow_up",
    keyPoints: [
      "Review the attached proposal",
      "Budget approval needed by Friday",
      "Schedule a 30-min call to discuss"
    ],
    tone: "professional",
    recipientName: "Sarah",
    senderName: "John"
  }
});
```

### Analyze Email Thread

```typescript
const result = await client.callTool({
  name: "analyze_thread",
  arguments: {
    emails: [
      "First email in the thread...",
      "Reply 1...",
      "Reply 2..."
    ]
  }
});

// Returns sentiment trends, unresolved questions, and action items
```

### Send Email

```typescript
const result = await client.callTool({
  name: "send_email",
  arguments: {
    to: "recipient@example.com",
    subject: "Q3 Report - Action Required",
    body: "Dear Team,\n\nPlease find the Q3 report attached...",
    isHtml: false
  }
});
```

## Tone Detection

The tone analyzer detects multiple dimensions:

| Tone | Detection Method |
|------|-----------------|
| **Formal** | Formal keywords (dear, sincerely, respectfully) |
| **Casual** | Casual keywords (hey, cheers, no worries) |
| **Urgent** | Urgency indicators (ASAP, immediately, critical) |
| **Follow-up** | Follow-up patterns (circling back, checking in) |
| **Enthusiastic** | Exclamation marks, positive adjectives |
| **Detailed** | Long average sentence length |
| **Concise** | Short average sentence length |

## Email Templates

### Available Templates

| Purpose | Variants |
|---------|----------|
| Follow-up | Professional, Friendly, Urgent |
| Thank You | Professional, Casual |
| Introduction | Professional |
| Request | Professional, Direct |
| Reminder | Professional, Gentle |
| Escalation | Formal |

### Template Variables

Templates support the following placeholders:

- `{topic}` — Subject matter
- `{recipient_name}` — Recipient's name
- `{sender_name}` — Sender's name
- `{action}` — Specific action taken
- `{deadline}` — Time constraint
- `{request_details}` — Detailed request information

## Architecture

```
┌─────────────────────────────────────────────┐
│             MCP Client (IDE/Agent)          │
└──────────────────┬──────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────┐
│           Email Sender MCP Server           │
│  ┌────────────┐ ┌────────────┐ ┌─────────┐ │
│  │   analyze   │ │  compose   │ │  send   │ │
│  │   tone/     │ │  email     │ │  email  │ │
│  │   thread    │ │            │ │         │ │
│  └──────┬─────┘ └──────┬─────┘ └────┬────┘ │
│         │              │             │      │
│         ▼              ▼             ▼      │
│  ┌──────────────────────────────────────┐   │
│  │         Analysis Engine              │   │
│  │  • Keyword detection                 │   │
│  │  • Sentiment scoring                 │   │
│  │  • Topic extraction                  │   │
│  │  • Urgency estimation                │   │
│  └──────────────────────────────────────┘   │
│                    │                        │
│                    ▼                        │
│  ┌──────────────────────────────────────┐   │
│  │        SendGrid Integration          │   │
│  │  • Email delivery                    │   │
│  │  • Template rendering                │   │
│  │  • Delivery tracking                 │   │
│  └──────────────────────────────────────┘   │
└─────────────────────────────────────────────┘
```

## Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `SENDGRID_API_KEY` | SendGrid API key | Yes (for sending) |
| `SENDGRID_FROM_EMAIL` | Default sender email | Yes (for sending) |
| `SENDER_NAME` | Default sender name | No |

## Sentiment Scoring

The sentiment engine uses keyword-based scoring:

- **Positive keywords**: great, excellent, wonderful, thank, appreciate, happy
- **Negative keywords**: bad, terrible, frustrated, disappointed, unacceptable
- **Score**: 0.0 (all negative) to 1.0 (all positive), 0.5 = neutral

## Testing

```bash
npm test
```

## License

MIT
