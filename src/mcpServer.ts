// @ts-nocheck
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  analyzeTone,
  analyzeThread,
  suggestReply,
  composeEmail,
  smartSend,
  sendEmail,
} from "./email.js";

const server = new Server(
  { name: "email-sender-mcp", version: "1.0.0" },
  { capabilities: { tools: {} } }
);

server.setRequestHandler("tools/list", async () => ({
  tools: [
    {
      name: "analyze_tone",
      description: "Analyze email tone, sentiment, urgency, and topics",
      inputSchema: {
        type: "object",
        properties: {
          email: { type: "string", description: "Email content to analyze" },
        },
        required: ["email"],
      },
    },
    {
      name: "analyze_thread",
      description: "Analyze an email thread for sentiment trends, unresolved questions, and action items",
      inputSchema: {
        type: "object",
        properties: {
          emails: { type: "array", items: { type: "string" }, description: "Array of email contents in thread order" },
        },
        required: ["emails"],
      },
    },
    {
      name: "suggest_reply",
      description: "Suggest a reply to an email based on intent and tone analysis",
      inputSchema: {
        type: "object",
        properties: {
          email: { type: "string", description: "Email to reply to" },
        },
        required: ["email"],
      },
    },
    {
      name: "compose_email",
      description: "Compose a professional email from intent and key points",
      inputSchema: {
        type: "object",
        properties: {
          intent: { type: "string", description: "Email intent (follow_up, thank_you, request, escalation, etc.)" },
          keyPoints: { type: "array", items: { type: "string" }, description: "Key points to include" },
          tone: { type: "string", description: "Tone (professional, friendly, formal, urgent, empathetic)" },
          recipientName: { type: "string", description: "Recipient name" },
          senderName: { type: "string", description: "Sender name" },
        },
        required: ["intent", "keyPoints"],
      },
    },
    {
      name: "send_email",
      description: "Send an email via SendGrid",
      inputSchema: {
        type: "object",
        properties: {
          to: { type: "string", description: "Recipient email" },
          subject: { type: "string", description: "Email subject" },
          body: { type: "string", description: "Email body" },
          isHtml: { type: "boolean", description: "Send as HTML" },
        },
        required: ["to", "subject", "body"],
      },
    },
  ],
}));

server.setRequestHandler("tools/call", async (req) => {
  const { name, arguments: args } = req.params;

  switch (name) {
    case "analyze_tone": {
      const { email } = args as { email: string };
      const result = await analyzeTone(email);
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    }
    case "analyze_thread": {
      const { emails } = args as { emails: string[] };
      const result = await analyzeThread(emails);
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    }
    case "suggest_reply": {
      const { email } = args as { email: string };
      const result = await suggestReply(email);
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    }
    case "compose_email": {
      const { intent, keyPoints, tone, recipientName, senderName } = args as any;
      const result = await composeEmail(intent, keyPoints, tone, recipientName, senderName);
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    }
    case "send_email": {
      const { to, subject, body, isHtml } = args as { to: string; subject: string; body: string; isHtml?: boolean };
      const result = await sendEmail(to, subject, body, undefined, undefined, undefined, isHtml);
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
});

export { server };
