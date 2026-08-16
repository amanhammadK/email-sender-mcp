import sgMail, { MailDataRequired } from "@sendgrid/mail";

let initialized = false;

function init() {
  if (initialized) return;
  const key = process.env.SENDGRID_API_KEY;
  if (!key) throw new Error("SENDGRID_API_KEY environment variable is required");
  sgMail.setApiKey(key);
  initialized = true;
}

export interface SendResult {
  success: boolean;
  messageId?: string;
  statusCode?: number;
}

export interface AnalysisResult {
  tone: string[];
  followUpDetected: boolean;
  actionRequired: boolean;
  suggestedSubject: string;
  urgency: string;
  keyTopics: string[];
  sentimentScore: number;
  formalityScore: number;
}

export interface ThreadAnalysis {
  sentimentTrend: string[];
  unresolvedQuestions: string[];
  actionItems: string[];
  escalationPatterns: string[];
  summary: string;
  messageCount: number;
}

export interface ReplySuggestion {
  detectedIntent: string[];
  suggestedTone: string;
  suggestedReply: string;
  identifiedActions: string[];
  urgencyEstimate: string;
  estimatedResponseTime: string;
}

export interface ComposedEmail {
  to: string;
  subject: string;
  body: string;
  suggestedTone: string;
  followUpSuggestion: string;
  estimatedSentiment: string;
}

const FORMAL_KEYWORDS = [
  "dear", "sincerely", "respectfully", "regards", "kindly",
  "pursuant", "hereby", "therefore", "furthermore", "accordingly",
  "please find", "attached herewith", "in reference to", "at your earliest convenience",
  "we wish to inform", "we are writing to", "thank you for your attention"
];

const CASUAL_KEYWORDS = [
  "hey", "hi there", "how's it going", "what's up", "cheers",
  "thanks a bunch", "no worries", "talk soon", "catch you later",
  "just wanted to", "quick question", "by the way", "btw",
  "fyi", "heads up", "lemme", "gonna", "wanna", "gotta"
];

const URGENT_KEYWORDS = [
  "urgent", "asap", "immediately", "critical", "emergency",
  "time-sensitive", "deadline", "overdue", "past due", "expedite",
  "right away", "drop everything", "top priority", "must be done",
  "end of day", "eod", "by tomorrow", "within 24 hours", "no later than",
  "escalation", "escalate", "broken", "down", "outage", "incident"
];

const FOLLOW_UP_KEYWORDS = [
  "following up", "follow up", "checking in", "just checking",
  "wanted to follow up", "circling back", "circle back", "touching base",
  "touch base", "any update", "any updates", "what's the status",
  "status update", "where do we stand", "how's this progressing",
  "haven't heard back", "no response", "pending", "outstanding"
];

const ACTION_KEYWORDS = [
  "please", "kindly", "could you", "would you", "can you",
  "i need", "we need", "require", "request", "action needed",
  "action required", "please respond", "please confirm", "confirm",
  "approve", "approval", "sign off", "review and", "next steps",
  "deliverables", "deliverable", "deadline", "by when", "timeline"
];

const POSITIVE_SENTIMENT = [
  "great", "excellent", "wonderful", "fantastic", "amazing",
  "thank", "appreciate", "glad", "happy", "pleased", "excited",
  "love", "best", "awesome", "outstanding", "brilliant", "perfect",
  "congratulations", "well done", "impressive", "magnificent"
];

const NEGATIVE_SENTIMENT = [
  "bad", "terrible", "awful", "horrible", "disappointed",
  "frustrated", "annoyed", "angry", "upset", "unfortunately",
  "regret", "sorry", "apologize", "problem", "issue", "bug",
  "error", "fail", "failure", "broken", "wrong", "worst",
  "unacceptable", "discrepancy", "concern", "worried", "anxious"
];

const TOPIC_PATTERNS: Record<string, string[]> = {
  project: ["project", "milestone", "deliverable", "sprint", "phase"],
  meeting: ["meeting", "schedule", "calendar", "invite", "agenda", "discuss"],
  budget: ["budget", "cost", "expense", "invoice", "payment", "financial"],
  timeline: ["timeline", "deadline", "schedule", "when", "timeframe", "eta"],
  team: ["team", "colleague", "department", "group", "collaborate", "stakeholder"],
  tech: ["technical", "bug", "error", "code", "deploy", "release", "system"],
  hr: ["hiring", "onboarding", "training", "performance", "review", "promotion"],
  sales: ["deal", "proposal", "client", "customer", "revenue", "contract"]
};

const UNRESOLVED_QUESTION_PATTERNS = [
  /\?/g,
  /what (is|are|was|were|will|should|could|would)/gi,
  /when (is|are|was|were|will|should|could|would)/gi,
  /where (is|are|was|were|will|should|could|would)/gi,
  /who (is|are|was|were|will|should|could|would)/gi,
  /how (is|are|was|were|will|should|could|would)/gi,
  /why (is|are|was|were|will|should|could|would)/gi,
  /can (you|we|they|i|he|she)/gi,
  /could (you|we|they|i|he|she)/gi,
  /would (you|we|they|i|he|she)/gi
];

export function analyzeTone(text: string): string[] {
  const lower = text.toLowerCase();
  const tones: string[] = [];

  const formalCount = FORMAL_KEYWORDS.filter(k => lower.includes(k)).length;
  const casualCount = CASUAL_KEYWORDS.filter(k => lower.includes(k)).length;
  const urgentCount = URGENT_KEYWORDS.filter(k => lower.includes(k)).length;
  const followUpCount = FOLLOW_UP_KEYWORDS.filter(k => lower.includes(k)).length;

  if (formalCount >= 3) tones.push("formal");
  else if (formalCount >= 1 && casualCount === 0) tones.push("semi-formal");

  if (casualCount >= 2) tones.push("casual");
  else if (casualCount === 1 && formalCount === 0) tones.push("semi-casual");

  if (urgentCount >= 2) tones.push("urgent");
  else if (urgentCount === 1) tones.push("time-sensitive");

  if (followUpCount >= 1) tones.push("follow-up");

  const sentenceCount = text.split(/[.!?]+/).filter(s => s.trim().length > 0).length;
  if (sentenceCount > 5) {
    const avgLength = text.length / sentenceCount;
    if (avgLength > 40) tones.push("detailed");
    if (avgLength < 15) tones.push("concise");
  }

  if (text.includes("!") && text.split("!").length > 3) tones.push("enthusiastic");
  if (text.toUpperCase() === text && text.length > 10) tones.push("shouting");

  return tones.length > 0 ? tones : ["neutral"];
}

function detectFollowUp(text: string): boolean {
  const lower = text.toLowerCase();
  return FOLLOW_UP_KEYWORDS.some(k => lower.includes(k));
}

function detectActionRequired(text: string): boolean {
  const lower = text.toLowerCase();
  return ACTION_KEYWORDS.some(k => lower.includes(k));
}

function suggestBetterSubject(subject: string, body: string): string {
  const lowerSubject = subject.toLowerCase();
  const lowerBody = body.toLowerCase();
  const topics = extractTopics(body);

  if (lowerSubject.includes("hello") || lowerSubject.includes("hi") || lowerSubject === "hey") {
    if (topics.length > 0) return `Regarding ${topics[0]} - Action Required`;
    return "Action Required - Please Review";
  }

  if (topics.length > 0 && !topics.some(t => lowerSubject.includes(t))) {
    return `${topics[0]} - ${subject}`;
  }

  if (detectActionRequired(body) && !lowerSubject.includes("action") && !lowerSubject.includes("request")) {
    return `Action Required: ${subject}`;
  }

  if (detectFollowUp(body) && !lowerSubject.includes("follow") && !lowerSubject.includes("update")) {
    return `Follow-up: ${subject}`;
  }

  return subject;
}

function estimateUrgency(text: string): string {
  const lower = text.toLowerCase();
  let score = 0;

  URGENT_KEYWORDS.forEach(k => { if (lower.includes(k)) score += 2; });
  if (lower.includes("asap") || lower.includes("immediately")) score += 3;
  if (lower.includes("deadline") || lower.includes("due")) score += 2;
  if (text.includes("!")) score += text.split("!").length - 1;

  if (score >= 8) return "critical";
  if (score >= 5) return "high";
  if (score >= 3) return "medium";
  if (score >= 1) return "low";
  return "none";
}

function extractTopics(text: string): string[] {
  const lower = text.toLowerCase();
  const topics: string[] = [];

  Object.entries(TOPIC_PATTERNS).forEach(([topic, keywords]) => {
    if (keywords.some(k => lower.includes(k))) {
      topics.push(topic);
    }
  });

  return topics;
}

export function calculateSentiment(text: string): number {
  const lower = text.toLowerCase();
  let positive = 0;
  let negative = 0;

  POSITIVE_SENTIMENT.forEach(k => { if (lower.includes(k)) positive++; });
  NEGATIVE_SENTIMENT.forEach(k => { if (lower.includes(k)) negative++; });

  const total = positive + negative;
  if (total === 0) return 0.5;

  return positive / total;
}

function calculateFormality(text: string): number {
  const lower = text.toLowerCase();
  let formal = 0;
  let casual = 0;

  FORMAL_KEYWORDS.forEach(k => { if (lower.includes(k)) formal++; });
  CASUAL_KEYWORDS.forEach(k => { if (lower.includes(k)) casual++; });

  const total = formal + casual;
  if (total === 0) return 0.5;

  return formal / total;
}

export async function smartSend(
  to: string | string[],
  subject: string,
  body: string,
  context?: string,
  from?: string,
  cc?: string | string[],
  bcc?: string | string[],
  isHtml = false
): Promise<SendResult & { analysis: AnalysisResult }> {
  init();
  const sender = from || process.env.SENDGRID_FROM_EMAIL;
  if (!sender) throw new Error("No from address provided and SENDGRID_FROM_EMAIL not set");

  const analysis: AnalysisResult = {
    tone: analyzeTone(body),
    followUpDetected: detectFollowUp(body),
    actionRequired: detectActionRequired(body),
    suggestedSubject: suggestBetterSubject(subject, body),
    urgency: estimateUrgency(body),
    keyTopics: extractTopics(body),
    sentimentScore: calculateSentiment(body),
    formalityScore: calculateFormality(body)
  };

  const msg: MailDataRequired = {
    to,
    from: sender,
    subject: analysis.suggestedSubject,
    [isHtml ? "html" : "text"]: body
  };

  if (cc) msg.cc = cc;
  if (bcc) msg.bcc = bcc;
  if (context) {
    (msg as any).custom_args = { context };
  }

  try {
    const [response] = await sgMail.send(msg);
    return {
      success: true,
      messageId: response.headers["x-message-id"],
      statusCode: response.statusCode,
      analysis
    };
  } catch (err: any) {
    if (err.response?.body?.errors) {
      throw new Error(`SendGrid error: ${err.response.body.errors.map((e: any) => e.message).join("; ")}`);
    }
    throw err;
  }
}

const TEMPLATE_LIBRARY: Record<string, Record<string, string>> = {
  follow_up: {
    professional: `Subject: Following Up - {topic}

Dear {recipient_name},

I hope this message finds you well. I wanted to follow up on our previous correspondence regarding {topic}.

I understand you may have a busy schedule, but I would appreciate it if you could provide an update at your earliest convenience. Please let me know if you need any additional information from my end.

Thank you for your time and attention.

Best regards,
{sender_name}`,
    friendly: `Subject: Just Checking In - {topic}

Hi {recipient_name},

Hope you're doing well! I just wanted to quickly follow up on {topic}. No rush at all, but I wanted to make sure this is still on your radar.

Let me know if there's anything I can help with!

Best,
{sender_name}`,
    urgent: `Subject: URGENT Follow-up: {topic}

Dear {recipient_name},

I am writing to follow up on {topic}. As this matter requires prompt attention, I would appreciate a response by {deadline}.

Please confirm receipt of this message and provide an update on the status of this matter.

Thank you for your immediate attention to this matter.

Sincerely,
{sender_name}`
  },
  thank_you: {
    professional: `Subject: Thank You - {topic}

Dear {recipient_name},

I wanted to express my sincere gratitude for your {action}. Your {quality} has been invaluable, and I truly appreciate the effort you put into this.

Thank you once again for your support and contribution.

With best regards,
{sender_name}`,
    casual: `Subject: Thanks a bunch!

Hi {recipient_name},

Just wanted to say a big thank you for {action}. You're awesome!

Really appreciate your help with this.

Cheers,
{sender_name}`
  },
  introduction: {
    professional: `Subject: Introduction - {topic}

Dear {recipient_name},

I hope this email finds you well. My name is {sender_name}, and I am reaching out to introduce myself and discuss {topic}.

{intro_details}

I would welcome the opportunity to schedule a brief call or meeting to discuss this further. Please let me know what time works best for you.

Thank you for your consideration.

Best regards,
{sender_name}`
  },
  request: {
    professional: `Subject: Request for {topic}

Dear {recipient_name},

I am writing to request your assistance with {topic}.

{request_details}

I understand this may require your time and resources, and I want to express my appreciation in advance for your consideration. Please let me know if you need any additional information or if there are any concerns I should address.

I look forward to your response.

Best regards,
{sender_name}`,
    direct: `Subject: Need: {topic}

Hi {recipient_name},

I need help with {topic}. Here are the details:

{request_details}

Can you let me know if this is something you can help with?

Thanks,
{sender_name}`
  },
  reminder: {
    professional: `Subject: Friendly Reminder - {topic}

Dear {recipient_name},

This is a friendly reminder regarding {topic}. As mentioned previously, {reminder_details}.

I understand things can slip through the cracks, so I wanted to bring this back to your attention. Please let me know if you need any assistance or if the timeline needs to be adjusted.

Thank you for your attention to this matter.

Best regards,
{sender_name}`,
    gentle: `Subject: Quick Reminder: {topic}

Hi {recipient_name},

Just a gentle reminder about {topic}. No pressure, just wanted to make sure this doesn't fall off your radar.

Let me know if you need anything from me!

Thanks,
{sender_name}`
  },
  escalation: {
    formal: `Subject: ESCALATION: {topic}

Dear {recipient_name},

I am writing to formally escalate the matter of {topic}.

{escalation_details}

This issue has been ongoing since {start_date} and despite previous attempts at resolution, it remains unresolved. I kindly request your intervention to expedite the resolution process.

Please let me know what steps we should take to resolve this matter promptly.

Sincerely,
{sender_name}`
  }
};

export async function generateTemplate(
  purpose: string,
  recipientType: string,
  templateData: Record<string, string> = {},
  from?: string
): Promise<{ template: string; subject: string; purpose: string; recipientType: string }> {
  const purposeKey = purpose.toLowerCase().replace(/\s+/g, "_") as keyof typeof TEMPLATE_LIBRARY;

  if (!TEMPLATE_LIBRARY[purposeKey]) {
    const validPurposes = Object.keys(TEMPLATE_LIBRARY).join(", ");
    throw new Error(`Invalid purpose "${purpose}". Valid purposes: ${validPurposes}`);
  }

  const templates = TEMPLATE_LIBRARY[purposeKey];
  const templateKey = Object.keys(templates).find(k => k.toLowerCase() === recipientType.toLowerCase()) || Object.keys(templates)[0];

  if (!templateKey) {
    throw new Error(`No template found for purpose "${purpose}" and type "${recipientType}"`);
  }

  let template = templates[templateKey];

  template = template.replace(/\{topic\}/g, templateData.topic || "[topic]");
  template = template.replace(/\{recipient_name\}/g, templateData.recipient_name || "[recipient name]");
  template = template.replace(/\{sender_name\}/g, templateData.sender_name || process.env.SENDER_NAME || "[sender name]");
  template = template.replace(/\{action\}/g, templateData.action || "[action]");
  template = template.replace(/\{quality\}/g, templateData.quality || "[quality]");
  template = template.replace(/\{deadline\}/g, templateData.deadline || "[deadline]");
  template = template.replace(/\{intro_details\}/g, templateData.intro_details || "[introduction details]");
  template = template.replace(/\{request_details\}/g, templateData.request_details || "[request details]");
  template = template.replace(/\{reminder_details\}/g, templateData.reminder_details || "[reminder details]");
  template = template.replace(/\{escalation_details\}/g, templateData.escalation_details || "[escalation details]");
  template = template.replace(/\{start_date\}/g, templateData.start_date || "[start date]");

  const subjectMatch = template.match(/Subject: (.+)/);
  const subject = subjectMatch ? subjectMatch[1] : `${purpose} - ${recipientType}`;

  return {
    template,
    subject,
    purpose,
    recipientType
  };
}

export async function analyzeThread(emails: string[]): Promise<ThreadAnalysis> {
  if (emails.length === 0) {
    throw new Error("At least one email is required for thread analysis");
  }

  const allText = emails.join(" ").toLowerCase();
  const sentimentTrend: string[] = [];
  const unresolvedQuestions: string[] = [];
  const actionItems: string[] = [];
  const escalationPatterns: string[] = [];

  emails.forEach((email, index) => {
    const sentiment = calculateSentiment(email);
    if (sentiment > 0.7) sentimentTrend.push(`Message ${index + 1}: positive`);
    else if (sentiment < 0.3) sentimentTrend.push(`Message ${index + 1}: negative`);
    else sentimentTrend.push(`Message ${index + 1}: neutral`);

    const questionPatterns = email.match(/[^.!?]*\?/g) || [];
    questionPatterns.forEach(q => {
      const trimmed = q.trim();
      if (trimmed.length > 10 && !unresolvedQuestions.includes(trimmed)) {
        unresolvedQuestions.push(trimmed);
      }
    });

    const actionPatterns = email.match(/(?:please|kindly|could you|would you|need to|must|should|required to)\s+[^.!?]+[.!?]/gi) || [];
    actionPatterns.forEach(a => {
      const trimmed = a.trim();
      if (!actionItems.includes(trimmed)) {
        actionItems.push(trimmed);
      }
    });

    const escalationIndicator = URGENT_KEYWORDS.filter(k => email.toLowerCase().includes(k));
    if (escalationIndicator.length > 0) {
      escalationPatterns.push(`Message ${index + 1}: escalation indicators (${escalationIndicator.join(", ")})`);
    }
  });

  const uniqueUnresolved = unresolvedQuestions.filter(q => {
    const lowerQ = q.toLowerCase();
    const firstIdx = emails.findIndex(e => e.toLowerCase().includes(lowerQ));
    if (firstIdx === -1) return true;
    return !emails.slice(firstIdx + 1).some(e => {
      const lowerE = e.toLowerCase();
      return lowerE.includes(lowerQ.split(" ").slice(0, 5).join(" ").toLowerCase());
    });
  });

  const sentimentValues = emails.map(e => calculateSentiment(e));
  const avgSentiment = sentimentValues.reduce((a, b) => a + b, 0) / sentimentValues.length;
  let summary = `Thread contains ${emails.length} message(s). `;
  summary += `Average sentiment: ${avgSentiment > 0.7 ? "positive" : avgSentiment < 0.3 ? "negative" : "neutral"}. `;
  summary += `${uniqueUnresolved.length} unresolved question(s) detected. `;
  summary += `${actionItems.length} action item(s) identified. `;
  if (escalationPatterns.length > 0) summary += `Escalation patterns detected.`;

  return {
    sentimentTrend,
    unresolvedQuestions: uniqueUnresolved.slice(0, 10),
    actionItems: actionItems.slice(0, 10),
    escalationPatterns: escalationPatterns.slice(0, 5),
    summary,
    messageCount: emails.length
  };
}

export async function suggestReply(email: string): Promise<ReplySuggestion> {
  const lower = email.toLowerCase();
  const detectedIntent: string[] = [];
  const identifiedActions: string[] = [];

  if (email.includes("?") || /can you|could you|would you|please/i.test(email)) {
    detectedIntent.push("question");
  }
  if (/i need|i require|we need|we require|request/i.test(email)) {
    detectedIntent.push("request");
  }
  if (/complaint|unhappy|dissatisfied|frustrated|angry|terrible|awful|worst/i.test(email)) {
    detectedIntent.push("complaint");
  }
  if (/thank|grateful|appreciate|wonderful|great|excellent/i.test(email)) {
    detectedIntent.push("thank_you");
  }
  if (/meeting|schedule|calendar|invite/i.test(email)) {
    detectedIntent.push("meeting_request");
  }
  if (/follow.up|checking in|circling back|status/i.test(email)) {
    detectedIntent.push("follow_up");
  }
  if (/deadline|urgent|asap|immediately|critical/i.test(email)) {
    detectedIntent.push("deadline_pressure");
  }

  if (detectedIntent.length === 0) detectedIntent.push("informational");

  const sentiment = calculateSentiment(email);
  const tone = analyzeTone(email);
  let suggestedTone = "professional";
  if (sentiment < 0.3) suggestedTone = "empathetic";
  else if (tone.includes("casual")) suggestedTone = "friendly";
  else if (tone.includes("formal")) suggestedTone = "formal";
  else if (tone.includes("urgent")) suggestedTone = "direct";

  const questionMatches = email.match(/[^.!?]*\?/g) || [];
  questionMatches.forEach(q => {
    const trimmed = q.trim();
    if (trimmed.length > 10) identifiedActions.push(`Answer: ${trimmed}`);
  });

  const actionPatterns = email.match(/(?:please|kindly|could you|would you|need to)\s+[^.!?]+[.!?]/gi) || [];
  actionPatterns.forEach(a => identifiedActions.push(`Respond: ${a.trim()}`));

  const urgency = estimateUrgency(email);
  const urgencyMap: Record<string, { tone: string; responseTime: string }> = {
    critical: { tone: "urgent and apologetic", responseTime: "within 1 hour" },
    high: { tone: "urgent", responseTime: "within 4 hours" },
    medium: { tone: "prompt", responseTime: "within 24 hours" },
    low: { tone: "normal", responseTime: "within 48 hours" },
    none: { tone: "standard", responseTime: "within 1 week" }
  };

  const urgencyInfo = urgencyMap[urgency] || urgencyMap.none;

  let suggestedReply = `Based on the analysis, this email appears to be a ${detectedIntent.join(" and ")}. `;
  suggestedReply += `The sender's tone is ${tone.join(", ")}. `;
  suggestedReply += `I recommend responding with a ${urgencyInfo.tone} tone. `;
  suggestedReply += `A response is ${urgency === "critical" || urgency === "high" ? "strongly recommended" : "suggested"} ${urgencyInfo.responseTime}.`;

  return {
    detectedIntent,
    suggestedTone,
    suggestedReply,
    identifiedActions: identifiedActions.slice(0, 10),
    urgencyEstimate: urgency,
    estimatedResponseTime: urgencyInfo.responseTime
  };
}

export async function composeEmail(
  intent: string,
  keyPoints: string[],
  tone: string = "professional",
  recipientName?: string,
  senderName?: string,
  additionalContext?: string
): Promise<ComposedEmail> {
  const sender = senderName || process.env.SENDER_NAME || "[Your Name]";
  const recipient = recipientName || "[Recipient Name]";

  const toneTemplates: Record<string, { greeting: string; closing: string; style: string }> = {
    professional: {
      greeting: `Dear ${recipient},`,
      closing: "Best regards,",
      style: "formal and polite"
    },
    friendly: {
      greeting: `Hi ${recipient},`,
      closing: "Best,",
      style: "warm and approachable"
    },
    formal: {
      greeting: `Dear ${recipient},`,
      closing: "Sincerely,",
      style: "very formal and structured"
    },
    urgent: {
      greeting: `Dear ${recipient},`,
      closing: "Immediate attention is required.",
      style: "direct and action-oriented"
    },
    empathetic: {
      greeting: `Dear ${recipient},`,
      closing: "With care,",
      style: "understanding and compassionate"
    }
  };

  const template = toneTemplates[tone] || toneTemplates.professional;

  let subject = "";
  switch (intent.toLowerCase()) {
    case "follow_up":
      subject = "Follow-up: Action Required";
      break;
    case "thank_you":
      subject = "Thank You";
      break;
    case "introduction":
      subject = "Introduction";
      break;
    case "request":
      subject = "Request for Assistance";
      break;
    case "reminder":
      subject = "Friendly Reminder";
      break;
    case "escalation":
      subject = "ESCALATION: Immediate Attention Required";
      break;
    case "meeting":
      subject = "Meeting Request";
      break;
    case "update":
      subject = "Status Update";
      break;
    default:
      subject = intent.charAt(0).toUpperCase() + intent.slice(1).replace(/_/g, " ");
  }

  let body = `${template.greeting}\n\n`;

  switch (intent.toLowerCase()) {
    case "follow_up":
      body += `I hope this message finds you well. I am writing to follow up on our previous correspondence.\n\n`;
      break;
    case "thank_you":
      body += `I wanted to express my sincere gratitude for your recent efforts.\n\n`;
      break;
    case "introduction":
      body += `I am reaching out to introduce myself and discuss a potential collaboration.\n\n`;
      break;
    case "request":
      body += `I am writing to request your assistance with a matter that requires your expertise.\n\n`;
      break;
    case "reminder":
      body += `This is a friendly reminder regarding an outstanding matter.\n\n`;
      break;
    case "escalation":
      body += `I am writing to formally escalate a matter that requires immediate attention.\n\n`;
      break;
    default:
      body += `I hope this email finds you well.\n\n`;
  }

  if (keyPoints.length > 0) {
    body += `Key points:\n`;
    keyPoints.forEach((point, index) => {
      body += `${index + 1}. ${point}\n`;
    });
    body += `\n`;
  }

  if (additionalContext) {
    body += `${additionalContext}\n\n`;
  }

  body += `${template.closing}\n${sender}`;

  return {
    to: recipient,
    subject,
    body,
    suggestedTone: tone,
    followUpSuggestion: intent === "follow_up" ? "Consider sending a follow-up in 3-5 business days if no response" : "Follow-up may be needed based on response",
    estimatedSentiment: calculateSentiment(body) > 0.6 ? "positive" : calculateSentiment(body) < 0.4 ? "negative" : "neutral"
  };
}

export async function sendEmail(
  to: string | string[],
  subject: string,
  body: string,
  from?: string,
  cc?: string | string[],
  bcc?: string | string[],
  isHtml = false
): Promise<SendResult> {
  init();
  const sender = from || process.env.SENDGRID_FROM_EMAIL;
  if (!sender) throw new Error("No from address provided and SENDGRID_FROM_EMAIL not set");

  const msg: MailDataRequired = {
    to,
    from: sender,
    subject,
    [isHtml ? "html" : "text"]: body
  };

  if (cc) msg.cc = cc;
  if (bcc) msg.bcc = bcc;

  try {
    const [response] = await sgMail.send(msg);
    return {
      success: true,
      messageId: response.headers["x-message-id"],
      statusCode: response.statusCode
    };
  } catch (err: any) {
    if (err.response?.body?.errors) {
      throw new Error(`SendGrid error: ${err.response.body.errors.map((e: any) => e.message).join("; ")}`);
    }
    throw err;
  }
}

export async function sendTemplate(
  to: string | string[],
  templateId: string,
  dynamicData: Record<string, unknown>,
  from?: string
): Promise<SendResult> {
  init();
  const sender = from || process.env.SENDGRID_FROM_EMAIL;
  if (!sender) throw new Error("No from address provided and SENDGRID_FROM_EMAIL not set");

  const msg: MailDataRequired = {
    to,
    from: sender,
    templateId,
    dynamicTemplateData: dynamicData
  };

  try {
    const [response] = await sgMail.send(msg);
    return {
      success: true,
      messageId: response.headers["x-message-id"],
      statusCode: response.statusCode
    };
  } catch (err: any) {
    if (err.response?.body?.errors) {
      throw new Error(`SendGrid error: ${err.response.body.errors.map((e: any) => e.message).join("; ")}`);
    }
    throw err;
  }
}