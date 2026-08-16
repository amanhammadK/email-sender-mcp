// @ts-nocheck
import { analyzeTone, analyzeThread, suggestReply, composeEmail, calculateSentiment } from "../src/email.js";

describe("email-sender-mcp", () => {
  test("analyzeTone detects formal tone", async () => {
    const result = await analyzeTone("Dear Sir, I am writing to inquire about the status of our project.");
    expect(result.some(t => t.includes("formal"))).toBe(true);
  });

  test("analyzeTone detects casual tone", async () => {
    const result = await analyzeTone("Hey, just wanted to check in on the project.");
    expect(result).toContain("casual");
  });

  test("analyzeThread returns sentiment trend", async () => {
    const result = await analyzeThread([
      "Great work on the project!",
      "Thanks, appreciate it.",
      "Can we schedule a meeting?"
    ]);
    expect(result.sentimentTrend.length).toBe(3);
    expect(result.messageCount).toBe(3);
  });

  test("suggestReply detects question intent", async () => {
    const result = await suggestReply("Can you send me the report by tomorrow?");
    expect(result.detectedIntent).toContain("question");
  });

  test("suggestReply detects request intent", async () => {
    const result = await suggestReply("I need the updated spreadsheet.");
    expect(result.detectedIntent).toContain("request");
  });

  test("composeEmail generates professional email", async () => {
    const result = await composeEmail("follow_up", ["Project update", "Next steps"], "professional", "John", "Alice");
    expect(result.to).toBe("John");
    expect(result.body).toContain("Dear John,");
    expect(result.body).toContain("Best regards,");
  });

  test("composeEmail generates friendly email", async () => {
    const result = await composeEmail("thank_you", ["Great work"], "friendly", "John", "Alice");
    expect(result.body).toContain("Hi John,");
  });

  test("calculateSentiment returns positive for good words", () => {
    const score = calculateSentiment("This is excellent work, thank you so much!");
    expect(score).toBeGreaterThan(0.5);
  });

  test("calculateSentiment returns negative for bad words", () => {
    const score = calculateSentiment("This is terrible, I am very disappointed and angry.");
    expect(score).toBeLessThan(0.5);
  });
});
