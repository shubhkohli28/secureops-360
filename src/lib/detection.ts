/** Classifies input by matching known SQL injection, XSS, and command injection patterns. */
export function detectThreats(input: string) {
  const lowerInput = input.toLowerCase();

  const sqlInjectionPatterns = [
    "' or '1'='1",
    '" or "1"="1',
    "union select",
    "drop table",
    "--",
    "/*",
    "*/",
  ];

  const xssPatterns = [
    "<script>",
    "</script>",
    "onerror=",
    "onclick=",
    "javascript:",
    "<img",
  ];

  const commandInjectionPatterns = [
    "&&",
    "||",
    ";",
    "cat /etc/passwd",
    "whoami",
    "rm -rf",
  ];

  // Return the first matching category so this order defines precedence for mixed payloads.
  if (sqlInjectionPatterns.some((pattern) => lowerInput.includes(pattern))) {
    return {
      type: "SQL Injection",
      severity: "High",
      message: "SQL injection pattern detected in the input.",
    };
  }

  if (xssPatterns.some((pattern) => lowerInput.includes(pattern))) {
    return {
      type: "XSS Attack",
      severity: "High",
      message: "Cross-site scripting payload detected.",
    };
  }

  if (commandInjectionPatterns.some((pattern) => lowerInput.includes(pattern))) {
    return {
      type: "Command Injection",
      severity: "Critical",
      message: "Command injection pattern detected.",
    };
  }

  return {
    type: "Clean",
    severity: "Low",
    message: "No suspicious pattern detected.",
  };
}