const axios = require("axios");

function getSeverity(type, status) {
  if (status === "DETECTED" || status === "FAIL") {
    if (type.includes("SQL") || type.includes("XSS") || type.includes("Auth")) {
      return "HIGH";
    } else if (type.includes("Rate") || type.includes("Reach")) {
      return "MEDIUM";
    }
  }

  if (status === "WARNING") return "MEDIUM";
  if (status === "ERROR") return "LOW";
  return "LOW"; // OK, SKIPPED, etc.
}

async function runScan({ url, token }) {
  const headers = {};
  if (token) {
    headers["Authorization"] = token;
  }

  const issues = [];

  // --- Test 1: Reachability ---
  try {
    const res = await axios.get(url, { headers });
    issues.push({
      type: "Reachability",
      status: "OK",
      detail: `Status ${res.status}`,
    });
  } catch (err) {
    issues.push({
      type: "Reachability",
      status: "FAIL",
      detail: err.message,
    });
    return { issues }; // Stop if unreachable
  }

  // --- Test 2: Auth Bypass ---
  try {
    const res = await axios.get(url); // No headers
    if (res.status < 300) {
      issues.push({
        type: "Auth Bypass",
        status: "WARNING",
        detail: "Accessible without token",
      });
    }
  } catch {
    issues.push({
      type: "Auth Bypass",
      status: "OK",
      detail: "Protected by authentication",
    });
  }

  // --- Test 3: Reflected XSS Injection ---
  try {
    const xssUrl = new URL(url);
    xssUrl.searchParams.set("q", "<script>alert(1)</script>");

    const res = await axios.get(xssUrl.toString(), { headers });
    if (
      typeof res.data === "string" &&
      res.data.includes("<script>alert(1)</script>")
    ) {
      issues.push({
        type: "XSS Injection",
        status: "DETECTED",
        detail: "Payload echoed in response",
      });
    } else {
      issues.push({
        type: "XSS Injection",
        status: "OK",
        detail: "No reflection detected",
      });
    }
  } catch (err) {
    issues.push({
      type: "XSS Injection",
      status: "ERROR",
      detail: err.message,
    });
  }

  // --- Test 4: SQL Injection ---
  const sqliPayloads = [
    `' OR 1=1--`,
    `' OR '1'='1`,
    `" OR "1"="1`,
    `admin'--`,
    `' OR 1=1#`,
    `' OR 'x'='x`,
  ];

  const sqliUrl = new URL(url);
  const paramKeys = [...sqliUrl.searchParams.keys()];

  const sqliIssues = [];

  if (paramKeys.length === 0) {
    // No query params to test
    issues.push({
      type: "SQL Injection",
      status: "SKIPPED",
      detail: "No query parameters to test",
    });
  } else {
    for (const payload of sqliPayloads) {
      for (const key of paramKeys) {
        sqliUrl.searchParams.set(key, payload);
        try {
          const res = await axios.get(sqliUrl.toString(), { headers });
          const body = res.data;

          // Check for SQL error messages in response
          if (
            typeof body === "string" &&
            /sql syntax|mysql_fetch|ORA-01756|unclosed quotation|near|SQLite/.test(body.toLowerCase())
          ) {
            sqliIssues.push({
              type: "SQL Injection",
              status: "DETECTED",
              detail: `Payload '${payload}' on '${key}' triggered SQL-like response.`,
            });
          }
        } catch (e) {
          // Optional: Log failed request, continue
          console.error(`SQLi test failed for payload "${payload}" on param "${key}":`, e.message);
        }
      }
    }
  }

  if (sqliIssues.length === 0) {
    issues.push({
      type: "SQL Injection",
      status: "OK",
      detail: "No SQLi behavior detected from payloads",
    });
  } else {
    issues.push(...sqliIssues);
  }

  // --- Test 5: Rate Limiting ---
  const burstCount = 10; // Number of requests to send
  const burstDelayMs = 100; // Delay between each request (in ms)
  let rateLimitDetected = false;
  let first429Index = -1;

  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const burstResults = [];

  for (let i = 0; i < burstCount; i++) {
    try {
      const res = await axios.get(url, { headers });
      burstResults.push({ index: i + 1, status: res.status });
      console.log(`🔁 Burst #${i + 1}: ${res.status}`);
      if (res.status === 429 && !rateLimitDetected) {
        rateLimitDetected = true;
        first429Index = i + 1;
      }
    } catch (err) {
      burstResults.push({ index: i + 1, status: err.response?.status || "ERR" });
      console.error(`❌ Burst #${i + 1}: ${err.message}`);
      if (err.response?.status === 429 && !rateLimitDetected) {
        rateLimitDetected = true;
        first429Index = i + 1;
      }
    }
    await delay(burstDelayMs); // Wait between requests
  }

  if (rateLimitDetected) {
    issues.push({
      type: "Rate Limiting",
      status: "OK",
      detail: `Rate limit triggered at burst #${first429Index}`,
    });
  } else {
    issues.push({
      type: "Rate Limiting",
      status: "WARNING",
      detail: `No rate limit detected for ${burstCount} requests`,
    });
  }

  const rateStatus = rateLimitDetected ? "OK" : "WARNING";
  issues.push({
    type: "Rate Limiting",
    status: rateStatus,
    detail: rateLimitDetected
      ? `Rate limit triggered at burst #${first429Index}`
      : `No rate limit detected for ${burstCount} requests`,
    severity: getSeverity("Rate Limiting", rateStatus),
  });

  return { issues };
}

module.exports = runScan;


