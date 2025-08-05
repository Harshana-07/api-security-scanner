const express = require("express");
const cors = require("cors");
const bodyParser = require("body-parser");
require("dotenv").config();
const path = require("path");
const fs = require("fs");

const runScan = require("./scanners/runScan");
const generatePdfReport = require("./reports/generatePdfReport");
const supabase = require("./supabaseClient");
const { getUserFromToken } = require("./authMiddleware");

const app = express();
app.use(cors());
app.use(bodyParser.json());

// Root route
app.get("/", (req, res) => res.send("API Scanner Backend Ready"));

// POST /api/scan — main scan + PDF generation
app.post("/api/scan", async (req, res) => {
  const { url, token } = req.body;

  if (!url) return res.status(400).json({ error: "URL is required" });

  const userId = await getUserFromToken(req);
  if (!userId) return res.status(401).json({ error: "Unauthorized" });

  try {
    // Run scan
    const result = await runScan({ url, token });
    const scannedAt = new Date();
    const scanResult = { url, scannedAt, result };

    // Make sure reports directory exists
    const reportsDir = path.join(__dirname, "reports", "output");
    fs.mkdirSync(reportsDir, { recursive: true });

    // Save PDF report
    const filename = `report-${Date.now()}.pdf`;
    const pdfPath = path.join(reportsDir, filename);
    console.log("Saving PDF to:", pdfPath);

    await generatePdfReport(scanResult, pdfPath);

    const supabase = require("./supabaseClient");

    await supabase.from("scans").insert({
      url,
      scanned_at: scannedAt,
      pdf_path: filename,
      summary: result, // result.issues   
      user_id: userId, // ✅ associate with user
    });

    // Respond with result + PDF URL
    res.json({
      ...scanResult,
      pdfUrl: `/api/report/${filename}`,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Scan failed", detail: err.message });
  }
});

// GET /api/report/:filename — serve PDF report
app.get("/api/report/:filename", (req, res) => {
  const file = path.join(__dirname, "reports", "output", req.params.filename);
  console.log("Trying to serve:", file);

  if (!fs.existsSync(file)) {
    return res.status(404).send("Report not found");
  }

  res.sendFile(file);
  
});

app.get("/api/scans", async (req, res) => {
  const userId = await getUserFromToken(req);
  if (!userId) return res.status(401).json({ error: "Unauthorized" });

  try {
    const { data, error } = await supabase
      .from("scans")
      .select("*")
      .eq("user_id", userId)
      .order("scanned_at", { ascending: false });

    if (error) throw error;

    res.json(data);
  } catch (err) {
    console.error("❌ Error fetching scans:", err.message);
    res.status(500).json({ error: "Failed to load scans" });
  }
});


// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`✅ API Scanner running on http://localhost:${PORT}`);
});
