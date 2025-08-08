const express = require("express");
const cors = require("cors");
const bodyParser = require("body-parser");
require("dotenv").config();
const path = require("path");
const fs = require("fs");
const jwt = require("jsonwebtoken");

const runScan = require("./scanners/runScan");
const generatePdfReport = require("./reports/generatePdfReport");
const supabase = require("./supabaseClient");
const verifyToken = require("./authMiddleware");
const sendEmailReport = require("./email/sendEmailReport");
const authRoutes = require("./routes/auth");

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use("/api/auth", authRoutes);

// Root route
app.get("/", (req, res) => res.send("API Scanner Backend Ready"));

// POST /api/scan — main scan + PDF generation
app.post("/api/scan", verifyToken, async (req, res) => {
  const { url, token } = req.body;
  const userId = req.user.id;

  if (!url) return res.status(400).json({ error: "URL is required" });

  if (!req.user || !req.user.id || !req.user.email) {
    return res.status(401).json({ error: "Unauthorized: Missing user info" });
 }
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

    let userEmail = req.user?.email;

    if (userId) {
      const { data: user, error: userErr } = await supabase
        .from("users")
        .select("email")
        .eq("id", userId)
        .single();

      if (userErr) {
          console.error("User fetch error:", userErr.message);
      } else {
          userEmail = user.email;
      }
   }

    console.log("🧠 Decoded user from token:", req.user);

    // Save to DB
    await supabase.from("scans").insert([{
      url,
      scanned_at: scannedAt,
      pdf_path: filename,
      summary: result,
      user_email: req.user.email,
      user_id: req.user.id,
    },]);

    // 📧 Send email
    if (userEmail) {
      await sendEmailReport(userEmail, pdfPath, url);
      console.log("📧 Report sent to:", userEmail);
    } else {
      console.log("⚠️ No user email found, skipping email.");
    }

    // Respond with result + PDF URL
    res.json({
      ...scanResult,
      pdfUrl: `/api/report/${filename}`,
      emailSent: !!userEmail,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Scan failed", detail: err.message });
  }
});


app.get("/api/report/:filename", async (req, res) => {
  const token = req.query.token;
  console.log("🧪 Incoming token query param:", req.query.token);
  console.log("🧪 Incoming filename param:", req.params.filename);
  if (!token) {
     console.log("❌ No token found in query");
      return res.status(401).json({ error: "Unauthorized: No token provided" });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const userId = decoded.id;
    const filename = req.params.filename;
    const filePath = path.join(__dirname, "reports", "output", filename);

    // 1. Check if file exists
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: "Report not found" });
    }

    console.log("🔐 Verifying report access for user ID:", userId);
    console.log("📄 Looking for scan with PDF:", filename);

    // 2. Check if logged-in user owns the report
    const { data, error } = await supabase
      .from("scans")
      .select("id")
      .eq("user_id", userId)
      .eq("pdf_path", filename)
      .single();

    if (error || !data) {
      return res.status(403).json({ error: "Access denied to this report" });
    }

    // 3. Serve the PDF
    res.sendFile(filePath);
  } catch (err) {
    console.error("❌ Error verifying report ownership:", err.message);
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/scans — get scans by logged-in user
app.get("/api/scans", verifyToken, async (req, res) => {
  const userId = req.user.id;

  try {
    const { data, error } = await supabase
      .from("scans")
      .select("*")
      .eq("user_id", userId)
      .order("scanned_at", { ascending: false });

    if (error) {
      console.error("❌ Supabase error:", error.message);
      return res.status(500).json({ error: "Failed to fetch scans" });
    }

    res.json(data);
  } catch (err) {
    console.error("❌ Error in /api/scans:", err.message);
    res.status(500).json({ error: "Internal server error" });
  }
});

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`✅ API Scanner running on http://localhost:${PORT}`);
});
