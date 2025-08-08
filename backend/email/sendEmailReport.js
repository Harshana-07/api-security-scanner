const nodemailer = require("nodemailer");
require("dotenv").config();

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: parseInt(process.env.SMTP_PORT, 10),
  secure: false, // use TLS
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

async function sendEmailReport(to, pdfPath, scannedUrl) {
  const mailOptions = {
    from: `"API Security Scanner" <${process.env.EMAIL_FROM}>`,
    to,
    subject: `🔍 Scan Report for ${scannedUrl}`,
    text: `Attached is your security scan report for ${scannedUrl}.`,
    attachments: [
      {
        filename: "scan-report.pdf",
        path: pdfPath,
        contentType: "application/pdf",
      },
    ],
  };

  try {
    await transporter.sendMail(mailOptions);
    console.log("📧 Report sent to:", to);
  } catch (err) {
    console.error("❌ Email failed:", err.message);
  }
}

module.exports = sendEmailReport;
