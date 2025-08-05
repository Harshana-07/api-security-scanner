const PDFDocument = require("pdfkit");
const fs = require("fs");
const path = require("path");

function generatePdfReport(scanResult, outputPath) {
  const { url, scannedAt, result } = scanResult;

  const doc = new PDFDocument({ margin: 50 });
  const stream = fs.createWriteStream(outputPath);
  doc.pipe(stream);

  // Title
  doc
    .fontSize(20)
    .fillColor("#1e3a8a")
    .text("🔍 API Security Scan Report", { align: "left" })
    .moveDown();

  // Meta Info
  doc
    .fontSize(12)
    .fillColor("black")
    .text(`Scanned URL: ${url}`)
    .text(`Scanned At: ${new Date(scannedAt).toLocaleString()}`)
    .moveDown();

  // Table Header
  doc
    .fontSize(14)
    .fillColor("black")
    .text("🧪 Findings:", { underline: true })
    .moveDown();

  const tableHeaders = ["Test", "Status", "Details"];
  const colWidths = [120, 100, 300];
  const startX = doc.x;
  let y = doc.y;

  // Draw header row
  tableHeaders.forEach((header, i) => {
    doc
      .rect(startX + colWidths.slice(0, i).reduce((a, b) => a + b, 0), y, colWidths[i], 20)
      .fillAndStroke("#f1f5f9", "#cccccc")
      .fillColor("black")
      .font("Helvetica-Bold")
      .fontSize(12)
      .text(header, startX + colWidths.slice(0, i).reduce((a, b) => a + b, 0) + 5, y + 5, {
        width: colWidths[i] - 10,
        ellipsis: true,
      });
  });
  y += 20;

  // Draw rows
  result.issues.forEach((issue) => {
    const values = [issue.type, issue.status, issue.detail];
    values.forEach((val, i) => {
      doc
        .rect(startX + colWidths.slice(0, i).reduce((a, b) => a + b, 0), y, colWidths[i], 40)
        .stroke()
        .font("Helvetica")
        .fontSize(10)
        .fillColor("black")
        .text(val, startX + colWidths.slice(0, i).reduce((a, b) => a + b, 0) + 5, y + 5, {
          width: colWidths[i] - 10,
          height: 40,
        });
    });
    y += 40;
    if (y > doc.page.height - 80) {
      doc.addPage();
      y = doc.y;
    }
  });

  doc.end();
}

module.exports = generatePdfReport;
