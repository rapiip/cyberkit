export interface AuditFinding {
  no: number;
  name: string;
  status: 'PASS' | 'WARN' | 'FAIL' | 'ERROR' | 'INFO';
  details: string;
  context: string;
}

export interface ParsedAuditReport {
  title: string;
  target: string;
  score: number | null;
  grade: string | null;
  date: string;
  findings: AuditFinding[];
}

const TOTAL_PAGES_TOKEN = '{total_pages_count_string}';

function cleanMarkdown(value: string) {
  return value
    .replace(/\*\*/g, '')
    .replace(/\*/g, '')
    .replace(/`/g, '')
    .trim();
}

function parseKeyValue(line: string, label: string) {
  const normalized = cleanMarkdown(line);
  const prefix = `${label}:`;
  return normalized.startsWith(prefix) ? normalized.slice(prefix.length).trim() : '';
}

function mapHeadingBadgeToStatus(raw: string): AuditFinding['status'] {
  const upper = raw.toUpperCase();
  if (upper === 'PASS' || upper === 'WARN' || upper === 'FAIL' || upper === 'ERROR' || upper === 'INFO') {
    return upper;
  }
  if (upper === 'CRITICAL' || upper === 'HIGH') return 'FAIL';
  if (upper === 'MEDIUM') return 'WARN';
  return 'INFO';
}

export function parseAuditMarkdown(title: string, target: string, content: string): ParsedAuditReport {
  const lines = content.split(/\r?\n/);
  const findings: AuditFinding[] = [];
  let current: AuditFinding | null = null;
  let parsedTarget = target;
  let score: number | null = null;
  let grade: string | null = null;
  let date = new Date().toUTCString();

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const bulletStripped = trimmed.replace(/^[-*]\s+/, '');
    const targetValue = parseKeyValue(bulletStripped, 'Audit Target') || parseKeyValue(bulletStripped, 'Target');
    if (targetValue && !current) parsedTarget = targetValue;

    const dateValue =
      parseKeyValue(bulletStripped, 'Scan Timestamp') ||
      parseKeyValue(bulletStripped, 'Generated');
    if (dateValue && !current) date = dateValue;

    const scoreLine = parseKeyValue(bulletStripped, 'Overall Security Score');
    if (scoreLine) {
      const scoreMatch = scoreLine.match(/(\d+)\s*\/\s*100/i);
      const gradeMatch = scoreLine.match(/Grade\s*([A-F])/i);
      if (scoreMatch) score = Number(scoreMatch[1]);
      if (gradeMatch) grade = gradeMatch[1].toUpperCase();
    }

    const headingMatch = trimmed.match(/^###\s*\[(PASS|WARN|FAIL|ERROR|INFO|CRITICAL|HIGH|MEDIUM|LOW)\]\s*(.+)$/i);
    if (headingMatch) {
      if (current) findings.push(current);
      current = {
        no: findings.length + 1,
        status: mapHeadingBadgeToStatus(headingMatch[1]),
        name: cleanMarkdown(headingMatch[2]),
        details: '',
        context: '',
      };
      continue;
    }

    if (!current) continue;
    const details =
      parseKeyValue(bulletStripped, 'Details') ||
      parseKeyValue(bulletStripped, 'Evidence');
    if (details) {
      current.details = current.details ? `${current.details} ${details}` : details;
      continue;
    }
    const context =
      parseKeyValue(bulletStripped, 'Technical context') ||
      parseKeyValue(bulletStripped, 'Remediation');
    if (context) {
      current.context = current.context ? `${current.context} ${context}` : context;
    }
  }

  if (current) findings.push(current);

  if (!findings.length) {
    findings.push({
      no: 1,
      name: 'Audit Summary',
      status: score === null ? 'INFO' : score >= 75 ? 'PASS' : score >= 55 ? 'WARN' : 'FAIL',
      details: content.slice(0, 500) || 'No detailed findings were included in this report.',
      context: 'Generated from available report text.',
    });
  }

  return {
    title,
    target: parsedTarget,
    score,
    grade,
    date,
    findings,
  };
}

function statusColors(status: AuditFinding['status']) {
  if (status === 'PASS') return { fill: [240, 253, 244], text: [22, 101, 52] };
  if (status === 'WARN') return { fill: [254, 243, 199], text: [146, 64, 14] };
  if (status === 'FAIL' || status === 'ERROR') return { fill: [254, 226, 226], text: [153, 27, 27] };
  return { fill: [241, 245, 249], text: [51, 65, 85] };
}

function gradeColor(grade: string | null) {
  if (grade === 'A' || grade === 'B') return [16, 185, 129];
  if (grade === 'C') return [245, 158, 11];
  if (grade === null) return [56, 189, 248];
  return [239, 68, 68];
}

export { downloadTextFile, downloadJsonFile } from './download';

/**
 * Dynamically imports jsPDF on click so the PDF library stays out of the main
 * route bundle until the analyst explicitly exports a PDF.
 */
export async function exportAuditToPDF(title: string, target: string, content: string): Promise<void> {
  const { jsPDF } = await import('jspdf');
  const report = parseAuditMarkdown(title, target, content);
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });

  const pageWidth = 210;
  const pageHeight = 297;
  const margin = 18;
  const contentWidth = pageWidth - margin * 2; // 174mm
  let currentY = 30;

  const drawHeaderFooter = () => {
    const pageNum = doc.getNumberOfPages();
    doc.setFont('Helvetica', 'bold');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    const targetLines = doc.splitTextToSize(`CYBERKIT SECURITY REPORT | TARGET: ${report.target}`, contentWidth);
    doc.text(targetLines.slice(0, 2), margin, 12);
    doc.setDrawColor(226, 232, 240);
    doc.setLineWidth(0.2);
    doc.line(margin, 20, pageWidth - margin, 20);

    doc.line(margin, pageHeight - 18, pageWidth - margin, pageHeight - 18);
    doc.setFont('Helvetica', 'normal');
    doc.setFontSize(8);
    doc.text('CONFIDENTIAL - Generated by CyberKit Toolkit', margin, pageHeight - 12);
    doc.text(`Page ${pageNum} of ${TOTAL_PAGES_TOKEN}`, pageWidth - margin, pageHeight - 12, { align: 'right' });
  };

  const addContentPage = () => {
    doc.addPage();
    doc.setFillColor(255, 255, 255);
    doc.rect(0, 0, pageWidth, pageHeight, 'F');
    currentY = 30;
    drawHeaderFooter();
  };

  const ensureSpace = (height: number) => {
    if (currentY + height > pageHeight - 26) addContentPage();
  };

  // Cover page
  doc.setFillColor(10, 14, 26);
  doc.rect(0, 0, pageWidth, pageHeight, 'F');
  doc.setDrawColor(24, 30, 48);
  doc.setLineWidth(0.4);
  for (let x = 10; x < pageWidth; x += 30) doc.line(x, 0, x, pageHeight);
  for (let y = 10; y < pageHeight; y += 40) doc.line(0, y, pageWidth, y);

  doc.setDrawColor(34, 211, 238);
  doc.setLineWidth(1);
  doc.rect(10, 10, pageWidth - 20, pageHeight - 20);

  doc.setTextColor(34, 211, 238);
  doc.setFont('Helvetica', 'bold');
  doc.setFontSize(26);
  doc.text('CYBERKIT', margin, 40);
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(16);
  doc.text(report.score !== null ? 'SECURITY AUDIT REPORT' : 'WORKSPACE SECURITY REPORT', margin, 50);
  doc.setDrawColor(34, 211, 238);
  doc.line(margin, 58, pageWidth - margin, 58);

  doc.setFont('Helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(156, 163, 175);
  doc.text('AUDIT TARGET', margin, 74);
  doc.setTextColor(255, 255, 255);
  doc.setFont('Helvetica', 'bold');
  doc.setFontSize(12);
  const coverTargetLines = doc.splitTextToSize(report.target, contentWidth);
  doc.text(coverTargetLines.slice(0, 3), margin, 83);

  const generatedY = Math.max(108, 83 + Math.min(coverTargetLines.length, 3) * 6 + 10);
  doc.setFont('Helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(156, 163, 175);
  doc.text('GENERATED AT', margin, generatedY);
  doc.setTextColor(255, 255, 255);
  doc.setFont('Helvetica', 'bold');
  doc.setFontSize(10);
  doc.text(doc.splitTextToSize(report.date, contentWidth), margin, generatedY + 8);

  const color = gradeColor(report.grade);
  const circleX = pageWidth / 2;
  const circleY = Math.max(172, generatedY + 52);
  doc.setDrawColor(30, 41, 59);
  doc.setLineWidth(4);
  doc.setFillColor(15, 23, 42);
  doc.circle(circleX, circleY, 32, 'FD');
  doc.setDrawColor(color[0], color[1], color[2]);
  doc.circle(circleX, circleY, 32, 'D');
  doc.setTextColor(255, 255, 255);
  doc.setFont('Helvetica', 'bold');
  if (report.score !== null && report.grade) {
    doc.setFontSize(34);
    doc.text(String(report.score), circleX, circleY + 5, { align: 'center' });
    doc.setFontSize(9);
    doc.setTextColor(156, 163, 175);
    doc.text('SCORE / 100', circleX, circleY + 14, { align: 'center' });
    doc.setFillColor(color[0], color[1], color[2]);
    doc.rect(circleX - 14, circleY + 24, 28, 10, 'F');
    doc.setTextColor(0, 0, 0);
    doc.setFontSize(11);
    doc.text(`GRADE ${report.grade}`, circleX, circleY + 30, { align: 'center' });
  } else {
    doc.setFontSize(26);
    doc.text(String(report.findings.length), circleX, circleY + 4, { align: 'center' });
    doc.setFontSize(9);
    doc.setTextColor(156, 163, 175);
    doc.text('FINDINGS', circleX, circleY + 13, { align: 'center' });
    doc.setFillColor(color[0], color[1], color[2]);
    doc.rect(circleX - 24, circleY + 24, 48, 10, 'F');
    doc.setTextColor(0, 0, 0);
    doc.setFontSize(9);
    doc.text('WORKSPACE REPORT', circleX, circleY + 30, { align: 'center' });
  }

  doc.setFont('Helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(100, 116, 139);
  doc.text('CONFIDENTIAL - Generated by CyberKit Toolkit', circleX, 262, { align: 'center' });

  addContentPage();
  doc.setFont('Helvetica', 'bold');
  doc.setFontSize(14);
  doc.setTextColor(15, 23, 42);
  doc.text('1. Findings Checklist', margin, currentY);
  currentY += 8;

  // Sums cleanly to 174mm === contentWidth
  const colWidths = [12, 54, 22, 86];
  const colX = [
    margin,
    margin + colWidths[0],
    margin + colWidths[0] + colWidths[1],
    margin + colWidths[0] + colWidths[1] + colWidths[2],
  ];

  const drawTableHeader = () => {
    ensureSpace(10);
    doc.setFillColor(15, 23, 42);
    doc.rect(margin, currentY, contentWidth, 8, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('Helvetica', 'bold');
    doc.setFontSize(8);
    doc.text('No', colX[0] + 2, currentY + 5);
    doc.text('Security Check', colX[1] + 2, currentY + 5);
    doc.text('Status', colX[2] + 2, currentY + 5);
    doc.text('Finding Details', colX[3] + 2, currentY + 5);
    currentY += 8;
  };

  drawTableHeader();

  for (const finding of report.findings) {
    const detail = finding.details || finding.context || 'Verification completed.';
    const nameLines = doc.splitTextToSize(finding.name, colWidths[1] - 4);
    const detailLines = doc.splitTextToSize(detail, colWidths[3] - 4).slice(0, 45);
    const rowHeight = Math.max(8, Math.max(nameLines.length, detailLines.length) * 4 + 4);
    ensureSpace(Math.min(rowHeight + 2, pageHeight - 60));
    if (currentY === 30) drawTableHeader();

    const colors = statusColors(finding.status);
    doc.setFillColor(colors.fill[0], colors.fill[1], colors.fill[2]);
    doc.rect(margin, currentY, contentWidth, rowHeight, 'F');
    doc.setDrawColor(226, 232, 240);
    doc.rect(margin, currentY, contentWidth, rowHeight, 'D');

    doc.setFont('Helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(15, 23, 42);
    doc.text(String(finding.no), colX[0] + 2, currentY + 5);
    doc.text(nameLines, colX[1] + 2, currentY + 5);
    doc.setFont('Helvetica', 'bold');
    doc.setTextColor(colors.text[0], colors.text[1], colors.text[2]);
    doc.text(finding.status, colX[2] + 2, currentY + 5);
    doc.setFont('Helvetica', 'normal');
    doc.setTextColor(71, 85, 105);
    doc.text(detailLines, colX[3] + 2, currentY + 5);
    currentY += rowHeight;
  }

  currentY += 10;
  ensureSpace(12);
  doc.setFont('Helvetica', 'bold');
  doc.setFontSize(14);
  doc.setTextColor(15, 23, 42);
  doc.text('2. Technical Context', margin, currentY);
  currentY += 8;

  for (const finding of report.findings) {
    const colors = statusColors(finding.status);
    const headingLines = doc.splitTextToSize(`${finding.name} (${finding.status})`, contentWidth - 8);
    const body = finding.context || finding.details || 'No additional context provided.';
    const wrapped = doc.splitTextToSize(body, contentWidth - 8);
    const headingHeight = headingLines.length * 4.5 + 2.5;
    ensureSpace(headingHeight + Math.min(wrapped.length, 6) * 4 + 6);

    doc.setFillColor(colors.text[0], colors.text[1], colors.text[2]);
    doc.rect(margin, currentY, 3, 4, 'F');
    doc.setTextColor(15, 23, 42);
    doc.setFont('Helvetica', 'bold');
    doc.setFontSize(10);
    doc.text(headingLines, margin + 6, currentY + 3.5);
    currentY += headingHeight;

    doc.setFont('Helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(71, 85, 105);
    for (const line of wrapped) {
      ensureSpace(5);
      doc.text(line, margin + 6, currentY);
      currentY += 4;
    }
    currentY += 5;
  }

  if (typeof doc.putTotalPages === 'function') {
    doc.putTotalPages(TOTAL_PAGES_TOKEN);
  }

  const cleanTitle = report.target.replace(/[^a-zA-Z0-9]/g, '-').replace(/-+/g, '-').toLowerCase() || 'report';
  doc.save(`security-report-${cleanTitle}.pdf`);
}
