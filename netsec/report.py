"""Export results; never embed the complete input configuration."""
from io import BytesIO, StringIO
from csv import DictWriter
from datetime import datetime, timezone
from html import escape


def csv_bytes(result):
    out = StringIO()
    fields = ["id", "title", "severity", "status", "explanation", "evidence", "remediation", "reference"]
    writer = DictWriter(out, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in result["findings"]:
        row = dict(row, evidence=" | ".join(row["evidence"]))
        # Spreadsheet formula injection prevention, including user-influenced fields.
        row = {k: ("'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")) else v) for k,v in row.items()}
        writer.writerow(row)
    return out.getvalue().encode("utf-8-sig")


def pdf_bytes(result):
    """Optional dependency: reportlab."""
    try:
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
    except ImportError as e:
        raise RuntimeError("PDF export requires ReportLab: python -m pip install -r requirements-pdf.txt") from e
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, leftMargin=40, rightMargin=40, topMargin=42, bottomMargin=42, title="Network Security Audit")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("SmallEvidence", parent=styles["BodyText"], fontSize=8.6, leading=11.4, textColor=colors.HexColor("#42576A")))
    status_colors={"PASS":"#087A57","FAIL":"#A82036","UNKNOWN":"#8D5D09","N/A":"#526474"}
    content=[Paragraph("Network Security &amp; Compliance Auditor",styles["Title"]),Paragraph(f"Vendor: {escape(result['vendor'].upper())} | Baseline: {escape(result['baseline'])}",styles["BodyText"]),Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",styles["SmallEvidence"])]
    score = "Not assessed" if result["score"] is None else f"{result['score']:g}%"
    coverage = "Not assessed" if result["coverage"] is None else f"{result['coverage']:g}%"
    content += [Spacer(1,12),Paragraph(f"<b>Pass rate on assessed controls:</b> {score} | <b>Evidence coverage:</b> {coverage}",styles["BodyText"])]
    rows=[["PASS","FAIL","UNKNOWN","N/A"],[str(result["counts"][k]) for k in ("PASS","FAIL","UNKNOWN","N/A")]]
    t=Table(rows,colWidths=[doc.width/4]*4)
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#163A46")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("VALIGN",(0,0),(-1,-1),"MIDDLE"),("ALIGN",(0,0),(-1,-1),"CENTER"),("BACKGROUND",(0,1),(-1,-1),colors.HexColor("#E8F3F2")),("BOTTOMPADDING",(0,0),(-1,-1),8)]))
    content += [Spacer(1,10),t,Spacer(1,10),Paragraph(escape(result["scope"]),styles["SmallEvidence"]),Spacer(1,12),Paragraph("Control findings",styles["Heading2"])]
    for f in result["findings"]:
        status=f["status"]
        title=f"{escape(f['id'])} | {escape(f['title'])} | <font color='{status_colors[status]}'>{status}</font>"
        items=[Paragraph(title,styles["Heading3"]),Paragraph(f"<b>Severity:</b> {escape(f['severity'])} - {escape(f['explanation'])}",styles["BodyText"])]
        if f["evidence"]:
            items.append(Paragraph("<b>Evidence:</b> "+escape(" | ".join(f["evidence"])),styles["SmallEvidence"]))
        if status in ("FAIL","UNKNOWN"):
            items.append(Paragraph("<b>Recommendation:</b> "+escape(f["remediation"]),styles["BodyText"]))
        items += [Paragraph(escape(f["reference"]),styles["SmallEvidence"]),Spacer(1,8)]
        content.append(KeepTogether(items))
    def footer(canvas, doc):
        canvas.setFont("Helvetica",8); canvas.setFillColor(colors.HexColor("#526474"))
        canvas.drawString(40,25,"NETSEC-DEMO | static assessment, not certification")
        canvas.drawRightString(A4[0]-40,25,f"Page {doc.page}")
    doc.build(content,onFirstPage=footer,onLaterPages=footer)
    return output.getvalue()

def remediation_csv_bytes(result):
    from .comparison import plan
    out=StringIO()
    rows=plan(result)
    fields=["priority","id","title","severity","status","kind","action","evidence","verification","owner","state"]
    writer=DictWriter(out,fieldnames=fields)
    writer.writeheader()
    for row in rows:
        row=dict(row,evidence=" | ".join(row["evidence"]))
        row={k:("'" + v if isinstance(v,str) and v.lstrip().startswith(("=", "+", "-", "@")) else v) for k,v in row.items()}
        writer.writerow(row)
    return out.getvalue().encode("utf-8-sig")
