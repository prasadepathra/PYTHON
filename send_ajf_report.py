"""Send the daily AJF CSV report from a Control-M job.

Control-M should schedule this script once per day and pass its order date and
the report path as arguments. SMTP settings are supplied as environment vars.
"""

from __future__ import annotations

import argparse
import logging
import os
import smtplib
import sys
from datetime import date, datetime
from email.message import EmailMessage
from pathlib import Path


RECIPIENTS = ["apj@apj.com"]
LOG = logging.getLogger("send_ajf_report")


def parse_report_date(value: str | None) -> date:
    """Accept Control-M ODATE (YYYYMMDD) or ISO date (YYYY-MM-DD)."""
    if value is None:
        return date.today()
    for fmt in ("%Y%m%d", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).date()
        except ValueError:
            pass
    raise ValueError(
        f"Invalid report date {value!r}; expected YYYYMMDD or YYYY-MM-DD"
    )


def send_ajf_report(report_path: Path, report_date: date) -> None:
    if not report_path.is_file():
        raise FileNotFoundError(f"AJF CSV report not found: {report_path}")
    if report_path.suffix.lower() != ".csv":
        raise ValueError(f"Report must be a CSV file: {report_path}")

    csv_content = report_path.read_bytes()
    if not csv_content.strip():
        raise ValueError(f"AJF CSV report is empty: {report_path}")

    smtp_host = os.environ["SMTP_HOST"]
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ["SMTP_USER"]
    smtp_password = os.environ["SMTP_PASSWORD"]
    sender = os.environ.get("MAIL_FROM", smtp_user)

    date_text = report_date.isoformat()
    message = EmailMessage()
    message["From"] = sender
    message["To"] = ", ".join(RECIPIENTS)
    message["Subject"] = f"Daily AJF Job Report - {date_text}"
    message.set_content(
        f"Hello,\n\nPlease find the AJF job report for {date_text} attached.\n"
    )
    message.add_attachment(
        csv_content,
        maintype="text",
        subtype="csv",
        filename=f"AJF_Job_Report_{date_text}.csv",
    )

    with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        smtp.login(smtp_user, smtp_password)
        smtp.send_message(message)

    LOG.info("AJF CSV report sent to %s", ", ".join(RECIPIENTS))


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s - %(message)s",
        stream=sys.stdout,
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report-path",
        default=os.environ.get("AJF_CSV_PATH", "ajf_report.csv"),
        help="Path to the CSV produced by the upstream AJF job",
    )
    parser.add_argument(
        "--report-date",
        help="Report/order date (YYYYMMDD or YYYY-MM-DD); pass Control-M %%ODATE",
    )
    args = parser.parse_args()

    try:
        send_ajf_report(Path(args.report_path), parse_report_date(args.report_date))
        return 0
    except Exception:
        LOG.exception("AJF report email job failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
