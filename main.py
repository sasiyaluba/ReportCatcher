from core.peckshield import PeckShieldAuditReport
from pathlib import Path

if __name__ == "__main__":
    data_path = Path("data/PeckshieldPublications")
    audit_list = data_path.glob("*.pdf")
    for audit_file in audit_list:
        print(f"Processing {audit_file.name}...")
        report = PeckShieldAuditReport(path=audit_file)
        report_info = report.info
        print(report_info)
        with open(f"output/{audit_file.stem}_report.json", "w", encoding="utf-8") as f:
            f.write(report_info.__repr__())
