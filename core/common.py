from dataclasses import dataclass, field
from typing import Optional
from abc import ABC
from pathlib import Path
import json


@dataclass
class Findings:
    title: str
    code: str
    link: Optional[str]
    description: str
    severity: str
    tag: str
    recommendation: str
    status: str


@dataclass
class ReportFindings:
    audit_report_name: str
    project_vuln_github: str
    project_fixed_github: str
    findings: list[Findings] = field(default_factory=list)

    def __repr__(self):
        data = {
            "audit_report_name": self.audit_report_name,
            "project_vuln_github": self.project_vuln_github,
            "project_fixed_github": self.project_fixed_github,
            "findings": [
                {
                    "title": f.title,
                    "code": f.code,
                    "link": f.link,
                    "description": f.description,
                    "severity": f.severity,
                    "tag": f.tag,
                    "recommendation": f.recommendation,
                    "status": f.status,
                }
                for f in self.findings
            ],
        }
        return json.dumps(data, ensure_ascii=False, indent=4)


class AuditReport(ABC):
    info: ReportFindings

    def __init__(self, paths: list[Path]):
        raise NotImplementedError("Subclasses must implement this method")
