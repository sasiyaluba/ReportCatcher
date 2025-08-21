from .common import AuditReport, Findings, ReportFindings
from PyPDF2 import PdfReader
from pathlib import Path
import re


class PeckShieldAuditReport(AuditReport):
    title_pattern = re.compile(r"(\d+\.\d+)\s+([^\n]+)")
    severity_pattern = re.compile(r"Severity:\s+(\w+)")
    tag_pattern = re.compile(r"Category:\s+([^\n]+)")
    github_pattern = re.compile(r"(https://github\.com/[^\s]+?\.git)\s*\(([0-9a-f]+)\)")
    info: ReportFindings

    def __init__(
        self,
        path: Path,
    ):
        self.info = self._parse_pdf(path)

    def _parse_pdf(self, pdf_path: Path):
        report_info = ReportFindings("", "", "", [])
        # finding的开始页
        start_page_number = 0
        # finding的结束页
        end_page_number = 0
        introduction = ""
        vuln_link = ""
        fixed_link = ""
        with open(pdf_path, "rb") as file:
            reader = PdfReader(file)

            # 找到finding页面范围
            for idx, page in enumerate(reader.pages):
                text = page.extract_text()
                if "1 | Introduction" in text:
                    # 记录当前页和下一页
                    introduction = text + reader.pages[idx + 1].extract_text()
                if "3 | Detailed Results" in text:
                    # 记录当前页
                    start_page_number = idx
                elif "4 | Conclusion" in text:
                    # 记录结束页
                    end_page_number = idx
                    break
            # 找到vuln_link和fixed_link
            if introduction != "":
                matches = self.github_pattern.findall(introduction)
                if matches:
                    for i, (repo, commit) in enumerate(matches, start=1):
                        if i == 1:  # 第一个当漏洞链接
                            vuln_link = f"{repo}/commit/{commit}"
                        elif i == 2:  # 第二个当修复链接
                            fixed_link = f"{repo}/commit/{commit}"
                else:
                    print("No GitHub links found.")
            report_info.project_vuln_github = vuln_link
            report_info.project_fixed_github = fixed_link
            # 将finding逐行分割
            pages = ""
            for i in range(start_page_number, end_page_number + 1):
                pages += reader.pages[i].extract_text()
            lines = pages.splitlines()

            # 找到每一个finding进行分割
            finding_idxs = []
            for idx, line in enumerate(lines):
                if self.title_pattern.match(line):
                    finding_idxs.append(idx)
            finding_idxs.append(len(lines))

            # 处理每一个finding
            finding_list = []
            finding_start = 0
            recommendation_start = 0
            status_start = 0
            for i in range(len(finding_idxs) - 1):
                title = ""
                severity = ""
                tag = ""
                for j in range(finding_idxs[i], finding_idxs[i + 1]):
                    title_match = self.title_pattern.match(lines[j])
                    severity_match = self.severity_pattern.search(lines[j])
                    tag_match = self.tag_pattern.search(lines[j])
                    if title_match:
                        title = title_match.group(2)
                    if severity_match:
                        severity = severity_match.group(1)
                    if tag_match:
                        tag = tag_match.group(1)

                    if "Description" in lines[j]:
                        finding_start = j + 1
                    if "Recommendation" in lines[j]:
                        recommendation_start = j
                    if "Status" in lines[j]:
                        status_start = j

                if finding_start and recommendation_start and status_start:
                    finding = lines[finding_start:recommendation_start]
                    code, description = self._parse_finding(finding)
                    recommendation = lines[recommendation_start:status_start]
                    status = lines[status_start]

                    result = Findings(
                        title=title,
                        code=code,
                        link=None,  # 链接在后面处理
                        description=description,
                        severity=severity,
                        tag=tag,
                        recommendation="\n".join(recommendation).strip(),
                        status=status.strip(),
                    )
                    finding_list.append(result)
            report_info.findings = finding_list
        return report_info

    def _parse_finding(self, finding: list[str]) -> tuple[str, str]:
        code_lines = []
        description_lines = []
        for line in finding:
            stripped_line = line.strip()
            # 检查是否以数字开头
            if (
                re.match(r"^\d", stripped_line)
                and "PeckShield Audit Report" not in stripped_line
            ):
                line = re.sub(r"^\d+\s*", "", line)
                print(line)
                code_lines.append(line)
            else:
                description_lines.append(line)

        code = "\n".join(code_lines).strip()
        description = "\n".join(description_lines).strip()
        return code, description


# if __name__ == "__main__":
#     # Example usage
#     report = PeckShieldAuditReport(
#         path=Path("PeckShield-Audit-Report-88mphv3-v1.0.pdf")
#     )
