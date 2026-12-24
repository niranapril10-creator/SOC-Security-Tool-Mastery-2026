# Security Tool Mastery Project Report

## 1. Project Overview
This project demonstrates basic Security Operations Center (SOC) activities using Python, Streamlit, and Windows Security Event Logs. It provides a dashboard for monitoring security events, identifying suspicious activities, investigating alerts, and generating security reports.

## 2. Tools and Technologies
- Python
- Streamlit
- Pandas
- Plotly
- PowerShell
- Windows Event Viewer
- GitHub

## 3. Implementation
A PowerShell script was developed to collect Windows Security Events related to successful logins (Event ID 4624) and failed logins (Event ID 4625). The collected events were exported into a CSV file.

A Python-based analysis module was created to examine security logs and identify suspicious patterns using predefined detection rules.

## 4. Dashboard Features
- Security Overview
- Log Monitoring
- Threat Detection
- Alert Investigation
- Security Report Generation
- SOC Tools Information

## 5. Testing and Findings
The Windows Security Log collection produced 144 events. All 144 collected events were classified as successful logins. No failed login events or alerts were identified in this particular dataset.

A separate sample dataset was used to demonstrate simulated security events and rule-based alert detection.

## 6. Limitations
This project is an educational SOC monitoring prototype. It does not provide full commercial SIEM, IDS, IPS, or EDR functionality. It uses predefined detection rules and CSV-based log analysis rather than continuous real-time monitoring.

## 7. Conclusion
The project provided practical experience in Windows event collection, security log analysis, basic threat detection, alert investigation, and security reporting. It helped demonstrate how SOC analysts use security monitoring tools to examine events and identify potential threats.