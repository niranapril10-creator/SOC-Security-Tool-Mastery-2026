# 🔐 SOC Security Tool Mastery & Threat Detection Dashboard

## 1. Project Overview

The SOC Security Tool Mastery & Threat Detection Dashboard is a Python-based security monitoring application designed to demonstrate fundamental Security Operations Center (SOC) activities.

The project provides an interactive environment for collecting Windows security events, analyzing logs, identifying suspicious activities, generating security alerts, investigating incidents, and preparing security reports.

It demonstrates how security analysts use log analysis, event monitoring, and rule-based detection techniques to support cybersecurity operations.

## 2. Project Objectives

- Understand commonly used SOC security tools.
- Collect and analyze Windows security events.
- Monitor successful and failed login activities.
- Detect suspicious authentication patterns.
- Identify potential security indicators.
- Classify security alerts according to severity.
- Perform basic incident investigations.
- Generate downloadable security reports.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Security log analysis |
| Streamlit | Interactive dashboard |
| Pandas | Data processing |
| Plotly | Data visualization |
| PowerShell | Windows log collection |
| Windows Event Viewer | Security event monitoring |
| GitHub | Version control |

## 4. Project Features

### Security Overview
Displays total security events, successful logins, failed logins, malware events, and security alerts.

### Log Monitoring
Provides security event records, login activity charts, and source IP analysis.

### Threat Detection
Uses predefined detection rules to identify:
- Repeated failed login attempts.
- Potential brute-force activity.
- Malware detection events in sample data.
- Blocked network connections in sample data.

### Alert Investigation
Provides incident details, severity classification, investigation findings, and recommended responses.

### Security Reports
Generates downloadable security logs, alert reports, and investigation summaries.

### SOC Tools Information
Explains SIEM, IDS, IPS, EDR, log analysis, and threat intelligence concepts.

## 5. Windows Security Log Collection

The project uses PowerShell to collect Windows authentication events.

Windows Event IDs:

- 4624 – Successful logon.
- 4625 – Failed logon.

Collected events are exported into CSV format and processed by the Python dashboard.

## 6. System Architecture

Windows Security Events
          |
          v
PowerShell Log Collector
          |
          v
CSV Security Dataset
          |
          v
Python Log Analyzer
          |
          v
Threat Detection Engine
          |
          v
Streamlit SOC Dashboard
          |
          v
Incident Investigation
          |
          v
Security Report Generation

## 7. Installation and Execution

### Requirements

- Python 3.10 or later.
- Windows operating system for PowerShell log collection.
- Visual Studio Code (recommended).

### Step 1: Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### Step 2: Navigate to the Project

```bash
cd SOC_Security_Tool_Mastery
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Run the Application

```bash
python -m streamlit run app.py
```

### Step 5: Open the Dashboard

Streamlit will provide a local browser address, normally:

http://localhost:8501

## 8. Project Structure

```text
SOC_Security_Tool_Mastery/
│
├── app.py
├── log_analyzer.py
├── collect_logs.ps1
├── sample_logs.csv
├── windows_security_logs.csv
├── requirements.txt
├── README.md
│
├── screenshots/
│
└── reports/
```

## 9. Testing and Validation

The application was tested using sample security logs and collected Windows authentication events.

Testing activities included:

- Loading security event datasets.
- Monitoring authentication activities.
- Detecting repeated failed login attempts.
- Identifying sample malware events.
- Investigating generated alerts.
- Generating downloadable reports.
- Switching between different log sources.

## 10. Project Limitations

- Detection is based on predefined rules.
- Malware and network alerts in the sample dataset are simulated.
- The application does not provide full enterprise SIEM functionality.
- The project does not implement full IDS/IPS or EDR capabilities.
- Threat intelligence reputation checking is not integrated.
- Incident status tracking currently uses Streamlit session state.

## 11. Future Enhancements

- Integration with professional SIEM platforms.
- Real-time security event monitoring.
- Advanced event correlation.
- Threat intelligence API integration.
- Improved incident management.
- Automated alert notifications.
- Database-based incident tracking.

## 12. Conclusion

This project demonstrates fundamental SOC analyst activities through a practical security monitoring environment.

It provides hands-on experience with Windows security logs, Python-based log analysis, rule-based threat detection, incident investigation, and security documentation.

The project helped develop practical knowledge of security monitoring tools and basic cybersecurity incident analysis.

---

**Project Category:** Cybersecurity | Security Operations Center

**Project Type:** SOC Security Tool Mastery Project

**Environment:** Educational Security Monitoring Lab