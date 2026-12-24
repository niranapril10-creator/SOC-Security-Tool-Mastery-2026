import streamlit as st
import pandas as pd
import plotly.express as px
import os

from log_analyzer import load_logs, detect_threats, get_statistics


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SOC Security Dashboard",
    page_icon="🔐",
    layout="wide"
)


# ==========================================
# CUSTOM STYLING
# ==========================================

st.markdown("""
<style>

.main {
    background-color: #0e1117;
}

[data-testid="stMetric"] {
    background-color: #1c2333;
    padding: 18px;
    border-radius: 10px;
    border: 1px solid #303b50;
}

h1 {
    color: #58a6ff;
}

h2, h3 {
    color: #dce6f1;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# DASHBOARD HEADER
# ==========================================

st.title("🔐 SOC Security Monitoring Dashboard")

st.caption(
    "Security Operations Center | "
    "Threat Detection | Incident Investigation"
)

st.divider()


# ==========================================
# SIDEBAR NAVIGATION
# ==========================================

st.sidebar.title("🛡️ SOC Navigation")

menu = st.sidebar.radio(
    "Select Module",
    [
        "Security Overview",
        "Log Monitoring",
        "Threat Detection",
        "Alert Investigation",
        "Security Reports",
        "SOC Tools Information"
    ]
)


# ==========================================
# SECURITY LOG SOURCE SELECTION
# ==========================================

st.sidebar.divider()

st.sidebar.subheader("📂 Security Log Source")

data_source = st.sidebar.radio(
    "Choose Dataset",
    [
        "Sample Security Logs",
        "Windows Security Logs",
        "Upload CSV"
    ]
)

uploaded_file = None

if data_source == "Upload CSV":

    uploaded_file = st.sidebar.file_uploader(
        "Upload Security Logs",
        type=["csv"]
    )


# ==========================================
# LOAD SECURITY DATASET
# ==========================================

try:

    if data_source == "Sample Security Logs":

        df = load_logs("sample_logs.csv")

    elif data_source == "Windows Security Logs":

        windows_file = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "windows_security_logs.csv"
        )

        if not os.path.exists(windows_file):

            st.error(
                "Windows security log file not found. "
                "Please run collect_logs.ps1 first."
            )

            st.stop()

        df = load_logs(windows_file)

    elif data_source == "Upload CSV":

        if uploaded_file is None:

            st.info("Please upload a security log CSV file.")
            st.stop()

        df = pd.read_csv(uploaded_file)

        df["timestamp"] = pd.to_datetime(
            df["timestamp"],
            errors="coerce"
        )

    # Validate dataset

    required_columns = [
        "timestamp",
        "event_type",
        "source_ip",
        "username",
        "status",
        "severity",
        "description"
    ]

    missing_columns = [
        col for col in required_columns
        if col not in df.columns
    ]

    if missing_columns:

        st.error(
            f"Missing required columns: {missing_columns}"
        )

        st.stop()

    if df.empty:

        st.warning("No security events available.")
        st.stop()

    # Remove invalid timestamps

    df = df.dropna(subset=["timestamp"])

    if df.empty:

        st.warning("No valid security events found.")
        st.stop()

    # Detect threats

    alerts = detect_threats(df)

    # Calculate statistics

    stats = get_statistics(df, alerts)


except FileNotFoundError:

    st.error("Security log file not found.")
    st.stop()

except Exception as e:

    st.error(f"Error processing security logs: {e}")
    st.stop()


# ==========================================
# DATA SOURCE INFORMATION
# ==========================================

st.sidebar.success(
    f"Loaded {len(df)} security events"
)

st.sidebar.info(
    f"Active Dataset: {data_source}"
)


# ==========================================
# MODULE 1: SECURITY OVERVIEW
# ==========================================

if menu == "Security Overview":

    st.subheader("📊 Security Overview")

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric(
        "Total Events",
        stats["Total Events"]
    )

    col2.metric(
        "Successful Logins",
        stats["Successful Logins"]
    )

    col3.metric(
        "Failed Logins",
        stats["Failed Logins"]
    )

    col4.metric(
        "Malware Events",
        stats["Malware Events"]
    )

    col5.metric(
        "Security Alerts",
        stats["Total Alerts"]
    )

    st.divider()

    # Event distribution

    st.subheader("Security Event Distribution")

    event_counts = (
        df["event_type"]
        .value_counts()
        .reset_index()
    )

    event_counts.columns = [
        "Event Type",
        "Count"
    ]

    fig = px.pie(
        event_counts,
        names="Event Type",
        values="Count",
        hole=0.45,
        title="Security Event Categories"
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    # Severity distribution

    st.subheader("Severity Distribution")

    severity_counts = (
        df["severity"]
        .value_counts()
        .reset_index()
    )

    severity_counts.columns = [
        "Severity",
        "Count"
    ]

    fig2 = px.bar(
        severity_counts,
        x="Severity",
        y="Count",
        color="Severity",
        title="Security Event Severity"
    )

    st.plotly_chart(
        fig2,
        use_container_width=True
    )

    # Recent events

    st.subheader("Recent Security Events")

    st.dataframe(
        df.tail(10),
        use_container_width=True
    )


# ==========================================
# MODULE 2: LOG MONITORING
# ==========================================

elif menu == "Log Monitoring":

    st.subheader("📁 Security Log Monitoring")

    st.write(
        "Monitor and analyze collected security events."
    )

    st.dataframe(
        df,
        use_container_width=True
    )

    st.divider()

    # Login analysis

    st.subheader("Login Activity")

    login_data = df[
        df["event_type"].astype(str).str.lower() == "login"
    ]

    if not login_data.empty:

        login_counts = (
            login_data["status"]
            .value_counts()
            .reset_index()
        )

        login_counts.columns = [
            "Login Status",
            "Count"
        ]

        fig = px.bar(
            login_counts,
            x="Login Status",
            y="Count",
            color="Login Status",
            title="Successful vs Failed Login Attempts"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    else:

        st.info("No login events available.")

    # Source IP analysis

    st.subheader("Source IP Analysis")

    ip_counts = (
        df["source_ip"]
        .value_counts()
        .reset_index()
    )

    ip_counts.columns = [
        "Source IP",
        "Event Count"
    ]

    st.dataframe(
        ip_counts,
        use_container_width=True
    )


# ==========================================
# MODULE 3: THREAT DETECTION
# ==========================================

elif menu == "Threat Detection":

    st.subheader("🚨 Threat Detection Engine")

    st.write(
        "Automated analysis of security events "
        "using predefined detection rules."
    )

    if alerts:

        for alert in alerts:

            st.warning(
                f"**{alert['Severity']}** | "
                f"{alert['Alert']} | "
                f"IP: {alert['Source IP']} | "
                f"User: {alert['Username']}"
            )

        st.success(
            f"{len(alerts)} security alerts detected."
        )

    else:

        st.success("No security alerts detected.")

    st.divider()

    st.subheader("Detection Rules")

    st.markdown("""
    **Rule 1 – Repeated Failed Login Attempts**

    Detects three or more failed login attempts
    from the same source IP and username.

    **Rule 2 – Malware Detection**

    Identifies events classified as detected malware.

    **Rule 3 – Blocked Network Connections**

    Identifies network connections marked as blocked.
    """)

    st.info(
        "These are rule-based detections for the "
        "educational SOC laboratory."
    )


# ==========================================
# MODULE 4: ALERT INVESTIGATION
# ==========================================

elif menu == "Alert Investigation":

    st.subheader("🔎 SOC Incident Investigation")

    if alerts:

        alert_df = pd.DataFrame(alerts)

        st.metric("Total Security Incidents", len(alerts))

        st.dataframe(
            alert_df,
            use_container_width=True
        )

        st.divider()

        st.subheader("Incident Classification")

        selected = st.selectbox(
            "Select Incident",
            range(len(alerts)),
            format_func=lambda x:
            f"INC-{x+1001} | {alerts[x]['Alert']}"
        )

        alert = alerts[selected]

        severity = alert["Severity"]

        # Risk classification

        risk_levels = {
            "Critical": "Immediate Investigation Required",
            "High": "Priority Investigation Required",
            "Medium": "Further Investigation Recommended",
            "Low": "Routine Monitoring"
        }

        risk_status = risk_levels.get(
            severity,
            "Manual Review Required"
        )

        st.markdown("### 📋 Incident Details")

        col1, col2 = st.columns(2)

        with col1:

            st.write("**Incident ID:**", f"INC-{selected+1001}")

            st.write(
                "**Alert Type:**",
                alert["Alert"]
            )

            st.write(
                "**Source IP:**",
                alert["Source IP"]
            )

        with col2:

            st.write(
                "**Affected Username:**",
                alert["Username"]
            )

            st.write(
                "**Severity:**",
                severity
            )

            st.write(
                "**Occurrences:**",
                alert["Occurrences"]
            )

        st.divider()

        st.subheader("⚠️ Risk Assessment")

        if severity == "Critical":
            st.error(risk_status)

        elif severity == "High":
            st.warning(risk_status)

        elif severity == "Medium":
            st.info(risk_status)

        else:
            st.success(risk_status)

        st.divider()

        st.subheader("🔬 Investigation Findings")

        st.write(
            "The detection engine identified the following activity:"
        )

        st.write(alert["Alert"])

        st.write(
            "Observed occurrences:",
            alert["Occurrences"]
        )

        st.write(
            "Source:",
            alert["Source IP"]
        )

        st.divider()

        st.subheader("🛡️ Recommended Response")

        st.info(alert["Recommendation"])

        st.divider()

        st.subheader("Investigation Decision")

        decision = st.selectbox(
            "Select Investigation Status",
            [
                "Pending Investigation",
                "Under Investigation",
                "Escalated",
                "Resolved"
            ],
            key=f"incident_status_{selected}"
        )

        st.write("Current Status:", decision)

        if st.button(
            "Save Investigation",
            key=f"save_incident_{selected}"
        ):

            st.session_state[
                f"saved_incident_{selected}"
            ] = decision

            st.success(
                "Investigation status saved successfully!"
            )

    else:

        st.success(
            "No security incidents detected in the selected dataset."
        )

           
# ==========================================
# MODULE 5: SOC INCIDENT REPORT GENERATION
# ==========================================

elif menu == "Security Reports":

    st.subheader("📄 SOC Incident Report Generation")

    st.write(
        "Generate professional security monitoring "
        "and incident investigation reports."
    )

    # Security statistics

    st.subheader("📊 Security Summary")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Events",
        stats["Total Events"]
    )

    col2.metric(
        "Successful Logins",
        stats["Successful Logins"]
    )

    col3.metric(
        "Failed Logins",
        stats["Failed Logins"]
    )

    col4.metric(
        "Total Alerts",
        stats["Total Alerts"]
    )

    st.divider()

    # Severity analysis

    st.subheader("🚨 Alert Severity Analysis")

    if alerts:

        alert_df = pd.DataFrame(alerts)

        severity_counts = (
            alert_df["Severity"]
            .value_counts()
            .reset_index()
        )

        severity_counts.columns = [
            "Severity",
            "Count"
        ]

        st.dataframe(
            severity_counts,
            use_container_width=True
        )

        st.subheader("Incident Details")

        st.dataframe(
            alert_df,
            use_container_width=True
        )

    else:

        alert_df = pd.DataFrame()

        st.success(
            "No security alerts detected in this dataset."
        )

    st.divider()

    # Download security logs

    st.subheader("📥 Download Security Logs")

    st.download_button(
        label="Download Security Logs CSV",
        data=df.to_csv(index=False),
        file_name="SOC_Security_Logs.csv",
        mime="text/csv"
    )

    # Download alert report

    if not alert_df.empty:

        st.download_button(
            label="Download Alert Investigation CSV",
            data=alert_df.to_csv(index=False),
            file_name="SOC_Alert_Investigation.csv",
            mime="text/csv"
        )

    st.divider()

    # Generate professional report

    st.subheader("📑 Generate SOC Investigation Report")

    if st.button("Generate Security Report"):

        report = []

        report.append("SOC SECURITY INVESTIGATION REPORT")
        report.append("=" * 45)

        report.append(
            f"Generated On: {pd.Timestamp.now()}"
        )

        report.append(
            f"Dataset: {data_source}"
        )

        report.append("")

        report.append("1. SECURITY OVERVIEW")
        report.append("-" * 30)

        for key, value in stats.items():

            report.append(f"{key}: {value}")

        report.append("")

        report.append("2. ALERT INVESTIGATION")
        report.append("-" * 30)

        if alerts:

            for index, alert in enumerate(alerts):

                report.append(
                    f"\nIncident ID: INC-{index + 1001}"
                )

                report.append(
                    f"Alert: {alert['Alert']}"
                )

                report.append(
                    f"Source IP: {alert['Source IP']}"
                )

                report.append(
                    f"Username: {alert['Username']}"
                )

                report.append(
                    f"Severity: {alert['Severity']}"
                )

                report.append(
                    f"Occurrences: {alert['Occurrences']}"
                )

                report.append(
                    f"Recommendation: {alert['Recommendation']}"
                )

        else:

            report.append(
                "No alerts were generated for this dataset."
            )

        report.append("")

        report.append("3. SECURITY RECOMMENDATIONS")
        report.append("-" * 30)

        report.append(
            "1. Monitor authentication activities regularly."
        )

        report.append(
            "2. Investigate repeated failed login attempts."
        )

        report.append(
            "3. Review suspicious endpoint activities."
        )

        report.append(
            "4. Maintain updated security monitoring systems."
        )

        report.append(
            "5. Follow incident response procedures."
        )

        report.append("")

        report.append("4. CONCLUSION")
        report.append("-" * 30)

        report.append(
            "The SOC monitoring environment processed "
            "the selected security dataset and generated "
            "rule-based findings for investigation."
        )

        report.append(
            "All findings should be validated before "
            "classifying an activity as a confirmed incident."
        )

        final_report = "\n".join(report)

        st.success("SOC Report Generated Successfully!")

        st.text_area(
            "Report Preview",
            final_report,
            height=400
        )

        st.download_button(
            label="📥 Download SOC Investigation Report",
            data=final_report,
            file_name="SOC_Investigation_Report.txt",
            mime="text/plain"
        )

    st.divider()

    st.caption(
        "SOC Security Tool Mastery Project | "
        "Educational Security Monitoring Environment"
    )

# ==========================================
# MODULE 6: SOC TOOLS MASTERY
# ==========================================

elif menu == "SOC Tools Information":

    st.subheader("🛠️ SOC Security Tools Mastery")

    st.write(
        "Explore commonly used Security Operations Center "
        "tools and understand their role in cybersecurity."
    )

    st.divider()

    # SIEM

    with st.expander("1. SIEM - Security Information and Event Management"):

        st.markdown("""
        **Purpose:**
        Collects and analyzes security events from
        multiple systems.

        **Main Functions:**
        - Centralized log collection.
        - Event correlation.
        - Security alert generation.
        - Security monitoring and reporting.

        **Popular Tools:**
        - Splunk Enterprise Security.
        - IBM QRadar.
        - Microsoft Sentinel.

        **Project Implementation:**
        Our Python-based SOC dashboard demonstrates
        basic centralized log analysis and rule-based
        alert generation.

        **Category:** Security Monitoring and Analysis.
        """)

    # IDS

    with st.expander("2. IDS - Intrusion Detection System"):

        st.markdown("""
        **Purpose:**
        Monitors network or system activities to identify
        suspicious behaviour.

        **Main Functions:**
        - Traffic monitoring.
        - Suspicious activity detection.
        - Signature-based detection.
        - Anomaly detection.

        **Popular Tools:**
        - Snort.
        - Suricata.
        - Zeek.

        **Project Implementation:**
        Our dashboard demonstrates basic rule-based
        detection using security event records.

        **Category:** Intrusion Detection.
        """)

    # IPS

    with st.expander("3. IPS - Intrusion Prevention System"):

        st.markdown("""
        **Purpose:**
        Detects and helps prevent malicious network traffic.

        **Main Functions:**
        - Network traffic inspection.
        - Malicious connection blocking.
        - Security rule enforcement.
        - Prevention of suspicious activities.

        **Popular Tools:**
        - Suricata IPS.
        - Snort IPS.
        - Cisco Secure Firewall.

        **Project Implementation:**
        Our sample dataset includes blocked network
        connection events for investigation.

        **Category:** Intrusion Prevention.
        """)

    # EDR

    with st.expander("4. EDR - Endpoint Detection and Response"):

        st.markdown("""
        **Purpose:**
        Monitors endpoint devices such as computers
        and servers to identify security threats.

        **Main Functions:**
        - Endpoint activity monitoring.
        - Threat detection.
        - Malware investigation.
        - Incident response.

        **Popular Tools:**
        - Microsoft Defender for Endpoint.
        - CrowdStrike Falcon.
        - SentinelOne.

        **Project Implementation:**
        Our project collects Windows authentication
        events and analyzes endpoint login activity.

        Note: This does not provide full EDR functionality.

        **Category:** Endpoint Security.
        """)

    # LOG ANALYSIS

    with st.expander("5. Log Analysis and Monitoring"):

        st.markdown("""
        **Purpose:**
        Examines system and application logs to identify
        unusual activities.

        **Main Functions:**
        - Log collection.
        - Event filtering.
        - Authentication monitoring.
        - Suspicious activity identification.

        **Tools:**
        - Windows Event Viewer.
        - PowerShell.
        - Graylog.
        - ELK Stack.

        **Project Implementation:**
        Our PowerShell collector retrieves Windows
        Security Events 4624 and 4625.

        **Category:** Security Log Analysis.
        """)

    # THREAT INTELLIGENCE

    with st.expander("6. Threat Intelligence"):

        st.markdown("""
        **Purpose:**
        Provides information about known cyber threats,
        malicious infrastructure and attack indicators.

        **Main Functions:**
        - IOC identification.
        - IP reputation checking.
        - Domain investigation.
        - Threat intelligence enrichment.

        **Popular Platforms:**
        - VirusTotal.
        - AbuseIPDB.
        - MISP.

        **Project Implementation:**
        Our dashboard displays source IP information
        extracted from security logs.

        External IOC reputation checking is not
        currently implemented.

        **Category:** Threat Intelligence.
        """)

    st.divider()

    # TOOL COMPARISON

    st.subheader("📊 SOC Security Tools Comparison")

    comparison = pd.DataFrame({

        "Tool": [
            "SIEM",
            "IDS",
            "IPS",
            "EDR",
            "Log Analysis",
            "Threat Intelligence"
        ],

        "Primary Function": [
            "Event correlation",
            "Intrusion detection",
            "Intrusion prevention",
            "Endpoint monitoring",
            "Log investigation",
            "Threat information"
        ],

        "Main Focus": [
            "Security events",
            "Network/System",
            "Network traffic",
            "Endpoints",
            "System logs",
            "IOCs and threats"
        ],

        "Project Demonstration": [
            "Basic log correlation",
            "Rule-based detection",
            "Sample blocked events",
            "Windows login monitoring",
            "PowerShell log collection",
            "IP information display"
        ]

    })

    st.dataframe(
        comparison,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    # PROJECT TECHNOLOGIES

    st.subheader("💻 Technologies Used in This Project")

    technologies = {

        "Python": "Security log processing and detection logic.",

        "Pandas": "Security event analysis and data manipulation.",

        "Streamlit": "Interactive SOC monitoring dashboard.",

        "Plotly": "Security event visualization.",

        "PowerShell": "Windows security log collection.",

        "Windows Event Viewer": "Windows event inspection.",

        "GitHub": "Project source code management."

    }

    for technology, description in technologies.items():

        st.markdown(
            f"**{technology}** — {description}"
        )

    st.divider()

    st.success(
        "SOC Security Tools Mastery module completed!"
    )



# ==========================================
# FOOTER
# ==========================================

st.sidebar.divider()

st.sidebar.info(
    "SOC Security Tool Mastery Project\n\n"
    "Educational Security Monitoring Environment"
)

st.caption(
    "SOC Security Dashboard | "
    "Security Monitoring and Threat Detection"
)