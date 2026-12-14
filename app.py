import pandas as pd
import streamlit as st
from detector import parse_log, parse_auth_log, find_alerts

st.set_page_config(page_title="LogSentry Dashboard")
st.title("LogSentry Dashboard")
st.caption("Uses only made-up sample logs.")

log_format = st.selectbox("Log format", ["csv", "auth"])
uploaded = st.file_uploader("Upload a log file", type=["log", "txt", "csv"])

if uploaded is not None:
    lines = uploaded.getvalue().decode(errors="replace").splitlines()

    if not any(line.strip() for line in lines):
        st.error("The file is empty.")
        st.stop()

    events = parse_auth_log(lines) if log_format == "auth" else parse_log(lines)
    if not events:
        st.warning("No readable lines found. Check the log format.")
        st.stop()

    alerts = find_alerts(events)
    failures = [e for e in events if e["status"] == "FAILED"]

    col1, col2, col3 = st.columns(3)
    col1.metric("Total logins", len(events))
    col2.metric("Failed logins", len(failures))
    col3.metric("Alerts", len(alerts))

    st.subheader("Failed logins over time")
    if failures:
        df = pd.DataFrame(failures)
        per_minute = df.groupby(df["time"].dt.floor("min")).size()
        st.line_chart(per_minute)
    else:
        st.info("No failed logins in this file.")

    st.subheader("Flagged IPs")
    if alerts:
        st.dataframe(pd.DataFrame(alerts))
    else:
        st.info("No alerts found.")