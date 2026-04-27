import streamlit as st
import oracledb
import pandas as pd
import plotly.express as px
from ml_engine import train_ids_model, extract_features

# -------------------------------
# Page Config
# -------------------------------
st.set_page_config(
    page_title="Project Cerberus: ML-DIDS",
    layout="wide"
)

st.title("🛡️ Database Intrusion Detection System")

# -------------------------------
# Load ML Model
# -------------------------------
@st.cache_resource
def load_model():
    return train_ids_model()

model = load_model()

# -------------------------------
# DB Connection
# -------------------------------
def get_db_connection():
    return oracledb.connect(
        user="scott",
        password="tiger",
        dsn="localhost:1521/XEPDB1"
    )

# -------------------------------
# Heatmap Function (FIXED)
# -------------------------------
def generate_heatmap(df):
    zones = []

    for _, row in df.iterrows():
        sql = str(row['SQL_TEXT']).upper()

        if 'SENSITIVE_SALARIES' in sql:
            zones.append('🔥 Honey Table')
        elif 'USER_TABLES' in sql or 'DBA_' in sql:
            zones.append('⚠️ Metadata')
        else:
            zones.append('✅ Normal')

    heat_df = pd.DataFrame(zones, columns=['Zone'])

    fig = px.histogram(
        heat_df,
        x='Zone',
        color='Zone',
        category_orders={
            "Zone": ["✅ Normal", "⚠️ Metadata", "🔥 Honey Table"]
        },
        title="🔥 Database Activity Distribution"
    )

    return fig

# -------------------------------
# Sidebar
# -------------------------------
st.sidebar.header("System Status")
st.sidebar.info("Monitoring: Oracle XE (Docker)")
st.sidebar.write("Target User: `SCOTT`")
st.sidebar.write("Honey Table: `SENSITIVE_SALARIES`")

# -------------------------------
# UI Containers
# -------------------------------
metrics_area = st.empty()
log_area = st.empty()
heatmap_area = st.empty()

# -------------------------------
# MAIN EXECUTION
# -------------------------------
try:
    conn = get_db_connection()

    query = """
   SELECT 
    TIMESTAMP,
    USERNAME,
    SQL_TEXT,
    RETURNCODE
FROM DBA_AUDIT_TRAIL
WHERE USERNAME = 'SCOTT'
AND SQL_TEXT NOT LIKE '%DBA_AUDIT_TRAIL%'
AND TIMESTAMP > SYSDATE - (10/1440)
ORDER BY TIMESTAMP DESC
FETCH FIRST 50 ROWS ONLY
    """

    df = pd.read_sql(query, conn)
    conn.close()

    if not df.empty:
        predictions = []
        risk_scores = []

        for _, row in df.iterrows():
            sql = str(row['SQL_TEXT']).upper()
            features = extract_features(row['SQL_TEXT'], row['RETURNCODE'])

            pred = model.predict([features])[0]
            prob = model.predict_proba([features])[0][1] * 100

            if 'SENSITIVE_SALARIES' in sql:
                label = "🚨 INTRUSION"
            elif 'USER_TABLES' in sql or 'DBA_' in sql:
                label = "⚠️ RECON"
            else:
                label = "✅ SAFE"

            predictions.append(label)
            risk_scores.append(f"{prob:.0f}%")

        df['Detection'] = predictions
        df['Threat_Probability'] = risk_scores

        # -------------------------------
        # Metrics
        # -------------------------------
        with metrics_area.container():
            c1, c2, c3 = st.columns(3)

            if "🚨" in predictions[0]:
                c1.metric("Threat Level", "CRITICAL", delta="INTRUSION", delta_color="inverse")
                st.toast("🚨 ALERT: Honey Table Accessed!", icon="🔥")

            elif "⚠️" in predictions[0]:
                c1.metric("Threat Level", "SUSPICIOUS", delta="RECON ACTIVITY")

            else:
                c1.metric("Threat Level", "SECURE", delta="NORMAL")

        # -------------------------------
        # Logs Table
        # -------------------------------
        # st.subheader("📜 Audit Logs")
        log_area.dataframe(df, use_container_width=True)

        # -------------------------------
        # Heatmap
        # -------------------------------
        with heatmap_area.container():
            st.subheader("🔥 Threat Heatmap")
            st.plotly_chart(generate_heatmap(df), use_container_width=True)

    else:
        st.info("No recent activity detected.")

except Exception as e:
    st.error(f"Error: {e}")

# -------------------------------
# Manual Refresh Button
# -------------------------------
if st.button("🔄 Refresh Data"):
    st.rerun()