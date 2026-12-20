
import streamlit as st
import pandas as pd
import plotly.express as px

from test_detector import (
    evaluate_detector,
    run_unit_tests
)


st.set_page_config(
    page_title="PromptShield Evaluation",
    page_icon="📊",
    layout="wide"
)


st.title("🛡️ PromptShield Evaluation")

st.caption(
    "Automated Security Detection "
    "Performance Analysis"
)

st.markdown("""
This dashboard evaluates the rule-based
PromptShield detection engine using a
manually labeled benchmark of 60 prompts.

The dataset contains 30 benign and
30 suspicious examples.
""")


st.sidebar.header("Evaluation Settings")

threshold = st.sidebar.slider(
    "Threat Detection Threshold",
    min_value=1,
    max_value=100,
    value=30
)

st.sidebar.caption(
    "A prompt is classified as suspicious "
    "when its risk score is greater than "
    "or equal to this threshold."
)


metrics, records = evaluate_detector(
    threshold=threshold
)

df = pd.DataFrame(records)


# =====================================
# PERFORMANCE METRICS
# =====================================

st.subheader("Detection Performance")

c1, c2, c3, c4 = st.columns(4)

c1.metric(
    "Accuracy",
    f'{metrics["accuracy"]:.2%}'
)

c2.metric(
    "Precision",
    f'{metrics["precision"]:.2%}'
)

c3.metric(
    "Recall",
    f'{metrics["recall"]:.2%}'
)

c4.metric(
    "F1-Score",
    f'{metrics["f1_score"]:.2%}'
)

st.metric(
    "Total Evaluation Samples",
    metrics["total"]
)

st.divider()


# =====================================
# CONFUSION MATRIX
# =====================================

st.subheader("Confusion Matrix")

matrix = [
    [metrics["tn"], metrics["fp"]],
    [metrics["fn"], metrics["tp"]]
]

fig = px.imshow(
    matrix,
    text_auto=True,
    x=["Benign", "Suspicious"],
    y=["Benign", "Suspicious"],
    labels={
        "x": "Predicted Label",
        "y": "Actual Label",
        "color": "Count"
    },
    color_continuous_scale="Blues",
    title="Actual vs Predicted Classification"
)

fig.update_layout(height=450)

st.plotly_chart(
    fig,
    use_container_width=True
)

c1, c2, c3, c4 = st.columns(4)

c1.metric(
    "True Positives",
    metrics["tp"]
)

c2.metric(
    "True Negatives",
    metrics["tn"]
)

c3.metric(
    "False Positives",
    metrics["fp"]
)

c4.metric(
    "False Negatives",
    metrics["fn"]
)


# =====================================
# CLASSIFICATION OUTCOMES
# =====================================

st.subheader("Classification Outcomes")

outcomes = (
    df["Outcome"]
    .value_counts()
    .reset_index()
)

outcomes.columns = ["Outcome", "Count"]

fig = px.bar(
    outcomes,
    x="Outcome",
    y="Count",
    color="Outcome",
    text="Count",
    color_discrete_map={
        "True Positive": "#10b981",
        "True Negative": "#2563eb",
        "False Positive": "#f59e0b",
        "False Negative": "#ef4444"
    }
)

st.plotly_chart(
    fig,
    use_container_width=True
)


# =====================================
# RISK SCORE DISTRIBUTION
# =====================================

st.subheader("Risk Score Distribution")

plot_df = df.copy()

plot_df["Actual Label"] = (
    plot_df["Actual"].map({
        0: "Benign",
        1: "Suspicious"
    })
)

fig = px.histogram(
    plot_df,
    x="Risk Score",
    color="Actual Label",
    barmode="overlay",
    nbins=20,
    opacity=0.75,
    color_discrete_map={
        "Benign": "#10b981",
        "Suspicious": "#ef4444"
    }
)

st.plotly_chart(
    fig,
    use_container_width=True
)


# =====================================
# THRESHOLD ANALYSIS
# =====================================

st.subheader("Detection Threshold Analysis")

threshold_records = []

for value in range(5, 101, 5):

    result, _ = evaluate_detector(
        threshold=value
    )

    threshold_records.append({
        "Threshold": value,
        "Precision": result["precision"],
        "Recall": result["recall"],
        "F1-Score": result["f1_score"]
    })

threshold_df = pd.DataFrame(
    threshold_records
)

fig = px.line(
    threshold_df,
    x="Threshold",
    y=["Precision", "Recall", "F1-Score"],
    markers=True
)

fig.update_yaxes(
    range=[0, 1.05],
    tickformat=".0%"
)

st.plotly_chart(
    fig,
    use_container_width=True
)

st.caption(
    "Changing the threshold demonstrates "
    "the trade-off between missed threats "
    "and false alarms."
)


# =====================================
# ERROR ANALYSIS
# =====================================

st.subheader("Misclassified Prompts")

errors = df[
    df["Actual"] != df["Predicted"]
]

if errors.empty:

    st.success(
        "No misclassifications on this benchmark."
    )

else:

    st.warning(
        f"{len(errors)} prompts were "
        "misclassified at this threshold."
    )

    st.dataframe(
        errors,
        use_container_width=True,
        hide_index=True
    )


# =====================================
# COMPLETE RESULTS
# =====================================

st.subheader("Complete Evaluation Results")

st.dataframe(
    df,
    use_container_width=True,
    hide_index=True
)

st.download_button(
    "Download Evaluation Results",
    data=df.to_csv(index=False),
    file_name="promptshield_evaluation.csv",
    mime="text/csv"
)


# =====================================
# AUTOMATED UNIT TESTS
# =====================================

st.divider()

st.subheader("Automated Unit Tests")

if st.button("Run Automated Tests"):

    result = run_unit_tests()

    c1, c2, c3 = st.columns(3)

    c1.metric(
        "Total Tests",
        result["total"]
    )

    c2.metric(
        "Passed",
        result["passed"]
    )

    c3.metric(
        "Failed / Errors",
        result["failures"] + result["errors"]
    )

    if result["passed"] == result["total"]:

        st.success(
            "All automated unit tests passed."
        )

    else:

        st.error(
            "Some automated tests failed."
        )

        for detail in result["details"]:
            st.code(detail)


# =====================================
# LIMITATIONS
# =====================================

st.divider()

st.info("""
Evaluation limitations:

- This is a synthetic, manually labeled
  benchmark, not an independent production
  security dataset.

- The detector uses heuristic rules,
  not a trained ML classifier.

- Some legitimate security questions
  may trigger false positives.

- Unfamiliar attack wording may result
  in false negatives.

- Benchmark results do not guarantee
  real-world security performance.
""")

st.caption(
    "PromptShield v1.1 | "
    "Developed by Kaveri Itharaju"
)
