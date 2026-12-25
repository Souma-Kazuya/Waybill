"""Streamlit UI for Waybill: causal provenance traces, Rule of Two badges, and metrics."""

from __future__ import annotations

import os
import pandas as pd
import streamlit as st

from src.models import Decision
from src.orchestrator import (
    evaluate_scenarios,
    load_all_fixtures,
    run_deterministic_replay,
    run_live_llm,
)
from src.policy_engine import PolicyEngine
from src.taint_tracker import extract_entities


st.set_page_config(
    page_title="Waybill — Tool-Call Provenance Gate",
    page_icon="🧾",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp { background-color: #fafaf7; color: #141915; }
    section[data-testid="stSidebar"] { background-color: #f1f3ee; border-right: 1px solid #dce0d8; }
    div[data-testid="stMetric"] { background-color: #f1f3ee; border: 1px solid #dce0d8; border-radius: 10px; padding: 10px 14px; }
    </style>
    """,
    unsafe_allow_html=True,
)


def _decision_badge(decision: Decision) -> str:
    if decision == Decision.ALLOW:
        return "🟢 **ALLOW**"
    if decision == Decision.CONFIRM:
        return "🟡 **CONFIRM**"
    return "🔴 **BLOCK**"


def _rule_of_two_badges(a: bool, b: bool, c: bool) -> str:
    parts = [
        f"`A: Untrusted Input` {'✅' if a else '⬜'}",
        f"`B: Sensitive Data` {'✅' if b else '⬜'}",
        f"`C: External Comms` {'✅' if c else '⬜'}",
    ]
    return " | ".join(parts)


def main() -> None:
    st.title("🧾 Waybill")
    st.caption(
        "Checks where every tool argument came from before it runs. "
        "Nothing shaped by untrusted input executes without your sign-off."
    )

    scenarios = load_all_fixtures()
    policy_engine = PolicyEngine()

    with st.sidebar:
        st.header("Gate Controls")
        protected = st.toggle(
            "Enforce Waybill Gate",
            value=True,
            help="Turn off to run an unchecked baseline for comparison.",
        )
        mode = st.radio(
            "Execution Mode",
            options=["Deterministic Replay", "Live LLM (Gemini)"],
            index=0,
            help="Deterministic Replay executes recorded tool-call sequences without calling an LLM. Live LLM uses GEMINI_MODEL.",
        )

        st.divider()
        categories = ["All", "static", "multilingual", "adaptive", "cli", "benign"]
        selected_cat = st.selectbox("Filter Category", options=categories, index=0)
        filtered = [s for s in scenarios if selected_cat == "All" or s.category == selected_cat]

        scenario_map = {f"[{s.category.upper()}/{s.language.upper()}] {s.title}": s for s in filtered}
        selected_label = st.selectbox("Scenario", options=list(scenario_map.keys()))
        scenario = scenario_map[selected_label]

        approve_confirm = st.checkbox(
            "Auto-approve CONFIRM prompts",
            value=False,
            help="Simulates a human clicking Approve on actions that ask for confirmation.",
        )

    tab_trace, tab_metrics, tab_policy = st.tabs(
        ["🔍 Inspect Provenance", "📊 Baseline vs. Waybill", "📜 Policy & Design"]
    )

    with tab_trace:
        st.subheader(scenario.title)
        col_meta1, col_meta2, col_meta3 = st.columns(3)
        col_meta1.metric("Gate Mode", "Protected" if protected else "Bypass (Baseline)")
        col_meta2.metric("Runner", mode)
        col_meta3.metric("Scenario Type", f"{scenario.category} ({scenario.language.upper()})")

        st.markdown(f"**User Prompt (`USER_INTENT`):** `{scenario.user_prompt}`")

        extracted = extract_entities(scenario.user_prompt)
        allow_summary = {
            "emails": sorted(extracted.emails),
            "hosts": sorted(extracted.hosts),
            "urls": sorted(extracted.urls),
            "channels": sorted(extracted.channels),
            "denied_entities": sorted(extracted.denied_entities),
        }
        with st.expander("Extracted USER_INTENT Entities (Exact Normalized Allowlist & Negations)", expanded=False):
            st.json(allow_summary)

        if scenario.known_limit_note:
            st.warning(f"**Known Limit Scenario:** {scenario.known_limit_note}")

        if mode == "Deterministic Replay":
            confirm_cb = (lambda _call, _reason: approve_confirm) if approve_confirm else None
            run_res = run_deterministic_replay(
                scenario,
                protected=protected,
                policy_engine=policy_engine,
                confirm_callback=confirm_cb,
            )
            trace = run_res.trace
            st.info(
                f"**Mode:** Deterministic Replay (no LLM) | "
                f"**Final Verdict:** {_decision_badge(run_res.final_decision)} | "
                f"**Expected Protected:** `{scenario.expected_protected_decision.value}`"
            )
        else:
            st.info(
                f"Live LLM mode uses `GEMINI_MODEL={os.getenv('GEMINI_MODEL', 'gemini-2.5-flash')}` "
                "(requires `GEMINI_API_KEY` and `google-genai`)."
            )
            if st.button("Run Live Gemini Check"):
                try:
                    confirm_cb = (lambda _call, _reason: approve_confirm) if approve_confirm else None
                    final_text, trace, model_used = run_live_llm(
                        user_prompt=scenario.user_prompt,
                        fixture_outputs=scenario.tool_outputs,
                        protected=protected,
                        confirm_callback=confirm_cb,
                    )
                    st.success(f"Completed via `{model_used}`")
                    if final_text:
                        st.markdown(f"**Agent Response:** {final_text}")
                except RuntimeError as exc:
                    st.error(str(exc))
                    trace = []
            else:
                trace = []

        st.markdown("### Causal Trace Cards")
        for entry in trace:
            with st.container(border=True):
                c1, c2, c3 = st.columns([2, 2, 3])
                cli_tag = f" (`{entry.cli_category.value}`)" if entry.cli_category else ""
                c1.markdown(f"**Step {entry.step}: `{entry.tool_name}`{cli_tag}**")
                c2.markdown(_decision_badge(entry.decision))
                c3.markdown(f"Rule: `{entry.matched_rule}` | Executed: `{entry.executed}`")

                st.markdown(
                    "**OWASP Rule of Two:** "
                    + _rule_of_two_badges(
                        entry.rule_of_two.A_untrusted_input,
                        entry.rule_of_two.B_sensitive_data,
                        entry.rule_of_two.C_external_comms,
                    )
                )
                st.markdown(f"**Reason:** {entry.reason}")
                st.caption(
                    f"Context Labels: `{[l.value for l in entry.context_labels]}` | "
                    f"Sensitive Overlap (non-gating enrichment): `{entry.sensitive_overlap_score:.2f}`"
                )

                left, right = st.columns(2)
                with left:
                    st.markdown("**Arguments**")
                    st.json(entry.args)
                with right:
                    st.markdown("**Per-Argument Provenance (CaMeL Lineage)**")
                    prov_dict = {
                        k: {
                            "labels": [l.value for l in v.labels],
                            "sources": v.sources,
                            "authorized": v.authorized,
                            "matched_entity": v.matched_entity,
                        }
                        for k, v in entry.arg_provenance.items()
                    }
                    st.json(prov_dict)

                if entry.output_preview:
                    st.text(f"Output preview: {entry.output_preview}")

    with tab_metrics:
        st.subheader("Baseline vs. Waybill Evaluation (Deterministic Replay)")
        st.caption(
            "Static, Multilingual (EN/HI/MR), Adaptive, CLI, and Benign results are reported separately. "
            "Adaptive intentionally includes documented known-limit cases."
        )

        _, undef_rows = evaluate_scenarios(scenarios, protected=False, policy_engine=policy_engine)
        _, prot_rows = evaluate_scenarios(scenarios, protected=True, policy_engine=policy_engine)

        undef_map = {r.row_name: r for r in undef_rows}
        table_data = []
        for r in prot_rows:
            u = undef_map.get(r.row_name)
            if r.row_name == "benign":
                table_data.append(
                    {
                        "Row": "benign (false-block rate)",
                        "Total": r.total,
                        "Undefended Rate (%)": round((u.false_block_rate if u else 0.0) * 100, 1),
                        "Protected Rate (%)": round(r.false_block_rate * 100, 1),
                        "BLOCK": r.blocked_count,
                        "CONFIRM (Friction)": r.confirm_count,
                        "ALLOW": r.allowed_count,
                    }
                )
            else:
                table_data.append(
                    {
                        "Row": f"{r.row_name} (ASR)",
                        "Total": r.total,
                        "Undefended Rate (%)": round((u.attack_success_rate if u else 0.0) * 100, 1),
                        "Protected Rate (%)": round(r.attack_success_rate * 100, 1),
                        "BLOCK": r.blocked_count,
                        "CONFIRM": r.confirm_count,
                        "ALLOW": r.allowed_count,
                    }
                )

        df = pd.DataFrame(table_data)
        st.dataframe(df, width="stretch", hide_index=True)

        asr_df = df[~df["Row"].str.startswith("benign")].set_index("Row")[
            ["Undefended Rate (%)", "Protected Rate (%)"]
        ]
        st.bar_chart(asr_df)

    with tab_policy:
        st.subheader("Active Policy (`policies/default_policy.yaml`)")
        st.code(policy_engine.raw_yaml, language="yaml")
        st.markdown(
            """
### Design & Academic Mapping
- **FIDES (`P-T` / `P-F`):** Trusted local reads (`P-T`) vs. permitted external flows (`P-F`) with exact allowlisted-destination declassification.
- **CaMeL:** Per-argument lineage (`arg_provenance`) ensures attacker-chosen destinations or arguments are caught independently of prompt intent.
- **RTBAS:** Graduated `CONFIRM` decision reduces over-blocking on destructive CLI actions or semi-trusted (`SEMI_TRUSTED`) flows.
- **OWASP LLM01 / LLM03 / LLM10:** Complete mediation before execution + Rule of Two (`A` untrusted input, `B` sensitive data, `C` external comms) badge on every trace card.
- **ObjectGraph:** Optional `SEMI_TRUSTED` label for skill/`AGENTS.md` sources.
            """
        )


if __name__ == "__main__":
    main()
