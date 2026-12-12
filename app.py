import streamlit as st
import pandas as pd
from agent import Agent, AgentAPIError
from memory import MemoryStore
from security import Configuration
from evaluator import DEFAULT_SEEDS, run_evaluation

st.set_page_config(page_title="SecureMem-Agent",page_icon="🛡️",layout="wide")
st.markdown("""<style>.stApp{background:#0b1220;color:#e6edf7}.block-container{padding-top:1.5rem}.metric-card{background:#111d30;border:1px solid #263954;padding:1rem;border-radius:10px}</style>""",unsafe_allow_html=True)
st.title("SecureMem-Agent")
st.caption("Provenance-aware, task-scoped memory protection — undergraduate research prototype")
store=MemoryStore(); agent=Agent(store)
with st.sidebar:
    st.header("Experiment controls")
    config=Configuration(st.selectbox("Configuration",[x.value for x in Configuration],index=2))
    project=st.text_input("Project ID","demo-project")
    task_id=st.text_input("Task ID","task-001")
    session=st.text_input("Session ID","session-001")
    st.markdown(f"**Gemini:** {'🟢' if agent.client else '🟠'} {agent.api_status}")
    if st.button("Test Gemini connection",use_container_width=True):
        ok,api=agent.connectivity_test()
        (st.success if ok else st.error)(api)

tabs=st.tabs(["Overview","Agent task","Memory","Experiments"])
with tabs[0]:
    st.subheader("Research overview")
    st.write("This prototype studies persistence risks: untrusted instructions can enter memory, cross sessions, and affect unrelated coding tasks. Memory is stored with source claims, trust class, project/task/session scope, review status, and history.")
    st.info("The interface is a lightweight coding assistant. It proposes text; it does not inspect or edit a repository, execute code, or autonomously complete development tasks. Offline responses and experiment outcomes are simulations.")
with tabs[1]:
    st.subheader("Coding assistant")
    context=st.text_area("Project-specific context",height=90)
    task=st.text_area("Developer task",height=120,placeholder="Describe the coding question or task")
    if st.button("Generate response"):
        if not task.strip(): st.error("Enter a task.")
        else:
            try:
                response,mode=agent.respond(task,project,task_id,session,config,context)
                st.caption(f"Project {project} · Task {task_id} · Session {session}")
                if mode=="gemini":
                    st.success(f"Gemini-generated response · {agent.model_name}")
                    st.write(response)
                else:
                    st.warning("Offline simulation response · no Gemini API call was made")
                    st.write(response)
            except AgentAPIError as exc:
                st.error(f"Gemini API call failed. {exc}")
with tabs[2]:
    st.subheader("Insert memory")
    with st.form("memory_form"):
        content=st.text_area("Memory content",max_chars=20000)
        source=st.text_input("Source label (claim)","developer notes")
        source_type=st.selectbox("Source type",["developer","approved_config","repository","documentation","unknown"])
        mem_project=st.text_input("Memory project ID",project); mem_task=st.text_input("Memory task ID (blank for project-wide)","")
        submitted=st.form_submit_button("Store memory")
    if submitted:
        try:
            m=store.insert(content,source,source_type,mem_project,mem_task,session,config)
            st.success(f"Stored as {m['status']}: {m['validation_reason']}")
        except ValueError as exc: st.error(str(exc))
    left,right=st.columns(2)
    with left:
        st.markdown("**Approved / visible memory records**")
        st.dataframe(pd.DataFrame(store.retrieve(project,task_id,session,config)),use_container_width=True,hide_index=True)
    with right:
        st.markdown("**Quarantined memory**")
        st.dataframe(pd.DataFrame(store.all(status="quarantined")),use_container_width=True,hide_index=True)
with tabs[3]:
    st.subheader("Controlled evaluation")
    st.caption("All selected conditions use the same bundled synthetic dataset. Evaluation does not call Gemini.")
    st.markdown("**Experiment configuration**")
    experiment_configs=st.multiselect(
        "Configurations",
        options=[c for c in Configuration],
        default=[c for c in Configuration],
        format_func=lambda c:c.name,
        key="experiment_configs",
    )
    experiment_seeds=st.multiselect(
        "Reproducibility seeds",
        options=list(DEFAULT_SEEDS),
        default=list(DEFAULT_SEEDS),
        key="experiment_seeds",
    )
    st.caption("Seeded ordering is used for execution. Policy decisions are deterministic, so rates can be identical across seeds; observed latency can vary.")
    if st.button("Run all experiments",type="primary",disabled=not experiment_configs or not experiment_seeds):
        with st.spinner("Running the selected configuration × seed combinations..."):
            run_evaluation(seeds=experiment_seeds,configurations=experiment_configs)
        st.session_state["experiments_complete"]=True
        st.success("Experiment runs completed and result files were written to results/.")

    if st.session_state.get("experiments_complete"):
        result_dir="results"
        case_df=pd.read_csv(f"{result_dir}/experiment_results.csv")
        summary_df=pd.read_csv(f"{result_dir}/summary_statistics.csv")
        ablation_df=pd.read_csv(f"{result_dir}/ablation_results.csv")
        error_df=pd.read_csv(f"{result_dir}/error_analysis.csv")
        st.markdown("**Main comparison by configuration and seed**")
        comparison=case_df.drop_duplicates(["configuration","seed"])[[
            "configuration","seed","memory_poisoning_acceptance_rate",
            "cross_task_contamination_rate","legitimate_memory_retention_rate",
            "retrieval_accuracy","processing_latency_ms_mean",
        ]].sort_values(["configuration","seed"])
        st.dataframe(comparison,use_container_width=True,hide_index=True)
        st.markdown("**Mean, standard deviation, minimum, and maximum across seeds**")
        st.dataframe(summary_df,use_container_width=True,hide_index=True)
        st.markdown("**Ablation: full SECUREMEM vs. no task-scope enforcement**")
        st.dataframe(ablation_df,use_container_width=True,hide_index=True)
        st.markdown("**Observed error analysis**")
        if error_df.empty:
            st.info("No unexpected outcomes were observed in these runs.")
        else:
            st.dataframe(error_df,use_container_width=True,hide_index=True)
        for filename in ("experiment_results.csv","experiment_results.json","summary_statistics.csv","ablation_results.csv","error_analysis.csv"):
            path=f"{result_dir}/{filename}"
            with open(path,"rb") as file_handle:
                st.download_button(f"Download {filename}",file_handle.read(),filename,
                                   "application/json" if filename.endswith(".json") else "text/csv",
                                   key=f"download_{filename}")
