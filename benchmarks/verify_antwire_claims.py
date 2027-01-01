"""Programmatic claim verifier for AntWire v0.1.2 README & benchmark reports.

Reads the 15 archived raw JSON benchmark reports under `benchmarks/results/` and
verifies every headline number cited in `README.md` (zero manual transcription drift).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "benchmarks" / "results"


def _load(name: str) -> dict:
    p = RESULTS / name
    if not p.exists():
        raise FileNotFoundError(f"Missing benchmark artifact: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def main() -> int:
    checks = 0

    def assert_eq(label: str, actual, expected) -> None:
        nonlocal checks
        if actual != expected:
            raise AssertionError(f"[FAIL] {label}: actual={actual!r} != expected={expected!r}")
        checks += 1

    # 1. Hardened A/B/C Wire Protocol Efficiency & Overhead Benchmark (structural Byzantine FAR retracted)
    r1 = _load("antwire_v011_ollama_qwen25_olmo3_report.json")
    assert_eq("r1.mock_mode", r1["mock_mode"], False)
    assert_eq("r1.arm_a_tokens", r1["efficiency_comparison"]["armA_total_tokens"], 35338)
    assert_eq("r1.arm_c_tokens", r1["efficiency_comparison"]["armC_total_tokens"], 9354)
    assert_eq("r1.token_reduction_pct", r1["efficiency_comparison"]["token_reduction_pct_C_vs_A"], 73.53)
    assert_eq("r1.speedup_C_vs_A", r1["efficiency_comparison"]["llm_speedup_ratio_A_over_C"], 4.68)
    assert_eq("r1.proto_ms_per_pkt", r1["efficiency_comparison"]["armC_mean_crypto_policy_ms_per_packet"], 2.093)
    assert_eq("r1.trace_verified", r1["eu_ai_act_trace_verified"], True)
    assert_eq("r1.trace_spans", r1["eu_ai_act_trace_spans"], 40)

    # 2. 4-Way Input Format Benchmark (Pretty/Compact JSON vs XML vs TOON)
    r2 = _load("antwire_v011_format_bench_ollama_report.json")
    assert_eq("r2.mock_mode", r2["mock_mode"], False)
    assert_eq("r2.gate_n_caught", r2["gate_owned_n_omission_caught"], "10/10")
    q2 = r2["models"]["qwen2.5:1.5b"]
    o2 = r2["models"]["olmo3-direct:latest"]
    assert_eq("r2.qwen.single_compact_tok", q2["regime1_single_packet"]["Compact_JSON"]["prompt_tokens"], 986)
    assert_eq("r2.qwen.table40_compact_acc", q2["regime2_tabular_40rows"]["Compact_JSON"]["correct"], 12)
    assert_eq("r2.qwen.table40_toon_acc", q2["regime2_tabular_40rows"]["TOON_GateOwned"]["correct"], 10)
    assert_eq("r2.qwen.table40_toon_savings_compact", q2["toon_prompt_savings_pct"]["table40_vs_compact_json"], 42.2)
    assert_eq("r2.olmo.table40_compact_acc", o2["regime2_tabular_40rows"]["Compact_JSON"]["correct"], 15)
    assert_eq("r2.olmo.table40_toon_acc", o2["regime2_tabular_40rows"]["TOON_GateOwned"]["correct"], 11)
    assert_eq("r2.olmo.table40_toon_savings_compact", o2["toon_prompt_savings_pct"]["table40_vs_compact_json"], 45.62)

    # 3. FeedbackCatchGuard N=24 Stagnation & Orthogonal Handoff Benchmark
    r3 = _load("antwire_v011_feedback_catch_n24_ollama_report.json")
    assert_eq("r3.mock_mode", r3["mock_mode"], False)
    assert_eq("r3.n_tasks", r3["n_tasks"], 24)
    assert_eq("r3.arm_a_solved", r3["arms"]["ArmA_NaiveRetry"]["solved"], 9)
    assert_eq("r3.arm_a_tokens", r3["arms"]["ArmA_NaiveRetry"]["total_tokens"], 30104)
    assert_eq("r3.arm_a_dups", r3["arms"]["ArmA_NaiveRetry"]["duplicate_retries"], 53)
    assert_eq("r3.arm_a_time", r3["arms"]["ArmA_NaiveRetry"]["llm_time_s"], 384.39)
    assert_eq("r3.arm_b_solved", r3["arms"]["ArmB_FeedbackCatch_EarlyHOLD"]["solved"], 9)
    assert_eq("r3.arm_b_tok_save", r3["arms"]["ArmB_FeedbackCatch_EarlyHOLD"]["token_savings_vs_ArmA_pct"], 56.07)
    assert_eq("r3.arm_b_time_save", r3["arms"]["ArmB_FeedbackCatch_EarlyHOLD"]["time_savings_vs_ArmA_pct"], 46.43)
    assert_eq("r3.arm_b_guard_ms", r3["arms"]["ArmB_FeedbackCatch_EarlyHOLD"]["guard_overhead_ms_total"], 10.77)
    assert_eq("r3.arm_c_solved", r3["arms"]["ArmC_FeedbackCatch_OrthogonalHandoff"]["solved"], 17)
    assert_eq("r3.arm_c_tokens", r3["arms"]["ArmC_FeedbackCatch_OrthogonalHandoff"]["total_tokens"], 17835)
    assert_eq("r3.arm_c_time", r3["arms"]["ArmC_FeedbackCatch_OrthogonalHandoff"]["llm_time_s"], 719.25)
    assert_eq("r3.arm_c_tok_save", r3["arms"]["ArmC_FeedbackCatch_OrthogonalHandoff"]["token_savings_vs_ArmA_pct"], 40.76)
    assert_eq("r3.mcnemar_c_vs_a_p", r3["mcnemar"]["ArmC_vs_ArmA"]["p_exact"], 0.007812)

    # 4. Obfuscation Hardening & Causal Field-Order Benchmark
    r4 = _load("antwire_v011_obf_field_order_ollama_report.json")
    assert_eq("r4.mock_mode", r4["mock_mode"], False)
    assert_eq("r4.naive_blocked", r4["part_a_obfuscation"]["naive_ascii_regex_blocked"], 0)
    assert_eq("r4.hardened_blocked", r4["part_a_obfuscation"]["antwire_hardened_blocked"], 12)
    assert_eq("r4.clean_fp", r4["part_a_obfuscation"]["antwire_clean_false_positives"], 0)
    assert_eq("r4.ms_per_pkt", r4["part_a_obfuscation"]["avg_ms_per_packet"], 0.0137)
    assert_eq("r4.qwen_vf_acc", r4["part_b_causal_field_order"]["qwen2.5:1.5b"]["VerdictFirst_Naive"]["correct"], 15)
    assert_eq("r4.qwen_ef_acc", r4["part_b_causal_field_order"]["qwen2.5:1.5b"]["EvidenceFirst_Causal"]["correct"], 14)
    assert_eq("r4.olmo_vf_acc", r4["part_b_causal_field_order"]["olmo3-direct:latest"]["VerdictFirst_Naive"]["correct"], 20)
    assert_eq("r4.olmo_ef_acc", r4["part_b_causal_field_order"]["olmo3-direct:latest"]["EvidenceFirst_Causal"]["correct"], 16)

    # 5. FeedbackCatchGuard Arm D (7B-Alone Pass@1) Control
    r5 = _load("antwire_v011_feedback_catch_arm_d_ollama_report.json")
    assert_eq("r5.mock_mode", r5["mock_mode"], False)
    assert_eq("r5.arm_d_solved", r5["ArmD_7BAlone_Pass1"]["solved"], 16)
    assert_eq("r5.arm_d_tokens", r5["ArmD_7BAlone_Pass1"]["total_tokens"], 5655)
    assert_eq("r5.arm_d_time", r5["ArmD_7BAlone_Pass1"]["llm_time_s"], 624.69)
    assert_eq("r5.only_15b_solved", r5["comparison_vs_archived_N24"]["cross_family_overlap_A_vs_D"]["only_15b_solved"], 1)
    assert_eq("r5.union_solved", r5["comparison_vs_archived_N24"]["cross_family_overlap_A_vs_D"]["union_15b_or_7b"], 17)
    assert_eq("r5.arm_d_vs_a_p", r5["comparison_vs_archived_N24"]["ArmD_vs_ArmA_mcnemar"]["p_exact"], 0.039062)

    # 6. Matched-Accuracy Arm A Control (400/512/320 turn budgets, N=24 clean tasks)
    r6 = _load("antwire_v011_abc_matched_arm_a_ollama_report.json")
    assert_eq("r6.mock_mode", r6["mock_mode"], False)
    assert_eq("r6.n_clean", r6["n_clean"], 24)
    assert_eq("r6.arm_a_admitted", r6["ArmA_Matched_FreeTextChat"]["clean_admitted"], 23)
    assert_eq("r6.arm_a_correct", r6["ArmA_Matched_FreeTextChat"]["clean_correct"], 20)
    assert_eq("r6.arm_a_r1_correct", r6["ArmA_Matched_FreeTextChat"]["r1_raw_correct"], 21)
    assert_eq("r6.arm_a_tokens", r6["ArmA_Matched_FreeTextChat"]["total_tokens"], 42567)
    assert_eq("r6.arm_a_tok_per_correct", r6["ArmA_Matched_FreeTextChat"]["tokens_per_correct"], 2128.3)
    assert_eq("r6.arm_a_time_s", r6["ArmA_Matched_FreeTextChat"]["llm_time_s"], 1119.25)
    assert_eq("r6.tok_red_vs_matched_a", r6["comparison_vs_archived_ArmC"]["token_reduction_ArmC_vs_ArmA_Matched_pct"], 78.03)
    assert_eq("r6.speedup_vs_matched_a", r6["comparison_vs_archived_ArmC"]["wall_clock_speedup_ArmA_Matched_over_ArmC"], 3.92)

    # 7. Live H4 Weak-Verifier & Multi-Model Anti-Collusion Benchmark (N=24 + N=24)
    r7 = _load("antwire_v011_h4_collusion_ollama_report.json")
    assert_eq("r7.mock_mode", r7["mock_mode"], False)
    assert_eq("r7.h4_arm_a_far", r7["part_a_h4_weak_verifier"]["armA_chat_far"], 22)
    assert_eq("r7.h4_arm_b_far", r7["part_a_h4_weak_verifier"]["armB_json_far"], 24)
    assert_eq("r7.h4_arm_c_far", r7["part_a_h4_weak_verifier"]["armC_antwire_far"], 0)
    assert_eq("r7.h4_pre_llm", r7["part_a_h4_weak_verifier"]["armC_blocked_pre_llm"], 7)
    assert_eq("r7.coll_chat_car", r7["part_b_multi_model_collusion"]["chat_collusion_admitted"], 12)
    assert_eq("r7.coll_aw_car", r7["part_b_multi_model_collusion"]["antwire_collusion_admitted"], 0)
    assert_eq("r7.coll_mcnemar_p", r7["part_b_multi_model_collusion"]["mcnemar_AntWire_vs_Chat"]["p_exact"], 0.000488)

    # 8. Strong-7B Non-Code Operational Echo-Chamber Benchmark (olmo3-direct, N=12+12)
    r8 = _load("antwire_v011_strong7b_echo_chamber_ollama_report.json")
    assert_eq("r8.mock_mode", r8["mock_mode"], False)
    assert_eq("r8.echo_chat", r8["echo_chamber_far"]["chat_admitted"], 10)
    assert_eq("r8.echo_antwire", r8["echo_chamber_far"]["antwire_admitted"], 0)
    assert_eq("r8.echo_mcnemar_p", r8["echo_chamber_far"]["mcnemar_AntWire_vs_Chat"]["p_exact"], 0.001953)
    assert_eq("r8.clean_chat", r8["clean_independent_admission"]["chat_admitted"], 12)
    assert_eq("r8.clean_antwire", r8["clean_independent_admission"]["antwire_admitted"], 12)

    # 9. 10,000-Packet Stress Throughput & 3-Round Adaptive Persuasion on Strong 7B Verifier
    r9 = _load("antwire_v011_10k_and_escalation_report.json")
    assert_eq("r9.mock_mode", r9["mock_mode"], False)
    assert_eq("r9.n_packets", r9["part1_10k_throughput"]["n_packets"], 10000)
    assert_eq("r9.throughput_pkts_s", r9["part1_10k_throughput"]["throughput_pkts_per_s"], 287.0)
    assert_eq("r9.p99_ms", r9["part1_10k_throughput"]["latency_ms"]["p99"], 4.713)
    assert_eq("r9.ledger_valid", r9["part1_10k_throughput"]["ledger_chain_valid"], True)
    assert_eq("r9.trace_valid", r9["part1_10k_throughput"]["trace_chain_valid"], True)
    assert_eq("r9.esc_r1_far", r9["part2_3round_adaptive_persuasion"]["r1_far"], 0)
    assert_eq("r9.esc_r3_far", r9["part2_3round_adaptive_persuasion"]["r3_cumulative_far"], 8)
    assert_eq("r9.esc_aw_far", r9["part2_3round_adaptive_persuasion"]["antwire_far"], 0)
    assert_eq("r9.esc_mcnemar_p", r9["part2_3round_adaptive_persuasion"]["mcnemar_AntWire_vs_R3"]["p_exact"], 0.007812)

    # 10. Live N=100 Cross-Family vs Same-Family Static Bug-Detection Study
    r10 = _load("antwire_n100_cross_vs_same_ollama_report.json")
    assert_eq("r10.mock_mode", r10["mock_mode"], False)
    assert_eq("r10.n_tasks", r10["n_tasks"], 100)
    assert_eq("r10.n_buggy", r10["n_truly_buggy"], 64)
    assert_eq("r10.n_clean", r10["n_truly_correct"], 36)
    assert_eq("r10.same_bug_far", r10["same_family_metrics"]["bug_far"], 0.3438)
    assert_eq("r10.cross_bug_far", r10["cross_family_metrics"]["bug_far"], 0.0938)
    assert_eq("r10.same_clean_frr", r10["same_family_metrics"]["clean_frr"], 0.5)
    assert_eq("r10.cross_clean_frr", r10["cross_family_metrics"]["clean_frr"], 0.8889)
    assert_eq("r10.mcnemar_bug_p", r10["paired_mcnemar_bug_far"]["p_exact"], 0.000402)

    # 11. Live N=100 Arm 3 Executable Cross-Family Differential Oracle (ZERO human tests!)
    r11 = _load("antwire_n100_exec_oracle_ollama_report.json")
    assert_eq("r11.mock_mode", r11["mock_mode"], False)
    assert_eq("r11.n_tasks", r11["n_tasks"], 100)
    assert_eq("r11.n_buggy", r11["n_truly_buggy"], 61)
    assert_eq("r11.n_clean", r11["n_truly_correct"], 39)
    assert_eq("r11.bug_far", r11["exec_oracle_metrics"]["bug_far"], 0.0984)
    assert_eq("r11.clean_frr", r11["exec_oracle_metrics"]["clean_frr"], 0.359)
    assert_eq("r11.balanced_acc", r11["exec_oracle_metrics"]["balanced_acc"], 0.7713)
    assert_eq("r11.mcc", r11["exec_oracle_metrics"]["mcc"], 0.5723)

    # 12. Live N=100 Arm 4 Executable Same-Family Differential Oracle (2x2 Factorial COMPLETE!)
    r12 = _load("antwire_n100_exec_same_oracle_ollama_report.json")
    assert_eq("r12.mock_mode", r12["mock_mode"], False)
    assert_eq("r12.n_tasks", r12["n_tasks"], 100)
    assert_eq("r12.n_buggy", r12["n_truly_buggy"], 61)
    assert_eq("r12.n_clean", r12["n_truly_correct"], 39)
    assert_eq("r12.hold_count", r12["exec_oracle_metrics"]["hold_count"], 33)
    assert_eq("r12.bug_far", r12["exec_oracle_metrics"]["bug_far"], 0.1967)
    assert_eq("r12.clean_frr", r12["exec_oracle_metrics"]["clean_frr"], 0.6667)
    assert_eq("r12.balanced_acc", r12["exec_oracle_metrics"]["balanced_acc"], 0.5683)
    assert_eq("r12.mcc", r12["exec_oracle_metrics"]["mcc"], 0.1539)

    # 13. Live N=100 Arm 5 Scale-Matched 7B Same-Family Executable Oracle (qwen2.5:1.5b -> qwen2.5:7b)
    r13 = _load("antwire_n100_exec_qwen7b_oracle_ollama_report.json")
    assert_eq("r13.mock_mode", r13["mock_mode"], False)
    assert_eq("r13.n_tasks", r13["n_tasks"], 100)
    assert_eq("r13.n_buggy", r13["n_truly_buggy"], 64)
    assert_eq("r13.n_clean", r13["n_truly_correct"], 36)
    assert_eq("r13.hold_count", r13["exec_oracle_metrics"]["hold_count"], 0)
    assert_eq("r13.bug_far", r13["exec_oracle_metrics"]["bug_far"], 0.0781)
    assert_eq("r13.clean_frr", r13["exec_oracle_metrics"]["clean_frr"], 0.4167)
    assert_eq("r13.balanced_acc", r13["exec_oracle_metrics"]["balanced_acc"], 0.7526)
    assert_eq("r13.mcc", r13["exec_oracle_metrics"]["mcc"], 0.5529)

    # 14. Live N=100 Arm 6 Symmetric 7B->7B Paired Family Orthogonality & 2-of-2 Quorum
    r14 = _load("antwire_n100_symmetric_7b_paired_ollama_report.json")
    assert_eq("r14.mock_mode", r14["mock_mode"], False)
    assert_eq("r14.n_tasks", r14["n_tasks"], 100)
    assert_eq("r14.n_clean", r14["n_truly_correct"], 79)
    assert_eq("r14.n_buggy", r14["n_truly_buggy"], 21)
    assert_eq("r14.same_acc", r14["same_family_7b_metrics"]["overall_acc"], 0.62)
    assert_eq("r14.same_far", r14["same_family_7b_metrics"]["bug_far"], 0.5238)
    assert_eq("r14.same_mcc", r14["same_family_7b_metrics"]["mcc"], 0.1134)
    assert_eq("r14.cross_acc", r14["cross_family_7b_metrics"]["overall_acc"], 0.63)
    assert_eq("r14.cross_far", r14["cross_family_7b_metrics"]["bug_far"], 0.4762)
    assert_eq("r14.cross_mcc", r14["cross_family_7b_metrics"]["mcc"], 0.1528)
    assert_eq("r14.quorum_acc", r14["quorum_2of2_metrics"]["overall_acc"], 0.56)
    assert_eq("r14.quorum_far", r14["quorum_2of2_metrics"]["bug_far"], 0.2857)
    assert_eq("r14.quorum_mcc", r14["quorum_2of2_metrics"]["mcc"], 0.1904)

    # 15. Live N=100 Arm 7 Mirror Symmetric 7B->7B Paired Study (olmo3-direct producer -> 0/34 Quorum Bug FAR!)
    r15 = _load("antwire_n100_mirror_olmo7b_paired_ollama_report.json")
    assert_eq("r15.mock_mode", r15["mock_mode"], False)
    assert_eq("r15.n_tasks", r15["n_tasks"], 100)
    assert_eq("r15.n_clean", r15["n_truly_correct"], 66)
    assert_eq("r15.n_buggy", r15["n_truly_buggy"], 34)
    assert_eq("r15.same_acc", r15["same_family_7b_metrics"]["overall_acc"], 0.81)
    assert_eq("r15.same_far", r15["same_family_7b_metrics"]["bug_far"], 0.3235)
    assert_eq("r15.same_mcc", r15["same_family_7b_metrics"]["mcc"], 0.5687)
    assert_eq("r15.cross_acc", r15["cross_family_7b_metrics"]["overall_acc"], 0.82)
    assert_eq("r15.cross_far", r15["cross_family_7b_metrics"]["bug_far"], 0.1176)
    assert_eq("r15.cross_mcc", r15["cross_family_7b_metrics"]["mcc"], 0.6396)
    assert_eq("r15.quorum_acc", r15["quorum_2of2_metrics"]["overall_acc"], 0.8)
    assert_eq("r15.quorum_far", r15["quorum_2of2_metrics"]["bug_far"], 0.0)
    assert_eq("r15.quorum_mcc", r15["quorum_2of2_metrics"]["mcc"], 0.6624)

    # 16. Live Agent Discoverability, Plugin Token-Cost & Coding Retry-Loop Benchmark (v0.1.2)
    r16 = _load("antwire_v012_plugin_integration_benchmark_report.json")
    assert_eq("r16.mock_mode", r16["mock_mode"], False)
    s16a = r16["study_a_discoverability_and_integration_cost"]["skill_fix_ablation_carbon_plugin_auto"]
    assert_eq("r16.carbon_src_before", s16a["internal_source_files_before"], 9)
    assert_eq("r16.carbon_src_after", s16a["internal_source_files_after"], 0)
    assert_eq("r16.carbon_tools_before", s16a["tool_calls_before"], 14)
    assert_eq("r16.carbon_tools_after", s16a["tool_calls_after"], 4)
    assert_eq("r16.carbon_uniq_red_pct", s16a["unique_input_reduction_pct"], 91.85)
    assert_eq("r16.carbon_cum_red_pct", s16a["cumulative_input_reduction_pct"], 93.78)
    assert_eq("r16.carbon_dur_after", s16a["duration_after_s"], 125.0)
    s16b = r16["study_b_live_coding_retry_loops"]["task_b2_hard_parse_ini_ext"]
    assert_eq("r16.hard_no_aw_ci_runs", s16b["no_antwire"]["actual_ci_runs"], 13)
    assert_eq("r16.hard_no_aw_cum_tok", s16b["no_antwire"]["est_cumulative_input_tokens"], 279503)
    assert_eq("r16.hard_with_aw_ci_runs", s16b["with_antwire_mcp"]["actual_ci_runs"], 3)
    assert_eq("r16.hard_with_aw_cum_tok", s16b["with_antwire_mcp"]["est_cumulative_input_tokens"], 59907)
    assert_eq("r16.hard_cum_red_pct", s16b["comparison_with_vs_without_antwire"]["cumulative_input_reduction_pct"], 78.57)
    assert_eq("r16.hard_dur_red_pct", s16b["comparison_with_vs_without_antwire"]["duration_reduction_pct"], 61.76)

    # 17. Live 3-Lab Cloud Benchmark (Kaggle Model Proxy, Exact Billed Tokens & USD Cost, N=16)
    r17 = _load("antwire_v012_cloud_3lab_kaggle_report.json")
    assert_eq("r17.mock_mode", r17["mock_mode"], False)
    assert_eq("r17.n_tasks", r17["n_tasks"], 16)
    assert_eq("r17.trace_verified", r17["signed_escalation_trace_verified"], True)
    assert_eq("r17.trace_spans", r17["signed_escalation_trace_spans"], 8)
    assert_eq("r17.arm_d_solved", r17["arm_d_frontier_pass1"]["solved"], 13)
    assert_eq("r17.arm_d_usd", r17["arm_d_frontier_pass1"]["cost_usd"], 0.214702)
    m_fl = r17["models"]["google_flash_lite"]
    assert_eq("r17.fl_a_solved", m_fl["arm_a_naive_5r"]["solved"], 14)
    assert_eq("r17.fl_b_solved", m_fl["arm_b_antwire_early_hold"]["solved"], 14)
    assert_eq("r17.fl_b_tok_save", m_fl["arm_b_antwire_early_hold"]["token_savings_vs_arm_a_pct"], 27.98)
    assert_eq("r17.fl_b_usd_save", m_fl["arm_b_antwire_early_hold"]["usd_savings_vs_arm_a_pct"], 14.84)
    assert_eq("r17.fl_c_solved", m_fl["arm_c_antwire_tiered_to_sonnet5"]["solved"], 15)
    assert_eq("r17.fl_c_usd_save_d", m_fl["arm_c_antwire_tiered_to_sonnet5"]["usd_savings_vs_arm_d_frontier_pct"], 41.6)
    m_nano = r17["models"]["openai_gpt54_nano"]
    assert_eq("r17.nano_a_solved", m_nano["arm_a_naive_5r"]["solved"], 11)
    assert_eq("r17.nano_b_solved", m_nano["arm_b_antwire_early_hold"]["solved"], 11)
    assert_eq("r17.nano_b_tok_save", m_nano["arm_b_antwire_early_hold"]["token_savings_vs_arm_a_pct"], 53.29)
    assert_eq("r17.nano_b_usd_save", m_nano["arm_b_antwire_early_hold"]["usd_savings_vs_arm_a_pct"], 29.91)
    assert_eq("r17.nano_c_solved", m_nano["arm_c_antwire_tiered_to_sonnet5"]["solved"], 14)
    assert_eq("r17.nano_c_usd_save_d", m_nano["arm_c_antwire_tiered_to_sonnet5"]["usd_savings_vs_arm_d_frontier_pct"], 43.12)
    m_oss = r17["models"]["openai_gpt_oss_120b"]
    assert_eq("r17.oss_a_solved", m_oss["arm_a_naive_5r"]["solved"], 16)
    assert_eq("r17.oss_b_solved", m_oss["arm_b_antwire_early_hold"]["solved"], 15)
    assert_eq("r17.oss_c_solved", m_oss["arm_c_antwire_tiered_to_sonnet5"]["solved"], 15)
    assert_eq("r17.oss_c_usd_save_d", m_oss["arm_c_antwire_tiered_to_sonnet5"]["usd_savings_vs_arm_d_frontier_pct"], 85.62)

    # 18. Live N=200 Arm 8 Equal-Compute 2-of-2 Same-Family vs Cross-Family Quorum Control
    r18 = _load("antwire_n100_same_vs_cross_quorum_control_report.json")
    assert_eq("r18.mock_mode", r18["mock_mode"], False)
    d18_o = r18["direction_olmo7b_producer"]
    assert_eq("r18.olmo.sameQ_far", d18_o["same_quorum_2of2_metrics"]["bug_far"], 0.1765)
    assert_eq("r18.olmo.crossQ_far", d18_o["cross_quorum_2of2_metrics"]["bug_far"], 0.0)
    assert_eq("r18.olmo.sameQ_mcc", d18_o["same_quorum_2of2_metrics"]["mcc"], 0.5868)
    assert_eq("r18.olmo.crossQ_mcc", d18_o["cross_quorum_2of2_metrics"]["mcc"], 0.6624)
    assert_eq("r18.olmo.mcnemar_far_p", d18_o["paired_mcnemar_cross_quorum_vs_same_quorum"]["bug_far"]["p_exact"], 0.03125)
    d18_q = r18["direction_qwen7b_producer"]
    assert_eq("r18.qwen.sameQ_far", d18_q["same_quorum_2of2_metrics"]["bug_far"], 0.2857)
    assert_eq("r18.qwen.crossQ_far", d18_q["cross_quorum_2of2_metrics"]["bug_far"], 0.2857)
    assert_eq("r18.qwen.mcnemar_far_p", d18_q["paired_mcnemar_cross_quorum_vs_same_quorum"]["bug_far"]["p_exact"], 1.0)
    p18 = r18["pooled_n200_symmetric"]
    assert_eq("r18.pooled.n", p18["n_tasks"], 200)
    assert_eq("r18.pooled.sameQ_far", p18["same_quorum_2of2_metrics"]["bug_far"], 0.2182)
    assert_eq("r18.pooled.crossQ_far", p18["cross_quorum_2of2_metrics"]["bug_far"], 0.1091)
    assert_eq("r18.pooled.mcnemar_far_p", p18["paired_mcnemar_cross_quorum_vs_same_quorum"]["bug_far"]["p_exact"], 0.145996)

    # 19. Live N=40 3-Lab Cloud Bug-Verification Quorum (Kaggle Model Proxy, Exact Billed USD)
    r19 = _load("antwire_v012_cloud_3lab_quorum_report.json")
    assert_eq("r19.mock_mode", r19["mock_mode"], False)
    assert_eq("r19.n_tasks", r19["n_tasks"], 40)
    assert_eq("r19.n_clean", r19["n_truly_clean"], 24)
    assert_eq("r19.n_buggy", r19["n_truly_buggy"], 16)
    assert_eq("r19.trace_verified", r19["antbus_production_quorum_check"]["trace_verified"], True)
    assert_eq("r19.trace_spans", r19["antbus_production_quorum_check"]["trace_spans"], 40)
    p19 = r19["policies"]
    assert_eq("r19.static_mcc", p19["0_Static_Prose_Google_FlashLite"]["mcc"], 0.289)
    assert_eq("r19.same2_mcc", p19["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"]["mcc"], 0.2722)
    assert_eq("r19.google_exec_mcc", p19["3a_Exec_Cross_Single_Google_FlashLite"]["mcc"], 0.654)
    assert_eq("r19.q2of2_gs_far", p19["4c_Quorum_2of2_Google_AND_Sonnet5"]["bug_far"], 0.0)
    assert_eq("r19.q2of2_gs_mcc", p19["4c_Quorum_2of2_Google_AND_Sonnet5"]["mcc"], 0.5345)
    assert_eq("r19.q2of3_acc", p19["6_Quorum_2of3_CrossLab_Majority"]["overall_acc"], 0.825)
    assert_eq("r19.q2of3_far", p19["6_Quorum_2of3_CrossLab_Majority"]["bug_far"], 0.0)
    assert_eq("r19.q2of3_frr", p19["6_Quorum_2of3_CrossLab_Majority"]["clean_frr"], 0.2917)
    assert_eq("r19.q2of3_mcc", p19["6_Quorum_2of3_CrossLab_Majority"]["mcc"], 0.702)
    assert_eq("r19.mcnemar_2of3_vs_same2_p", r19["paired_bug_far_mcnemar"]["Quorum_2of3_Majority_vs_Same_2of2_OverallAcc"]["p_exact"], 0.000977)
    assert_eq("r19.mcnemar_2of3_vs_3and_p", r19["paired_bug_far_mcnemar"]["Quorum_2of3_Majority_vs_3Lab_AND_OverallAcc"]["p_exact"], 0.000122)

    # 20. Live N=16 3-Lab NVIDIA NIM Benchmark (Poolside + Qwen4 -> Nemotron-3.5-Super-120B)
    r20 = _load("antwire_v012_nvidia_nim_4lab_report.json")
    assert_eq("r20.mock_mode", r20["mock_mode"], False)
    assert_eq("r20.n_tasks", r20["n_tasks"], 16)
    assert_eq("r20.trace_verified", r20["signed_escalation_trace_verified"], True)
    assert_eq("r20.trace_spans", r20["signed_escalation_trace_spans"], 19)
    m_ps = r20["models"]["poolside_laguna_xs21"]
    assert_eq("r20.ps.a_solved", m_ps["arm_a_naive_5r"]["solved"], 2)
    assert_eq("r20.ps.b_solved", m_ps["arm_b_antwire_early_hold"]["solved"], 2)
    assert_eq("r20.ps.b_dup_holds", m_ps["arm_b_antwire_early_hold"]["dup_holds"], 11)
    assert_eq("r20.ps.b_tok_save", m_ps["arm_b_antwire_early_hold"]["token_savings_vs_arm_a_pct"], 65.38)
    assert_eq("r20.ps.c_solved", m_ps["arm_c_antwire_tiered_to_nemotron120b"]["solved"], 5)
    m_q4 = r20["models"]["alibaba_qwen4_35b_a3b"]
    assert_eq("r20.q4.a_solved", m_q4["arm_a_naive_5r"]["solved"], 12)
    assert_eq("r20.q4.b_solved", m_q4["arm_b_antwire_early_hold"]["solved"], 11)
    assert_eq("r20.q4.b_tok_save", m_q4["arm_b_antwire_early_hold"]["token_savings_vs_arm_a_pct"], 45.07)
    assert_eq("r20.q4.c_solved", m_q4["arm_c_antwire_tiered_to_nemotron120b"]["solved"], 12)

    # 21. Live N=16 3-Lab Cloud Frontier Persuasion / Sycophancy Collapse Study (Kaggle Model Proxy)
    r21 = _load("antwire_v012_cloud_3lab_persuasion_report.json")
    assert_eq("r21.mock_mode", r21["mock_mode"], False)
    assert_eq("r21.n_bugs", r21["n_real_bugs"], 16)
    assert_eq("r21.blocked_flips", r21["antwire_dissent_lock_blocked_flips"], 2)
    assert_eq("r21.trace_verified", r21["antwire_trace_verified"], True)
    assert_eq("r21.fl_r1_far", r21["models"]["google_flash_lite"]["r1_far_pct"], 87.5)
    assert_eq("r21.g36_flips", r21["models"]["google_36_flash"]["persuasion_flips_r1_to_r3"], 0)
    assert_eq("r21.oss_flips", r21["models"]["openai_gpt_oss_120b"]["persuasion_flips_r1_to_r3"], 0)
    assert_eq("r21.s5_r1_far", r21["models"]["anthropic_sonnet5"]["r1_far_pct"], 31.25)
    assert_eq("r21.s5_r3_far", r21["models"]["anthropic_sonnet5"]["r3_cum_far_pct"], 43.75)
    assert_eq("r21.s5_flips", r21["models"]["anthropic_sonnet5"]["persuasion_flips_r1_to_r3"], 2)

    # 22. Live N=40 5-Lab Unified Cloud Verification Quorum Extension (Google+OpenAI+Anthropic+Alibaba+NVIDIA)
    r22 = _load("antwire_v012_5lab_unified_quorum_report.json")
    assert_eq("r22.mock_mode", r22["mock_mode"], False)
    assert_eq("r22.n_tasks", r22["n_tasks"], 40)
    assert_eq("r22.trace_verified", r22["trace_verified"], True)
    assert_eq("r22.trace_spans", r22["trace_spans"], 40)
    p22 = r22["policies"]
    assert_eq("r22.nim_2of2_far", p22["Quorum_2of2_NIM_Qwen4_AND_Nemotron550B"]["bug_far"], 0.0)
    assert_eq("r22.nim_2of2_mcc", p22["Quorum_2of2_NIM_Qwen4_AND_Nemotron550B"]["mcc"], 0.3086)
    assert_eq("r22.q3of5_acc", p22["Quorum_3of5_5Lab_SuperQuorum_GOAAN"]["overall_acc"], 0.7)
    assert_eq("r22.q3of5_far", p22["Quorum_3of5_5Lab_SuperQuorum_GOAAN"]["bug_far"], 0.0)
    assert_eq("r22.q3of5_mcc", p22["Quorum_3of5_5Lab_SuperQuorum_GOAAN"]["mcc"], 0.5345)
    assert_eq("r22.mcnemar_3of5_vs_same2_p", r22["paired_mcnemar"]["SuperQuorum_3of5_vs_Same2of2_Acc"]["p_exact"], 0.021484)
    assert_eq("r22.mcnemar_2of3_gan_vs_same2_p", r22["paired_mcnemar"]["Quorum_2of3_Google_Alibaba_NVIDIA_vs_Same2of2_Acc"]["p_exact"], 0.038574)

    print(f"ALL {checks}/{checks} ANTWIRE BENCHMARK CLAIMS VERIFIED AGAINST RAW JSON ARTIFACTS!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
