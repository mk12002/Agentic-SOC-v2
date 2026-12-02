"""Feature verification: proves each feature in docs/FEATURES.md works, and writes docs/FEATURE_VERIFICATION.md.

    python scripts/verify_features.py              # automated tests + evaluations
    python scripts/verify_features.py --browser    # + real server and browser tour (needs Node and Chrome/Edge)
    python scripts/verify_features.py --engine     # + phishing ML engine suite (needs requirements/phishing.txt)

Every feature is mapped to the tests that exercise it. A feature is VERIFIED only if all of its tests pass;
the report lists the exact tests, so anyone can re-run one (`pytest soc_platform/tests/<file>::<test>`).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "FEATURE_VERIFICATION.md"
T = "soc_platform/tests/"

# (area, feature, [tests]) - tests are "file.py::test_name" under soc_platform/tests
FEATURES: list[tuple[str, str, list[str]]] = [
    # ---------------------------------------------------------------- platform
    ("Platform", "Console serves all screens; every screen's API works for the right roles (client-demo walkthrough)",
     ["test_demo_walkthrough.py::test_full_client_demo", "test_api.py::test_siem_push_and_ui"]),
    ("Platform", "Overview dashboard figures consistent with records; measured latency",
     ["test_demo_walkthrough.py::test_full_client_demo"]),
    ("Platform", "Asset resolution across tools (deterministic → fuzzy → queue → override)",
     ["test_core_context.py::test_deterministic_cross_tool_match_on_serial", "test_core_context.py::test_conflicting_serial_prevents_merge",
      "test_core_context.py::test_probabilistic_match_requires_multiple_signals", "test_core_context.py::test_ambiguous_goes_to_unresolved_queue_not_merged",
      "test_core_context.py::test_stale_ip_is_ignored", "test_connectors.py::test_cross_tool_asset_resolution_collapses_same_hosts",
      "test_resolution_scale.py::test_no_false_merges_and_bounded_splits"]),
    ("Platform", "Identity resolution across tools (UPN / SAM / aliases / renames / built-in accounts)",
     ["test_identity_scale.py::test_identities_never_falsely_merged", "test_identity_scale.py::test_alias_and_sam_seen_before_directory_collapse_into_one_person",
      "test_identity_scale.py::test_two_directory_users_are_never_merged_even_when_a_record_bridges_them"]),
    ("Platform", "Unified timeline and relation graph", ["test_core_context.py::test_event_links_resolved_entities_and_timeline"]),
    ("Platform", "Explainability: claims cite evidence, uncited claims dropped, insufficient evidence flagged",
     ["test_core_context.py::test_grounded_drops_uncited_claims_and_logs", "test_core_context.py::test_grounded_insufficient_evidence_and_budget",
      "test_feature_checks.py::test_phishing_verdict_is_explained_with_counterfactual_and_citations"]),
    ("Platform", "Autonomy policy L0-L4, recommend-only default, destructive / VIP / kill-switch caps, blast radius",
     ["test_core_governance.py::test_default_posture_is_recommend_only", "test_core_governance.py::test_destructive_and_vip_and_killswitch_cap_autonomy",
      "test_core_governance.py::test_blast_radius_limits"]),
    ("Platform", "Approvals, four-eyes, separation of duties, policy change control",
     ["test_core_governance.py::test_agent_request_waits_for_human_approval", "test_core_governance.py::test_lead_approval_executes_and_audits",
      "test_core_governance.py::test_requester_cannot_self_approve_four_eyes", "test_core_governance.py::test_analyst_request_of_normal_action_is_explicit_approval",
      "test_core_governance.py::test_an_agent_recommended_four_eyes_action_needs_two_different_people",
      "test_core_governance.py::test_policy_change_needs_different_approver", "test_api.py::test_policy_change_control_and_kill_switch"]),
    ("Platform", "Action layer: preconditions, idempotency, rollback, failure records, cross-case de-duplication",
     ["test_core_governance.py::test_failed_precondition_blocks", "test_core_governance.py::test_idempotency_on_replay",
      "test_core_governance.py::test_l4_executes_autonomously_and_rollback_uses_reverse", "test_core_governance.py::test_execution_failure_is_recorded",
      "test_core_governance.py::test_same_containment_from_two_cases_is_one_approval",
      "test_core_governance.py::test_same_host_described_differently_is_still_one_approval",
      "test_core_governance.py::test_same_short_name_with_different_device_ids_is_not_merged"]),
    ("Platform", "Durable kill switch", ["test_access_security.py::test_kill_switch_is_durable_and_permissioned"]),
    ("Platform", "Hash-chained append-only audit log",
     ["test_core_governance.py::test_audit_chain_verifies_and_detects_tampering", "test_core_governance.py::test_audit_orm_refuses_update_and_delete",
      "test_core_governance.py::test_audit_rejects_unknown_actor_type", "test_api.py::test_reports_and_audit_chain"]),
    # ---------------------------------------------------------------- security
    ("Security", "Authentication: forged / expired / unknown-role tokens rejected",
     ["test_resilience_security.py::test_forged_and_expired_tokens_rejected", "test_resilience_security.py::test_unknown_role_claims_grant_nothing",
      "test_api.py::test_auth_required_and_rbac"]),
    ("Security", "Domain-scoped RBAC (roles from Entra claims, platform grants, scoped lists and decisions)",
     ["test_access_security.py::test_domain_scoped_roles_from_entra_style_claims", "test_access_security.py::test_role_grants_are_audited_scoped_expiring_and_never_self_granted",
      "test_access_security.py::test_scoped_users_only_see_and_decide_their_domain_actions", "test_access_security.py::test_http_hardening_scope_body_limit_health_and_streams"]),
    ("Security", "Step-up MFA for decisions", ["test_access_security.py::test_step_up_mfa_required_for_decisions_when_enforced"]),
    ("Security", "Service-account API keys (hashed, expiring, cannot approve)", ["test_access_security.py::test_service_account_keys_are_hashed_expiring_and_cannot_approve"]),
    ("Security", "Token and session revocation, logout, access log", ["test_access_security.py::test_token_and_session_revocation",
                                                                      "test_access_security.py::test_http_domain_scoping_mfa_keys_logout_access_log"]),
    ("Security", "Break-glass (sealed, audited, alerted)", ["test_access_security.py::test_break_glass_requires_sealed_secret_and_is_audited_and_alerted"]),
    ("Security", "Encryption at rest with rotation and tamper detection", ["test_access_security.py::test_encryption_at_rest_roundtrip_rotation_and_tamper"]),
    ("Security", "Retention with legal hold; audit export", ["test_access_security.py::test_retention_prunes_copies_but_keeps_legal_hold_and_audits"]),
    ("Security", "Web hardening: CSP, headers, rate limiting, stream-level body cap", ["test_api.py::test_security_headers_csp_and_limits",
                                                                                     "test_access_security.py::test_rate_limit_is_per_client_not_per_token",
                                                                                     "test_access_security.py::test_http_hardening_scope_body_limit_health_and_streams"]),
    ("Security", "LLM safety: PII pseudonymised before any model call; prompt injection cannot create claims or actions",
     ["test_core_context.py::test_redaction_pseudonymises_internal_people_but_keeps_iocs", "test_resilience_security.py::test_redaction_before_any_model_call",
      "test_resilience_security.py::test_prompt_injection_in_email_cannot_create_claims_or_actions", "test_resilience_security.py::test_nl_query_is_not_sql"]),
    # ---------------------------------------------------------------- phishing
    ("Phishing", "Ingestion of reported mail with original headers (replay-safe)", ["test_phishing.py::test_reported_message_ingested_with_original_headers"]),
    ("Phishing", "Decomposition incl. QR codes; BEC detection", ["test_phishing.py::test_qr_code_is_decoded_and_bec_detected"]),
    ("Phishing", "Verdicts on the labelled corpus", ["test_phishing.py::test_corpus_verdicts"]),
    ("Phishing", "Full investigation: reconciliation, campaign scope, clicks, endpoint + identity impact",
     ["test_phishing.py::test_full_investigation_of_reported_campaign"]),
    ("Phishing", "Explainable verdict (counterfactual, cited claims)", ["test_feature_checks.py::test_phishing_verdict_is_explained_with_counterfactual_and_citations"]),
    ("Phishing", "Remediation gated and VIP-aware; sender block via Exchange admin API",
     ["test_phishing.py::test_remediation_recommendations_are_gated_and_vip_aware", "test_feature_checks.py::test_block_sender_goes_through_the_exchange_admin_api",
      "test_connectors.py::test_exchange_admin_calls_use_their_own_token_audience"]),
    ("Phishing", "Auto-close with QA sampling", ["test_phishing.py::test_auto_close_with_sampling"]),
    ("Phishing", "Indicator propagation to the shared store", ["test_phishing.py::test_confirmation_propagates_indicators_to_shared_store"]),
    ("Phishing", "Metrics and audit", ["test_phishing.py::test_metrics_and_audit"]),
    ("Phishing", "Supplier / vendor email risk (U18)", ["test_phishing.py::test_supplier_email_risk_u18"]),
    # ---------------------------------------------------------------- incident
    ("Incident", "Alerts from many tools cluster into one incident; noise suppressed",
     ["test_incident.py::test_alerts_from_many_tools_cluster_into_one_incident", "test_incident.py::test_noisy_detection_is_suppressed"]),
    ("Incident", "Consolidated context from parallel enrichment; partial results named",
     ["test_incident.py::test_investigation_builds_consolidated_context", "test_resilience_security.py::test_investigation_completes_and_names_unavailable_sources"]),
    ("Incident", "Ranked, gated recommendations; reversible containment; read-only forensics",
     ["test_incident.py::test_recommendations_are_ranked_gated_and_well_formed", "test_feature_checks.py::test_incident_recommends_reversible_containment_and_read_only_forensics"]),
    ("Incident", "Lead approval reaches the EDR (multi-vendor routing)",
     ["test_incident.py::test_lead_approves_isolation_and_it_reaches_the_edr", "test_connectors.py::test_actions_registry_routes_endpoint_isolation"]),
    ("Incident", "Dispositions, similar incidents, shift handover, detection tuning", ["test_incident.py::test_disposition_similar_incidents_handover_and_quality"]),
    ("Incident", "Replayed alerts do not duplicate; webhook ingestion", ["test_resilience_security.py::test_replayed_alerts_do_not_duplicate", "test_api.py::test_siem_push_and_ui"]),
    # ---------------------------------------------------------------- vulnerability
    ("Vulnerability", "Four scanners consolidate to one record per asset × CVE", ["test_vulnerability.py::test_four_scanners_consolidate_to_one_record_per_asset_and_cve"]),
    ("Vulnerability", "Prioritisation beyond CVSS (EPSS, KEV, exposure, criticality)", ["test_vulnerability.py::test_prioritisation_goes_beyond_cvss"]),
    ("Vulnerability", "Affected devices with owner and provenance", ["test_vulnerability.py::test_affected_devices_have_owner_and_provenance"]),
    ("Vulnerability", "Campaigns: notifications wait for approval, plans tracked, follow-ups",
     ["test_vulnerability.py::test_campaign_notifications_wait_for_approval_then_track", "test_vulnerability.py::test_ticket_channel_when_no_contact"]),
    ("Vulnerability", "Validation detects false closures; two-way ITSM sync reopens tickets",
     ["test_vulnerability.py::test_validation_detects_false_closure", "test_vulnerability.py::test_itsm_bidirectional_sync_detects_false_closure"]),
    ("Vulnerability", "Exceptions (separation of duties, expiry) and risk register",
     ["test_vulnerability.py::test_exception_separation_of_duties_and_expiry", "test_vulnerability.py::test_risk_register_proposals_need_lead"]),
    ("Vulnerability", "Metrics computed in code; natural-language query shows its filter",
     ["test_vulnerability.py::test_metrics_are_computed_not_generated", "test_vulnerability.py::test_natural_language_query_shows_generated_filter"]),
    ("Vulnerability", "New KEV exposure assessment; coverage and data quality",
     ["test_vulnerability.py::test_new_kev_addition_exposure_assessment", "test_vulnerability.py::test_coverage_and_data_quality"]),
    ("Vulnerability", "Cloud misconfiguration lifecycle (U03)", ["test_vulnerability.py::test_cloud_misconfiguration_lifecycle_u03"]),
    ("Vulnerability", "Everything audited", ["test_vulnerability.py::test_everything_is_audited"]),
    # ---------------------------------------------------------------- intelligence
    ("Intelligence", "Explainable entity risk", ["test_intelligence.py::test_entity_risk_is_explainable_and_ranked"]),
    ("Intelligence", "Cross-domain correlation rules; dismissed insights stay dismissed unless worse",
     ["test_intelligence.py::test_cross_domain_correlations", "test_intelligence.py::test_dismissed_insight_stays_dismissed_unless_worse"]),
    ("Intelligence", "Analyst assistant (deterministic and LLM planners, catalogue-only tools, grounded)",
     ["test_intelligence.py::test_ask_without_llm_uses_deterministic_planner", "test_intelligence.py::test_ask_with_llm_plans_only_catalogue_tools_and_is_grounded",
      "test_api.py::test_intelligence_endpoints"]),
    ("Intelligence", "Situation brief across all domains", ["test_intelligence.py::test_brief_covers_all_domains"]),
    ("Intelligence", "Executive view for a read-only CISO: figures against the period before, agenda by due date in the viewer's day, each tile equal to its screen",
     ["test_executive.py::test_in_the_nam_scope_the_view_shows_this_builds_modules_only",
      "test_executive.py::test_the_ciso_sees_everything_and_changes_nothing",
      "test_executive.py::test_an_open_incident_and_its_waiting_approvals_fall_due_by_severity",
      "test_executive.py::test_a_daily_snapshot_is_one_row_per_day_and_feeds_the_comparison",
      "test_executive.py::test_the_ciso_reads_the_executive_view_and_cannot_change_anything",
      "test_executive.py::test_with_a_model_the_brief_is_written_by_it_and_cites_only_the_figures",
      "test_consistency.py::test_the_executive_view_agrees_with_every_screen_it_links_to"]),
    ("Intelligence", "Needs immediate attention (Overview + executive view): recent unowned critical cases, high with an urgency signal, attack findings; one item per story; scoped; no model",
     ["test_urgent.py::test_a_recent_critical_case_nobody_owns_is_listed_until_someone_takes_or_decides_it",
      "test_urgent.py::test_high_needs_an_urgency_signal_and_each_reason_names_who_it_was_seen_on",
      "test_urgent.py::test_only_recent_serious_incident_and_phishing_cases_count",
      "test_urgent.py::test_a_data_protection_case_is_urgent_by_the_same_rules",
      "test_urgent.py::test_an_old_unowned_critical_case_is_past_its_response_target",
      "test_urgent.py::test_attack_findings_are_listed_platform_findings_are_not_and_acknowledging_removes_one",
      "test_urgent.py::test_one_attack_story_is_one_item",
      "test_urgent.py::test_a_domain_scoped_reader_sees_only_their_domains",
      "test_urgent.py::test_pickup_time_is_measured_from_detection_to_first_assignment",
      "test_urgent.py::test_the_model_takes_no_part",
      "test_urgent.py::test_the_overview_and_the_executive_view_open_with_the_strip",
      "test_urgent.py::test_the_api_serves_the_strip_to_every_reader_and_the_ciso_cannot_take",
      "test_urgent.py::test_on_the_demonstration_data_the_strip_leads_with_the_attack_on_one_person"]),
    ("AI", "AI provider set in the console: the in-house gateway's SDK with a service account, or an API key; credentials encrypted, write-only, audited by name",
     ["test_llm_integration.py::test_credentials_are_write_only_encrypted_and_audited_by_name_only",
      "test_llm_integration.py::test_only_an_administrator_chooses_the_provider_and_an_endpoint_must_be_approved",
      "test_llm_integration.py::test_switching_provider_never_sends_one_vendors_key_to_another",
      "test_llm_integration.py::test_the_gateway_answers_through_the_service_account_with_the_platforms_grounding",
      "test_llm_integration.py::test_an_expired_token_falls_back_to_the_platforms_text_and_tells_the_administrators",
      "test_llm_integration.py::test_test_connection_walks_every_step_and_warns_when_tokens_are_estimated",
      "test_llm_integration.py::test_openrouter_asks_that_no_vendor_keeps_the_prompt_and_reads_the_model_list",
      "test_llm_integration.py::test_the_api_sets_the_provider_never_returns_a_credential_and_manages_model_lines"]),
    ("AI", "No hard-coded model version: a chosen model follows its line - newer versions checked then used, a new generation approved, roll back, pins",
     ["test_llm_integration.py::test_only_a_newer_version_of_the_same_line_is_an_upgrade_and_a_new_generation_is_kept_apart",
      "test_llm_integration.py::test_a_newer_version_in_the_same_generation_is_checked_then_used_without_anyone_changing_settings",
      "test_llm_integration.py::test_a_version_that_fails_the_check_is_not_used_and_is_not_rechecked_for_a_day",
      "test_llm_integration.py::test_a_new_generation_waits_for_an_administrator_who_approves_it_after_the_check",
      "test_llm_integration.py::test_rolling_back_returns_to_the_previous_version_and_never_adopts_the_bad_one_again",
      "test_llm_integration.py::test_a_pinned_feature_and_a_pinned_line_stay_where_they_are",
      "test_llm_integration.py::test_refreshing_again_with_nothing_new_changes_nothing"]),
    ("Intelligence", ("Dome Score baseline: the five posture domains as pillars; weights fixed once as a baseline (manual, or suggested "
                      "by a published formula and reviewed by the AI; one lead fixes, a second lead approves a "
                      "re-baseline; past scores archived as reported)"),
     ["test_dome_score.py::test_the_pillars_are_this_builds_posture_domains",
      "test_dome_baseline.py::test_the_same_facts_and_answers_always_give_the_same_weights_with_their_reasons",
      "test_dome_baseline.py::test_the_ai_tensions_are_cited_words_and_any_value_or_invented_figure_is_dropped",
      "test_dome_baseline.py::test_the_model_never_changes_a_weight_or_the_suggestion",
      "test_dome_baseline.py::test_one_lead_fixes_the_first_baseline_and_the_weights_are_then_locked",
      "test_dome_baseline.py::test_a_rebaseline_needs_a_reason_and_a_second_lead",
      "test_dome_baseline.py::test_a_rebaseline_never_rewrites_the_archive_and_the_trend_is_recalculated",
      "test_dome_baseline.py::test_the_api_runs_the_autonomous_flow_and_people_decide",
      "test_dome_score.py::test_the_headline_is_recomputable_from_the_pillars_shown",
      "test_dome_score.py::test_a_preview_changes_no_weight_and_never_a_pillars_own_figure",
      "test_dome_score.py::test_the_api_needs_all_domain_access_and_a_preview_saves_nothing"]),
    ("Intelligence", "LLM providers: Azure OpenAI / Anthropic / OpenAI-compatible",
     ["test_intelligence.py::test_provider_factory", "test_intelligence.py::test_anthropic_provider", "test_intelligence.py::test_openai_compatible_provider"]),
    ("Intelligence", "ATT&CK coverage (U09)", ["test_feature_checks.py::test_attack_coverage_reflects_enabled_tools_and_observed_alerts"]),
    ("Intelligence", "Shadow IT (U11)", ["test_feature_checks.py::test_shadow_it_classifies_services_and_risky_destinations"]),
    ("Intelligence", "Drift monitoring (R14)", ["test_intelligence.py::test_drift_monitor_flags_agreement_drop_and_verdict_shift"]),
    # ---------------------------------------------------------------- connectors
    ("Connectors", "All 20 connectors discovered; every stream syncs; every lookup answers",
     ["test_connectors.py::test_every_tool_in_the_requirements_has_a_connector", "test_connectors.py::test_all_streams_sync_into_context_store",
      "test_connectors.py::test_lookups", "test_connectors.py::test_registry_status_lists_everything"]),
    ("Connectors", "Health probes and Test endpoint (failures reported without leaking secrets)",
     ["test_connectors.py::test_every_connector_health_probe_passes_in_fixture_mode", "test_connectors.py::test_health_probe_reports_failure_without_leaking_secrets"]),
    ("Connectors", "Vendor API specifics: MDE timestamp, Rapid7/Wiz CVE lookups, Wiz pagination, Jira page tokens",
     ["test_connectors.py::test_mde_findbyip_sends_a_timestamp", "test_connectors.py::test_rapid7_and_wiz_cve_lookups_return_affected_assets",
      "test_connectors.py::test_wiz_lookup_follows_pagination", "test_connectors.py::test_jira_uses_enhanced_search_with_page_tokens"]),
    ("Connectors", "Resilience: rate limits retried, malformed records isolated, checkpoints and reconciliation",
     ["test_core_context.py::test_backoff_retries_rate_limits", "test_resilience_security.py::test_rate_limit_then_success_is_retried",
      "test_resilience_security.py::test_malformed_vendor_record_does_not_stop_the_stream", "test_core_context.py::test_sync_checkpoints_reconciles_and_isolates_bad_records",
      "test_connectors.py::test_lookup_failure_is_reported_not_raised"]),
    ("Connectors", "Configuration: secrets interpolation, missing live config reported, no outside indicator-reputation service",
     ["test_connectors.py::test_secret_interpolation", "test_connectors.py::test_live_mode_reports_missing_config",
      "test_connectors.py::test_no_outside_indicator_reputation_service_is_used"]),
    ("LLM (live)", "Configured LLM endpoint answers on the pinned model; grounded answers cited, identities redacted, calls logged - opt-in (--llm)",
     ["test_live_llm.py::test_provider_round_trip", "test_live_llm.py::test_grounded_answer_is_cited_redacted_and_logged",
      "test_live_llm.py::test_every_llm_call_succeeded_on_the_pinned_model"]),
    ("LLM (live)", "Live LLM writes incident summaries, phishing explanations and analyst answers, all cited - opt-in (--llm)",
     ["test_live_llm.py::test_incident_summaries_written_by_llm_and_cited", "test_live_llm.py::test_phishing_explanation_written_by_llm_and_redacted",
      "test_live_llm.py::test_analyst_answers_with_llm"]),
    ("LLM (live)", "Live LLM deep analysis bound to the story, and all standard reports + prompt planner - opt-in (--llm)",
     ["test_live_llm.py::test_deep_analysis_on_the_sample_estate", "test_live_llm.py::test_every_standard_report_with_llm_narrative"]),
    ("Connectors", "Live public feeds (NVD, EPSS, CISA KEV) - network, opt-in",
     ["test_live_public_feeds.py::test_nvd_detail", "test_live_public_feeds.py::test_epss_scores", "test_live_public_feeds.py::test_cisa_kev_catalogue"]),
    # ---------------------------------------------------------------- operations
    ("Operations", "Platform capabilities (QR decoding, fuzzy hashing, ML engine + models, YARA): installed but unable to load is broken - on /health, Integrations, config check, a gauge and a finding",
     ["test_platform_capabilities.py::test_a_library_installed_but_unable_to_load_is_broken_with_its_error_impact_and_fix",
      "test_platform_capabilities.py::test_a_missing_openmp_runtime_names_its_package",
      "test_platform_capabilities.py::test_an_option_not_installed_or_switched_off_is_not_an_alarm_but_a_required_one_is",
      "test_platform_capabilities.py::test_a_core_package_missing_from_a_core_install_is_broken",
      "test_platform_capabilities.py::test_trained_models_left_as_git_lfs_pointers_are_reported",
      "test_platform_capabilities.py::test_a_broken_capability_raises_one_high_finding_that_resolves_when_fixed",
      "test_platform_capabilities.py::test_config_check_names_a_broken_capability",
      "test_platform_capabilities.py::test_health_and_the_integrations_screen_show_a_broken_capability",
      "test_platform_capabilities.py::test_healthy_capabilities_read_ok_everywhere",
      "test_platform_capabilities.py::test_the_metrics_gauge_is_zero_for_a_broken_capability",
      "test_platform_capabilities.py::test_the_console_banner_and_integrations_card_read_the_capabilities"]),
    ("Operations", "Durable jobs: retries, dead letter + alert, leases, end-to-end job bodies",
     ["test_jobs.py::test_transient_failure_is_retried_and_recorded", "test_jobs.py::test_repeated_failures_dead_letter_raise_insight_and_recover",
      "test_jobs.py::test_lease_prevents_two_replicas_running_the_same_job", "test_jobs.py::test_every_scheduled_job_runs_end_to_end_on_fixtures"]),
    ("Operations", "Reports (daily, weekly, deck, investigation) and compliance pack; pack detects violations",
     ["test_api.py::test_reports_and_audit_chain", "test_demo_walkthrough.py::test_full_client_demo",
      "test_feature_checks.py::test_compliance_pack_fails_when_a_control_is_violated"]),
    # ---------------------------------------------------------------- attack story, deep analysis, report builder
    ("Attack story", "Cross-tool attack chain: ATT&CK stages, blocked steps, gaps checked, benign explanations tested, blast radius, phased plan",
     ["test_story.py::test_story_reconstructs_the_cross_tool_chain", "test_story.py::test_clean_email_produces_no_attack_story"]),
    ("Attack story", "Never invents evidence: every step is a stored record; same story from any case about the same attack",
     ["test_story.py::test_story_never_invents_evidence"]),
    ("Attack story", "Bundle approval keeps governance (four-eyes, per-action policy); analyst chat tells the story",
     ["test_story.py::test_story_over_http_bundle_approval_keeps_governance", "test_story.py::test_analyst_tells_the_story"]),
    ("Attack story", "Deep LLM analysis bound to evidence: uncited/invented statements and fake actions dropped, identities pseudonymised, cached, budgeted",
     ["test_story.py::test_deep_analysis_is_bound_to_evidence", "test_story.py::test_deep_analysis_respects_the_token_budget"]),
    ("Reports", "Report builder: 7 standard reports build from computed figures (Word / PowerPoint)",
     ["test_report_builder.py::test_every_standard_report_builds_from_computed_figures"]),
    ("Reports", "Reports described in words: planner uses catalogue sources only (LLM or keyword rules)",
     ["test_report_builder.py::test_prompt_planner_only_uses_catalogue_sources"]),
    ("Reports", "LLM narrative grounded on figures: invented figures and uncited sentences removed; numbers never from the model",
     ["test_report_builder.py::test_llm_narrative_is_grounded_and_figures_never_come_from_the_model"]),
    ("Reports", "Saved templates, data-scope enforcement on build and download, reports encrypted at rest",
     ["test_report_builder.py::test_report_builder_over_http_scope_and_encryption"]),
    # ---------------------------------------------------------------- whole-system consistency
    ("Consistency", "Every figure identical on every surface: dashboards, lists, badges, brief, analyst tools, report facts, generated Word documents",
     ["test_consistency.py::test_every_figure_agrees_across_every_surface"]),
    ("Consistency", "Re-running every pipeline and scheduled job changes nothing (no duplicate cases, actions, campaigns or risk)",
     ["test_consistency.py::test_rerunning_every_pipeline_and_job_changes_nothing", "test_phishing.py::test_reported_message_ingested_with_original_headers"]),
    ("Consistency", "LLM on or off: identical verdicts, scores, severities, risk, insights, actions and findings; invented figures never shown",
     ["test_consistency.py::test_llm_on_or_off_gives_identical_figures_verdicts_and_actions",
      "test_core_context.py::test_grounded_drops_statements_with_figures_not_in_their_evidence",
      "test_core_context.py::test_figures_hidden_inside_ids_never_make_an_invented_number_look_supported"]),
    ("Consistency", "Every GET route as 8 roles: no server errors, auth required, no cross-domain leaks, explicit UTC timestamps, unknown ids 4xx",
     ["test_consistency.py::test_every_get_route_as_every_role_no_errors_no_leaks_explicit_utc"]),
    ("Consistency", "Every write route with bogus ids and malformed bodies never answers 5xx",
     ["test_consistency.py::test_malformed_input_never_crashes_any_write_route"]),
    ("Consistency", "Every stored reference resolves (links, evidence, actions, campaigns, insights, citations)",
     ["test_consistency.py::test_every_stored_reference_resolves"]),
    ("Consistency", "Platform self-check in product: hourly job + endpoint; catches corruption, raises and resolves a finding",
     ["test_consistency.py::test_self_check_passes_on_a_consistent_platform_and_catches_corruption",
      "test_consistency.py::test_self_check_endpoint_is_for_all_domain_auditors"]),
    # ---------------------------------------------------------------- teamwork, alerting, speed
    ("Teamwork", "Case owner (take / assign / release, lead-only reassignment), Mine / Unassigned filters, append-only audited notes",
     ["test_api.py::test_case_ownership_and_notes"]),
    ("Teamwork", "Global search over cases, every tool identifier, findings and CVEs; scope-filtered; wildcards literal",
     ["test_api.py::test_global_search_finds_everything_the_caller_may_see"]),
    ("Alerting", "Teams / Slack / webhook notifications: threshold, once per channel, escalation, retry cap, HTTPS-only config, secret never shown",
     ["test_notify.py::test_findings_at_or_above_the_threshold_are_sent_once_per_channel",
      "test_notify.py::test_failures_are_recorded_and_retried_up_to_a_limit",
      "test_notify.py::test_only_https_channels_from_configuration_are_used",
      "test_notify.py::test_notify_is_a_scheduled_job",
      "test_notify.py::test_a_test_message_reports_each_channel",
      "test_api.py::test_notification_settings_are_visible_to_auditors_without_the_secret",
      "test_api.py::test_send_test_message_is_for_integration_admins_and_audited"]),
    ("Speed", "Jobs commit cases before the model writes; explanations for a batch in parallel; decisions unchanged",
     ["test_incident.py::test_deferred_narration_keeps_the_case_usable_then_adds_the_written_explanation",
      "test_phishing.py::test_deferred_narration_for_reported_email"]),
    ("Speed", "Vendor lookups in parallel within an analysis; model response times recorded per workflow",
     ["test_phishing.py::test_phishing_analysis_asks_the_tools_in_parallel",
      "test_schema.py::test_model_call_durations_are_recorded_and_summarised"]),
    ("Resilience", "Built-in scheduler: database-decided due-ness, no double runs across schedulers, heartbeat states, self-restart",
     ["test_scheduler.py::test_two_schedulers_at_once_never_run_a_job_twice",
      "test_scheduler.py::test_health_states_running_stale_stuck_never",
      "test_scheduler.py::test_a_dead_scheduler_thread_is_restarted",
      "test_scheduler.py::test_the_server_runs_the_scheduler_itself",
      "test_scheduler.py::test_first_leases_taken_at_the_same_moment_have_one_winner_and_never_raise",
      "test_scheduler.py::test_the_heartbeat_never_puts_back_a_stale_running_job"]),
    ("Resilience", "Every request commits before its response is sent (no acknowledged-but-uncommitted writes)",
     ["test_commit_before_response.py::test_every_route_commits_its_session_before_responding",
      "test_commit_before_response.py::test_an_uploaded_report_is_readable_as_soon_as_the_upload_returns"]),
    ("Phishing", "Trained ML engine (a model per e-mail component) inside the pipeline, fused with the heuristic; safeguard; fallback",
     ["test_phishing_engine.py::test_every_agent_scores_a_reported_email_inside_the_platform_pipeline",
      "test_phishing_engine.py::test_the_combined_analysis_misses_no_phishing_in_the_labelled_corpus",
      "test_phishing_engine.py::test_an_engine_only_moderate_alarm_on_an_authenticated_sender_goes_to_an_analyst",
      "test_phishing_engine.py::test_a_failing_engine_falls_back_to_the_heuristic_and_says_why",
      "test_phishing_engine.py::test_engine_status_notes_are_not_evidence"]),
    ("Phishing", "The models get the platform's data (mail-flow contact history, department, arrival time); models-only alarms need corroboration; sandbox only with a detonation host; no outside threat intel",
     ["test_phishing_engine.py::test_with_the_platforms_data_the_genuine_invoice_is_safe_and_phishing_still_caught",
      "test_phishing_engine.py::test_the_threat_intel_agent_does_not_run_inside_the_platform",
      "test_phishing_engine.py::test_behaviour_context_comes_from_mail_flow_directory_and_the_date_header",
      "test_phishing_engine.py::test_the_behaviour_model_uses_real_history_department_and_arrival_time",
      "test_phishing_engine.py::test_a_models_only_alarm_needs_a_reliable_model_or_the_rules_to_agree",
      "test_phishing_engine.py::test_the_sandbox_agent_runs_only_with_a_detonation_host"]),
    ("Phishing", "The ML engine stays offline inside the platform: no outbound connection even with keys present",
     ["test_phishing_engine.py::test_the_engine_makes_no_outbound_connection_in_offline_mode"]),
    ("Vulnerability", "Weekly follow-up per plan, risk register kept current, weekly reports scheduled",
     ["test_vulnerability.py::test_follow_up_is_weekly_per_plan_escalations_count_up_routine_checks_do_not",
      "test_vulnerability.py::test_risk_register_is_kept_current_after_every_refresh",
      "test_vulnerability.py::test_weekly_reports_are_a_scheduled_job"]),
    ("Identity", "Azure role assignments (direct or via group) from Azure Resource Manager; lookup survives ARM being unreadable",
     ["test_connectors.py::test_entra_reports_azure_role_assignments_from_resource_manager",
      "test_connectors.py::test_entra_identity_context_survives_azure_being_unreadable",
      "test_connectors.py::test_entra_reads_only_the_configured_subscriptions_when_given"]),
    ("Operations", "One-command demo reset: refuses in production, while the server runs, or without confirmation",
     ["test_cli.py::test_reset_demo_starts_again_from_nothing",
      "test_cli.py::test_reset_demo_asks_first_and_changes_nothing_when_cancelled",
      "test_cli.py::test_reset_demo_refuses_in_production_and_while_the_server_runs",
      "test_cli.py::test_reset_demo_never_deletes_folders_outside_the_project"]),
    ("Resilience", "Audit chain stays unbroken under concurrent appends; schema upgrades add optional columns without data loss",
     ["test_audit_concurrency.py::test_concurrent_appends_keep_one_unbroken_chain",
      "test_schema.py::test_start_up_adds_new_optional_columns_and_keeps_the_data"]),
    # ---------------------------------------------------------------- resilience and cost
    ("Resilience", "LLM endpoint slow or down: bounded timeout, one retry on throttling, circuit breaker with instant deterministic fallback",
     ["test_intelligence.py::test_failing_model_endpoint_trips_the_breaker_and_screens_fall_back_instantly",
      "test_intelligence.py::test_throttled_model_call_is_retried_once"]),
    ("Resilience", "Token budget findings at 80 % / 100 %; self-check alerts only on checks that fail twice; stopped scheduler reported",
     ["test_consistency.py::test_budget_alert_and_confirmed_self_check_alerts", "test_api.py::test_health_reports_a_stopped_scheduler"]),
    ("Resilience", "Scale: ranking and correlation profile only users/hosts with a risk source (same results, orders of magnitude faster)",
     ["test_intelligence.py::test_risk_ranking_only_profiles_entities_with_risk_sources"]),
    ("Cost", "Brief reused while its facts are unchanged; auto-closed reports spend no tokens; routine narrative on the small tier",
     ["test_intelligence.py::test_brief_is_reused_while_its_facts_are_unchanged",
      "test_phishing.py::test_auto_closed_reports_do_not_spend_llm_tokens"]),
    ("Resilience", "Malformed vendor data: wrong-typed fields kept and reported, odd and future times, a bad alert in a SIEM batch, an Excel-saved ownership file",
     ["test_connector_conformance.py::test_wrong_typed_fields_never_crash_a_normaliser",
      "test_data_tolerance.py::test_a_sync_keeps_records_with_malformed_fields_and_reports_them",
      "test_data_tolerance.py::test_a_time_far_in_the_future_is_stored_as_seen_now_and_does_not_skew_risk",
      "test_data_tolerance.py::test_vendor_times_are_read_or_treated_as_absent_never_raised",
      "test_api.py::test_one_malformed_pushed_alert_is_refused_and_the_rest_of_the_batch_lands",
      "test_data_tolerance.py::test_the_ownership_file_is_read_however_excel_saved_it"]),
    ("Resilience", "A reported e-mail that cannot be read reliably (UTF-16, NUL bytes, no sender, damaged MIME) is never called safe",
     ["test_data_tolerance.py::test_a_message_that_cannot_be_read_reliably_is_never_called_safe",
      "test_data_tolerance.py::test_the_untouched_message_is_still_safe"]),
    ("Resilience", "Settings and policy documents checked field by field with a fix per problem; a stored unreadable policy entry fails safe",
     ["test_data_tolerance.py::test_unreadable_settings_stop_with_every_problem_not_a_traceback",
      "test_data_tolerance.py::test_a_misspelt_setting_name_is_reported_with_the_nearest_real_one",
      "test_data_tolerance.py::test_any_wrong_value_in_an_admin_document_is_rejected_with_a_reason_never_a_crash",
      "test_data_tolerance.py::test_an_autonomy_policy_with_a_wrong_type_is_not_saved_and_a_stored_one_fails_safe"]),
    ("Resilience", "Model output in any shape never breaks an answer, a deep analysis or a report plan",
     ["test_intelligence.py::test_grounded_answers_survive_any_shape_of_model_answer",
      "test_intelligence.py::test_planners_survive_any_shape_of_model_answer",
      "test_story.py::test_deep_analysis_survives_any_shape_of_model_answer"]),
    ("Operations", "Clean shutdown on SIGTERM; tool budgets shared across processes; long case and approval lists page",
     ["test_scheduler.py::test_the_scheduler_service_stops_cleanly_on_sigterm",
      "test_observability.py::test_stopping_the_server_writes_the_last_access_log_rows_first",
      "test_connectors.py::test_processes_calling_a_tool_split_its_request_budget",
      "test_api.py::test_case_and_action_lists_page_without_overlap"]),
    ("Operations", ("Windows host deployment: hash-checked install, settings never printed, crash restart, clean stop, "
                    "least-privilege folders, production defaults as the image, Windows locks match the image, "
                    "YARA on every host"),
     ["test_windows_deployment.py::test_the_settings_template_names_only_real_settings_and_holds_no_secret",
      "test_windows_deployment.py::test_the_launcher_sets_every_production_default_the_container_image_sets",
      "test_windows_deployment.py::test_the_windows_locks_are_hashed_and_run_the_containers_versions",
      "test_windows_deployment.py::test_the_settings_loader_follows_the_env_file_rules_and_prints_no_value",
      "test_windows_deployment.py::test_the_launcher_check_runs_the_configuration_check_with_the_settings_and_prints_no_value",
      "test_windows_deployment.py::test_the_launcher_restarts_a_process_that_exits_and_gives_up_at_its_limit",
      "test_windows_deployment.py::test_a_stop_request_ends_the_process_tree_and_the_launcher_without_a_restart",
      "test_windows_deployment.py::test_folder_permissions_give_the_service_account_only_its_right",
      "test_windows_deployment.py::test_starting_a_server_returns_when_the_starter_exits_not_when_the_server_does",
      "test_cli.py::test_cli_commands_never_change_the_schema_when_running_as_the_runtime_role",
      "test_phishing_engine.py::test_the_attachment_agent_scans_with_its_yara_rules_on_every_host"]),
    # ---------------------------------------------------------------- generalisation
    ("Generalisation", "Whole platform on a renamed organisation (other domain, people, hosts, IPs, suppliers): identical results",
     ["test_generalisation.py::test_renamed_estate_gives_structurally_identical_results",
      "test_generalisation.py::test_every_feature_produced_real_output_on_the_new_organisation"]),
    ("Generalisation", "No sample-estate names leak into outputs about the new organisation (stories, insights, answers, reports)",
     ["test_generalisation.py::test_no_original_names_leak_into_the_new_organisation"]),
    ("Generalisation", "Seeded variant estates (other organisations, people, machines, volumes) really differ and every feature follows the data",
     ["test_variants.py::test_variants_really_differ_from_the_built_in_estate", "test_variants.py::test_attack_story_follows_the_data",
      "test_variants.py::test_vulnerability_coverage_tracks_the_generated_gaps"]),
    ("Generalisation", "Phishing verdicts match labels on every estate's corpus; reports and answers never mention another estate",
     ["test_variants.py::test_phishing_verdicts_match_labels_on_every_corpus",
      "test_variants.py::test_reports_and_answers_never_mention_another_estate"]),
    # ---------------------------------------------------------------- CyberDome for NAM (CLAUDE.md §0.2)
    ("CyberDome (NAM)", "M0 product scope: the NAM scope offers only NAM's tools, jobs, routes, screens and report sections; the menu folds",
     ["test_scope.py::test_the_nam_scope_offers_only_nams_tools", "test_scope.py::test_the_inherited_jobs_are_not_scheduled_in_the_nam_scope",
      "test_scope.py::test_the_api_has_no_route_screen_or_job_of_an_inherited_module", "test_scope.py::test_reports_offer_only_sections_the_scope_has",
      "test_scope.py::test_the_phishing_engine_never_loads_outside_the_full_scope",
      "test_scope.py::test_the_side_menu_folds_through_the_click_allow_list_and_says_so_to_screen_readers"]),
    ("CyberDome (NAM)", "M1 Dome Connect: Forcepoint DLP, Silverfort, Trend Micro, Trellix ePO and the directory export page, resume and resolve one device across four tools (fake mode, placeholder APIs)",
     ["test_connector_nam_stack.py::test_streams_page_with_tokens_and_never_keep_one_between_syncs",
      "test_connector_nam_stack.py::test_every_endpoint_path_is_a_declared_setting_marked_to_be_confirmed",
      "test_connector_nam_stack.py::test_one_device_seen_by_four_tools_is_one_record",
      "test_connector_nam_stack.py::test_the_stack_adds_no_lookup_or_alert_kind_the_other_workflows_read_and_only_the_planned_actions"]),
    ("CyberDome (NAM)", "M2 tool health: silent agents, failed or late jobs, certificates, unmapped users - from the tools' own reports",
     ["test_controls_posture.py::test_what_the_tools_report_about_themselves_becomes_findings_with_a_next_step",
      "test_controls_posture.py::test_certificate_days_are_counted_from_the_tools_own_report_and_jobs_can_fail_or_run_late",
      "test_controls_posture.py::test_with_nothing_reported_health_says_so_and_never_invents_a_finding"]),
    ("CyberDome (NAM)", "M3 Dome Graph: every baseline device checked against each control; silent measured from the tool's own check-in",
     ["test_controls_posture.py::test_every_device_in_the_baseline_is_checked_against_each_control_that_applies",
      "test_controls_posture.py::test_a_device_a_tool_sees_that_the_directory_does_not_list_is_reported_not_counted",
      "test_controls_posture.py::test_silent_is_measured_from_the_tools_newest_check_in_not_from_the_clock",
      "test_controls_posture.py::test_a_device_a_tool_stops_listing_stops_counting_as_covered",
      "test_controls_posture.py::test_coverage_names_devices_on_every_estate_without_the_built_in_names"]),
    ("CyberDome (NAM)", "M4 data protection: computed disposition, destinations, never-automatic list, cases; sender text changes nothing",
     ["test_dlp.py::test_the_decision_table_escalates_closes_or_asks_a_person", "test_dlp.py::test_every_incident_becomes_one_alert_judged_once",
      "test_dlp.py::test_high_severity_and_privileged_senders_are_never_closed_automatically",
      "test_dlp.py::test_text_the_sender_wrote_never_changes_an_outcome_a_severity_or_a_fact",
      "test_dlp.py::test_the_same_story_holds_on_every_estate", "test_dlp_api.py::test_the_dlp_queue_runs_reads_and_takes_a_ruling_within_scope"]),
    ("CyberDome (NAM)", "M5 earned autonomy: shadow and recommend; decide refused; two-lead promotion; demotion on drift without a person",
     ["test_decisions.py::test_the_ai_may_escalate_alone_but_closes_only_with_the_computed_check_and_off_the_never_list",
      "test_decisions.py::test_promotion_needs_the_sample_the_agreement_and_a_second_lead",
      "test_decisions.py::test_the_decide_stage_is_refused_in_this_version_whatever_was_measured",
      "test_decisions.py::test_falling_agreement_demotes_without_a_person",
      "test_decisions.py::test_a_shift_in_what_the_ai_decides_demotes_even_while_it_agrees",
      "test_dlp.py::test_a_decision_without_a_valid_citation_or_outcome_falls_back_to_the_computed_path",
      "test_dlp.py::test_with_the_model_off_refused_or_failing_nothing_is_stored_and_the_figures_are_identical"]),
    ("CyberDome (NAM)", "M6 AI investigator: read-only look-ups from a fixed menu within a budget; rules plan without the model; findings cited",
     ["test_dlp_investigator.py::test_the_model_chooses_from_the_menu_and_everything_else_is_dropped",
      "test_dlp_investigator.py::test_look_ups_only_read", "test_dlp_investigator.py::test_the_time_budget_stops_the_look_ups",
      "test_dlp_investigator.py::test_without_the_model_the_platform_runs_its_own_checks_and_cites_every_finding",
      "test_dlp_investigator.py::test_the_sender_text_reaches_the_planner_only_inside_the_fence"]),
    ("CyberDome (NAM)", "M7 DLP rule changes: suggestions and classification-quality findings (OCR, EDM, fingerprints), preview, refusals, two leads, engineer, verification",
     ["test_dlp_tuning.py::test_the_noisy_rule_gets_a_suggestion_with_its_evidence_and_preview",
      "test_dlp_tuning.py::test_a_change_that_would_hide_what_must_be_seen_is_refused",
      "test_dlp_tuning.py::test_two_leads_an_engineer_and_a_check_that_it_took_effect",
      "test_dlp_tuning.py::test_scanned_images_and_number_patterns_become_classification_findings",
      "test_dlp_tuning.py::test_a_classification_change_is_checked_against_what_the_tool_reported",
      "test_dlp_tuning.py::test_an_exact_data_match_is_made_by_an_engineer_and_verified_from_the_configuration"]),
    ("CyberDome (NAM)", "M8 cross-tool cases: one case per person, severity from how many tools agree, actions recommended, text changes nothing",
     ["test_crosstool.py::test_the_phished_person_is_one_critical_case_where_four_tools_agree",
      "test_crosstool.py::test_two_tools_make_a_high_case_and_one_tool_alone_makes_none",
      "test_crosstool.py::test_a_rerun_adds_nothing_and_a_new_signal_joins_the_open_case",
      "test_crosstool.py::test_message_text_never_creates_or_changes_a_case", "test_crosstool.py::test_every_estate_joins_its_own_phished_person",
      "test_core_governance.py::test_containment_stays_with_two_people_whatever_a_policy_document_says"]),
    ("CyberDome (NAM)", "M10 Dome Score and CISO view: recomputable score, weights fixed as a baseline and changed by a re-baseline two leads approve, levers and movement from the factors, one document behind every surface",
     ["test_controls_posture.py::test_the_score_can_be_recomputed_from_the_factors_it_returns",
      "test_posture_weights.py::test_the_score_follows_the_weights_and_is_recomputable",
      "test_posture_weights.py::test_two_leads_change_the_weights_and_every_step_is_audited",
      "test_ciso.py::test_what_raises_the_score_most_is_each_reduction_weighted_by_its_domains_share",
      "test_ciso.py::test_the_brief_states_only_computed_figures", "test_ciso.py::test_the_cyberdome_reports_are_built_from_the_same_figures",
      "test_dlp_api.py::test_the_ciso_view_shows_the_figures_of_the_screens_behind_it"]),
    ("CyberDome (NAM)", "M11 change baseline: configuration snapshots where the tool exports them, planned / unplanned changes, score before and after",
     ["test_config_snapshots.py::test_only_tools_that_export_their_configuration_are_read_and_the_rest_say_so",
      "test_config_snapshots.py::test_a_change_made_outside_a_recorded_change_is_unplanned_and_shown_on_tool_health",
      "test_config_snapshots.py::test_a_recorded_change_is_planned_and_reports_the_posture_before_and_after",
      "test_config_snapshots.py::test_a_tool_that_cannot_be_read_never_stops_the_others"]),
    ("CyberDome (NAM)", "M12 Dome Comply: evidence per control, never 'compliant'; a person decides reportability; clocks from the catalogue; cited draft; audit pack",
     ["test_comply_pilot.py::test_controls_carry_computed_evidence_and_never_claim_compliance",
      "test_comply_pilot.py::test_the_catalogue_is_changed_by_two_people",
      "test_comply_pilot.py::test_a_person_decides_reportability_and_the_clocks_start_then",
      "test_comply_pilot.py::test_the_ai_draft_cites_the_facts_and_a_failing_model_falls_back",
      "test_comply_pilot.py::test_the_audit_pack_holds_controls_assessments_catalogue_and_the_trail"]),
    ("CyberDome (NAM)", "M13 pilot scorecard: KPIs measured from the records, baseline capture, lead-set targets, outage log",
     ["test_comply_pilot.py::test_the_pilot_kpis_are_measured_from_the_records",
      "test_comply_pilot.py::test_baseline_target_and_outages_drive_the_status", "test_comply_pilot.py::test_the_api_runs_comply_and_the_pilot"]),
    ("CyberDome (NAM)", "Pentest of the NAM surface: who decides, service keys, MFA, racing approvals, hostile documents, sender text, run serialisation, audit-pack readers",
     ["test_pentest_nam.py::test_only_a_lead_in_person_with_mfa_decides_what_the_ciso_and_the_regulator_see",
      "test_pentest_nam.py::test_racing_approvals_decide_once_and_leave_one_audit_event",
      "test_pentest_nam.py::test_a_regulatory_decision_takes_a_real_true_or_false",
      "test_pentest_nam.py::test_hostile_documents_and_values_are_refused_before_they_are_stored",
      "test_pentest_nam.py::test_text_a_sender_writes_never_becomes_the_destination_fact",
      "test_pentest_nam.py::test_a_manual_run_never_runs_beside_the_scheduled_one",
      "test_pentest_nam.py::test_the_audit_pack_goes_only_to_those_who_export_evidence",
      "test_pentest_nam.py::test_domain_scoped_people_get_no_cross_domain_nam_screen"]),
]

NOT_AUTOMATED = [
    ("Vendor connectors against NAM's real tenants", ("Each connector is built to the vendor's documented API and exercised on vendor-shaped "
     "fixtures through the same code. Real tenants need credentials: run *Preflight* per connector (Integrations screen).")),
    ("Other LLM providers with real keys (Azure OpenAI deployments API, Anthropic, self-hosted)", ("Azure AI Foundry is verified live "
     "with `--llm`; the other adapters are tested against the official request shapes with stubbed responses.")),
    ("Detonation on an isolated sandbox host / CAPEv2", ("Hardening and fail-closed behaviour are unit-tested in the engine suite; "
     "actual detonation needs the isolated host.")),
    ("Entra ID SSO login flow", "RS256/JWKS validation is tested with signed tokens; the browser SSO redirect needs an app registration."),
    ("Docker Compose deployment", "Compose file validated (YAML/services); images were not built in this environment."),
    ("Accuracy and latency on client data / volumes", "Measured on synthetic and public data only; shadow-mode metrics measure it in production."),
    ("NAM's tools against their real APIs (Forcepoint DLP, Silverfort, Trend Micro, Trellix ePO, Arcon, Cloudflare)",
     ("The five NAM connectors run in fake mode on placeholder paths and shapes (CLAUDE.md §0.4b); each needs the vendor's "
     "documentation for NAM's installed version, then preflight against the tenant. Arcon, Cloudflare and the SIEM / SOAR are not built.")),
    ("NAM's control catalogue and regulatory deadlines", ("The SEBI CSCRF / DPDP / CERT-In catalogue is a draft for NAM's compliance "
     "team to validate; deadlines other than the deck's CERT-In 6 hours are not set, and that one is marked 'to verify'.")),
]


def run_pytest(tests: list[str], extra_env: dict[str, str] | None = None) -> dict[str, str]:
    xml = Path(tempfile.mkdtemp()) / "results.xml"
    ids = sorted({T + t for t in tests})
    env = {**os.environ, **(extra_env or {})}
    # the test ids go in an argument file: on Windows a command line holding several hundred of them is too long
    argfile = xml.parent / "tests.txt"
    argfile.write_text("\n".join(ids), encoding="utf-8")
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}", f"@{argfile}"],
                   cwd=ROOT, env=env, check=False)
    res: dict[str, list[str]] = defaultdict(list)
    root = ET.parse(xml).getroot()  # nosec B314 - our own pytest junit output, local temp file
    shutil.rmtree(xml.parent, ignore_errors=True)
    for tc in root.iter("testcase"):
        cls, name = tc.get("classname", ""), tc.get("name", "").split("[")[0]
        key = cls.replace("soc_platform.tests.", "").split(".")[0] + ".py::" + name
        outcome = "fail" if tc.find("failure") is not None or tc.find("error") is not None else \
            "skip" if tc.find("skipped") is not None else "pass"
        res[key].append(outcome)
    return {k: ("fail" if "fail" in v else "skip" if all(o == "skip" for o in v) else "pass") for k, v in res.items()}


def run_evaluations() -> list[tuple[str, str, bool]]:
    out = []
    py = sys.executable

    def js(cmd):
        p = subprocess.run([py, *cmd], cwd=ROOT, capture_output=True, text=True, check=False,
                           # the evaluations measure the inherited modules (full scope); the scripts import the package
                           env={**os.environ, "PYTHONIOENCODING": "utf-8", "SOC_PRODUCT_SCOPE": "full",
                                "PYTHONPATH": str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", "")})
        txt = p.stdout[p.stdout.find("{"):]
        return json.loads(txt)
    e = js(["scripts/eval_phishing.py"])["heuristic"]
    out.append(("Labelled phishing corpus", f"{e['labelled']} messages, detection {e['detection_rate']:.0%}, false positives {e['false_positive_rate']:.0%}",
                e["detection_rate"] == 1.0 and e["false_positive_rate"] == 0.0))
    i = js(["scripts/eval_identity_resolution.py", "300", "5"])
    out.append(("Identity resolution stress test (300 people)", f"false merges {i['false_merges']}, split rate {i['split_rate']:.1%}, phantom built-ins {i['phantom_builtin_identities']}",
                i["false_merges"] == 0 and i["split_rate"] <= 0.02 and i["phantom_builtin_identities"] == 0))
    a = js(["scripts/eval_resolution_at_scale.py", "400", "7"])
    out.append(("Asset resolution stress test (400 hosts)", f"false merges {a['false_merges']}, split rate {a['split_rate']:.1%}, unresolved {a['unresolved_rate']:.1%}",
                a["false_merges"] == 0))
    return out


def llm_env() -> dict[str, str]:
    """SOC_LLM_* from the environment, else from the repository's .env (values never printed)."""
    env = {k: v for k, v in os.environ.items() if k.startswith("SOC_LLM_")}
    if "SOC_LLM_PROVIDER" not in env and (ROOT / ".env").is_file():
        for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
            k, sep, v = line.partition("=")
            if sep and k.strip().startswith("SOC_LLM_"):
                env[k.strip()] = v.split(" #")[0].strip()
    return env


def _webhook_receiver():
    """A local stand-in for a Teams/Slack incoming webhook: accepts every POST (the tour only needs it to answer)."""
    import http.server
    import threading

    class Hook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def run_browser_tour(with_llm: bool = False, shots: Path | None = None, scope: str = "full") -> tuple[bool, str]:
    """Tour into a temporary folder (docs/screenshots is only refreshed deliberately, via SOC_SHOTS). ``scope``: the
    product scope the server runs in - ``full`` drives tour.js (every inherited screen), ``nam`` drives tour_nam.js
    (the CyberDome screens). The server is told its scope explicitly: the build's default is ``nam``."""
    tour = ROOT / "scripts" / "ui_tour"
    if not (tour / "node_modules" / "axe-core").exists():
        npm = shutil.which("npm") or shutil.which("npm.cmd")
        if npm is None:
            raise RuntimeError("npm is required for the browser tour")
        subprocess.run([npm, "install", "--silent", "--no-audit", "--no-fund"], cwd=tour, check=True)  # nosec B603 - fixed argv
    tmp = Path(tempfile.mkdtemp())
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    hook = _webhook_receiver()                   # the Notifications card then shows a real channel and deliveries
    env = {**os.environ, "SOC_NOTIFY_WEBHOOKS": f"teams|http://127.0.0.1:{hook.server_port}/hook", "SOC_AUTH_MODE": "dev", "SOC_DEV_JWT_SECRET": "verify-" + os.urandom(16).hex(), "SOC_ENVIRONMENT": "dev",
           "SOC_DATABASE_URL": f"sqlite:///{tmp / 'soc.db'}", "SOC_ORG_DOMAINS": "acme-demo.com",
           "SOC_REPORT_OUTPUT_DIR": str(tmp / "reports"), "SOC_RAW_PAYLOAD_DIR": str(tmp / "raw"),
           # the real scheduler runs (heartbeat, so /health says "running") but its first job pass is a day away: the tour
           # drives every pipeline itself, and background jobs would move its figures under the screen-vs-API check
           "SOC_EMBEDDED_SCHEDULER": "1", "SOC_SCHEDULER_START_DELAY": "86400", "SOC_PRODUCT_SCOPE": scope,
           "SOC_CONNECTORS_CONFIG": str(ROOT / "config" / "connectors.yaml"),
           **(llm_env() if with_llm else {"SOC_LLM_PROVIDER": "none"})}
    shots = shots or tmp / "shots"
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "soc_platform.api.app:app", "--host", "127.0.0.1", "--port", str(port)],
                              cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2)  # nosec B310 - fixed local http URL
                break
            except OSError:
                time.sleep(1)
        p = subprocess.run(["node", "tour.js" if scope == "full" else "tour_nam.js"], cwd=tour, env={**os.environ, "SOC_BASE": f"http://127.0.0.1:{port}", "SOC_SHOTS": str(shots)},
                           capture_output=True, text=True, check=False)
        if not (shots / "tour-result.json").exists():   # the tour died: show why instead of a missing-file error
            return False, "tour crashed: " + ((p.stderr or "") + (p.stdout or ""))[-1500:]
        res = json.loads((shots / "tour-result.json").read_text())
        ok = p.returncode == 0 and not res["problems"]
        detail = (("LLM on - " if with_llm else "") + f"scope {scope}: {res['screenshots']} screenshots, layout audited at {', '.join(map(str, res['audited_widths']))} px in light + dark, "
                  "every KPI / badge / tab count on screen cross-checked against the API; "
                  f"problems: {len(res['problems'])}" + ("" if ok else " - " + "; ".join(res["problems"][:5])))
        return ok, detail
    finally:
        server.terminate()
        server.wait(timeout=20)
        hook.shutdown()
        if shots.resolve().is_relative_to(tmp.resolve()):     # screenshots kept only when the caller chose a folder
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            shutil.rmtree(tmp / "reports", ignore_errors=True)
            for f in tmp.glob("soc.db*"):
                for _ in range(20):          # Windows: the server's file handle closes a moment after it exits
                    try:
                        f.unlink(missing_ok=True)
                        break
                    except PermissionError:
                        time.sleep(0.5)
                else:
                    print(f"note: {f} is still in use; left for the OS to clean up", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--browser", action="store_true")
    ap.add_argument("--engine", action="store_true")
    ap.add_argument("--live", action="store_true", help="also run the live public-feed tests (network)")
    ap.add_argument("--llm", action="store_true", help="also run the live LLM tests and the browser tour with the configured LLM (costs tokens)")
    args = ap.parse_args()
    started = datetime.now(UTC)
    tests = sorted({t for _, _, ts in FEATURES for t in ts})
    results = run_pytest(tests, {**({"SOC_LIVE_TESTS": "1"} if args.live else {}), **({"SOC_LIVE_LLM": "1"} if args.llm else {})})
    missing = [t for t in tests if t not in results]
    evals = run_evaluations()
    browser = run_browser_tour(with_llm=args.llm) if args.browser else None
    browser_nam = run_browser_tour(with_llm=args.llm, scope="nam") if args.browser else None
    engine = None
    if args.engine:
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "soc_platform/domains/phishing/tests/unit",
                            "soc_platform/domains/phishing/tests/integration"],
                           cwd=ROOT, capture_output=True, text=True, check=False)
        engine = (p.returncode == 0, (p.stdout.strip().splitlines() or ["no output"])[-1])

    rows, counts = [], defaultdict(int)
    inherited = {"Phishing", "Vulnerability", "Attack story"}           # off in the NAM scope (core/scope.py)
    ordered = sorted(FEATURES, key=lambda f: (f[0] != "CyberDome (NAM)", f[0] in inherited))
    for area, feat, ts in ordered:
        area = f"Inherited module, off in the NAM scope: {area}" if area in inherited else area
        outs = [results.get(t, "missing") for t in ts]
        status = ("FAILED" if "fail" in outs or "missing" in outs else
                  "not run (opt-in)" if all(o == "skip" for o in outs) else "VERIFIED")
        counts[status] += 1
        ev = "<br>".join(f"{'✅' if results.get(t) == 'pass' else '⏭️' if results.get(t) == 'skip' else '❌'} `{t}`" for t in ts)
        rows.append((area, feat, status, ev))

    md = ["# Feature verification - CyberDome for NAM", "",
          ("CyberDome's own features come first; then the platform core NAM runs on; the inherited modules switched off in "
          "the NAM scope are listed last, because their tests still run on every build."), "",
          (f"Generated by `python scripts/verify_features.py{' --browser' if args.browser else ''}{' --engine' if args.engine else ''}{' --live' if args.live else ''}{' --llm' if args.llm else ''}` "
          f"on {started:%Y-%m-%d %H:%M} UTC. Re-run it any time; every row names the tests that prove it."), "",
          "## Summary", "", "| Check | Result |", "|---|---|",
          f"| Features verified by automated tests | **{counts['VERIFIED']} of {len(FEATURES)}**"
          + (f" ({counts['FAILED']} failed)" if counts["FAILED"] else "")
          + (f" · {counts['not run (opt-in)']} opt-in (network / LLM) not run" if counts["not run (opt-in)"] else "") + " |",
          (f"| Tests mapped to features, executed | {sum(1 for v in results.values() if v != 'skip')} run, "
          f"{sum(1 for v in results.values() if v == 'fail')} failed |")]
    for name, detail, ok in evals:
        md.append(f"| {name} | {'✅' if ok else '❌'} {detail} |")
    if browser:
        md.append(f"| Browser tour (real server + browser, every screen, 4 roles) | {'✅' if browser[0] else '❌'} {browser[1]} |")
    if browser_nam:
        md.append(f"| Browser tour, NAM scope (every CyberDome screen, flows, XSS probe, scoped sign-in, 5 widths) | "
                  f"{'✅' if browser_nam[0] else '❌'} {browser_nam[1]} |")
    if engine:
        md.append(f"| Phishing ML engine suite | {'✅' if engine[0] else '❌'} {engine[1]} |")
    if missing:
        md.append(f"| Mapped tests not found | ❌ {', '.join(missing)} |")
    area = None
    for a, feat, status, ev in rows:
        if a != area:
            md += ["", f"## {a}", "", "| Feature | Status | Evidence (tests) |", "|---|---|---|"]
            area = a
        md.append(f"| {feat} | {'✅ ' if status == 'VERIFIED' else '❌ ' if status == 'FAILED' else '⏭️ '}{status} | {ev} |")
    md += ["", "## What automated verification cannot prove", "",
           "These need NAM's environment or credentials; the platform is built for them but they have not been exercised here.", "",
           "| Item | Status |", "|---|---|"] + [f"| {a} | {b} |" for a, b in NOT_AUTOMATED]
    OUT.write_text("\n".join(md) + "\n", encoding="utf-8")
    ok = counts["FAILED"] == 0 and all(e[2] for e in evals) and (browser is None or browser[0]) and (browser_nam is None or browser_nam[0]) and (engine is None or engine[0]) and not missing
    print(f"{counts['VERIFIED']}/{len(FEATURES)} features verified; evaluations {'ok' if all(e[2] for e in evals) else 'FAILED'}"
          + (f"; browser {'ok' if browser[0] else 'FAILED'}" if browser else "")
          + (f"; NAM tour {'ok' if browser_nam[0] else 'FAILED'}" if browser_nam else "") + f" -> {OUT}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
