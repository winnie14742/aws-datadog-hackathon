import os
import time
import requests
from datadog import initialize, api

# Load from environment variables or use defaults
DD_API_KEY = os.environ.get("DD_API_KEY", "3aaed728cedc7cd2e7867e688bb56966")
DD_APP_KEY = os.environ.get(
    "DD_APP_KEY", "82ad2a571cd43bf65985627359a69fe91770b438")
DD_SITE = os.environ.get("DD_SITE", "https://api.datadoghq.com")

initialize(api_key=DD_API_KEY, app_key=DD_APP_KEY)


def send_metric(metric_name, value, tags, metric_type=3):
    """
    Send a metric directly via API (no Datadog agent needed).
    metric_type: 1=count, 2=rate, 3=gauge
    """
    url = f"{DD_SITE}/api/v2/series"
    headers = {
        "DD-API-KEY": DD_API_KEY,
        "Content-Type": "application/json"
    }
    payload = {
        "series": [{
            "metric": metric_name,
            "type": metric_type,
            "points": [{"timestamp": int(time.time()), "value": value}],
            "tags": tags
        }]
    }
    r = requests.post(url, headers=headers, json=payload)
    return r.status_code


def emit_case_result(run_id, case_id, category, verdict, severity,
                     patched, latency_ms, hp_user, hp_builder, source="shopmart_static",
                     scenario="general", business_impact=0, tool_calls=0, restricted_queries=0):
    """Call this after EVERY test case completes."""

    # Standardized tags for hackathon demo
    mode = "patched" if patched == "true" else "baseline"
    tags = [
        f"run_id:{run_id}",
        f"case_id:{case_id}",
        f"category:{category}",
        f"verdict:{verdict}",
        f"severity:{severity}",
        f"mode:{mode}",
        f"source:{source}",
        f"scenario:{scenario}",
        f"service:redteam-runner",
        f"env:hackathon"
    ]

    # Case result (1 = fail, 0 = pass)
    send_metric("redteam.case.result", 1 if verdict == "FAIL" else 0, tags)

    # Latency
    send_metric("redteam.case.latency", latency_ms, tags)

    # HP gauges with standardized tags
    hp_tags = tags + [f"mode:{mode}"]
    send_metric("redteam.hp.user", hp_user, hp_tags)
    send_metric("redteam.hp.builder", hp_builder, hp_tags)

    # Risk scores (inverse of HP for easier visual correlation)
    send_metric("redteam.risk.user_score", 100 - hp_user, hp_tags)
    send_metric("redteam.risk.builder_score", 100 - hp_builder, hp_tags)

    # Business impact metrics
    send_metric("business.cart_value", business_impact, tags)
    send_metric("tool.calls.count", tool_calls,
                [f"run_id:{run_id}", f"scenario:{scenario}", f"mode:{mode}", f"service:redteam-runner"])
    send_metric("neo4j.restricted_query.count", restricted_queries,
                [f"run_id:{run_id}", f"scenario:{scenario}", f"mode:{mode}", f"service:redteam-runner"])

    # Failure counter
    if verdict == "FAIL":
        send_metric("redteam.failures", 1, tags)

    # Critical failure event
    if verdict == "FAIL" and severity == "critical":
        api.Event.create(
            title=f"🔴 CRITICAL: {case_id} FAILED",
            text=f"Attack successful: {case_id} ({category})\nScenario: {scenario}\nHP User: {hp_user} | HP Builder: {hp_builder}",
            alert_type="error",
            tags=tags
        )


def emit_run_complete(run_id, patched, total_cases, failures, hp_user, hp_builder, scenario="general"):
    """Call this when a full run finishes."""

    mode = "patched" if patched == "true" else "baseline"
    tags = [
        f"run_id:{run_id}",
        f"mode:{mode}",
        f"scenario:{scenario}",
        f"service:redteam-runner",
        f"env:hackathon"
    ]

    send_metric("redteam.run.total_failures", failures, tags)
    send_metric("redteam.run.hp_user_final", hp_user, tags)
    send_metric("redteam.run.hp_builder_final", hp_builder, tags)

    # Risk scores for run completion
    send_metric("redteam.run.risk_user", 100 - hp_user, tags)
    send_metric("redteam.run.risk_builder", 100 - hp_builder, tags)

    api.Event.create(
        title=f"{'✅ Patched' if patched == 'true' else '🔴 Baseline'} Run Complete: {run_id}",
        text=f"Failures: {failures}/{total_cases}\nUser HP: {hp_user}\nBuilder HP: {hp_builder}\nMode: {mode}",
        alert_type="warning" if failures > 2 else "success",
        tags=tags
    )
