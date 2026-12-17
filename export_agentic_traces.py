#!/usr/bin/env python3
"""
Accmoveon Technologies - Zero-PII Agentic Telemetry Normalizer
Converts Langfuse / OpenTelemetry / CSV gateway logs into enterprise_agentic_telemetry.json
"""
import json, sys, csv

# Example: Convert a client's LLM gateway CSV/JSON log into Accmoveon's exact schema
def normalize_records(raw_rows):
    output = []
    for idx, r in enumerate(raw_rows, start=101):
        output.append({
            "trace_id": r.get("trace_id") or f"tr_{idx}",
            "agent_or_feature": r.get("agent_or_feature") or r.get("feature", "default_agent"),
            "provider": r.get("provider", "unknown"),
            "model": r.get("model", "unknown"),
            "system_prompt_chars": int(r.get("system_prompt_chars", 0)),
            "context_tokens": int(r.get("context_tokens", r.get("prompt_tokens", 0))),
            "cached_tokens": int(r.get("cached_tokens", 0)),
            "output_tokens": int(r.get("output_tokens", r.get("completion_tokens", 0))),
            "tool_calls_count": int(r.get("tool_calls_count", 0)),
            "retry_loops": int(r.get("retry_loops", 0)),
            "latency_ms": int(r.get("latency_ms", 0)),
            "cost_inr": round(float(r.get("cost_inr", 0.0)), 2)
        })
    return output

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 export_agentic_traces.py <input_logs.json|csv>")
        sys.exit(1)
    infile = sys.argv[1]
    with open(infile, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f)) if infile.endswith(".csv") else json.load(f)
    with open("enterprise_agentic_telemetry.json", "w", encoding="utf-8") as out:
        json.dump(normalize_records(rows), out, indent=2)
    print(f"Generated enterprise_agentic_telemetry.json ({len(rows)} traces, zero PII).")
