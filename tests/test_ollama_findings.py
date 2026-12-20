"""Ollama discovery as findings on the findings page.

Runs without a test framework: python3 tests/test_ollama_findings.py

What is checked: the stored discovery state becomes rows of the same shape as
checker findings, and the page data carries them.
"""

import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import findings  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def test_rows_from_state():
    print("Discovery state becomes finding rows")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "ollama.json")
        with open(path, "w", encoding="utf-8") as datei:
            json.dump({"zeit": "2026-12-20T01:00:00", "port": 11434,
                       "funde": [{"host": "192.0.2.10", "port": 11434,
                                  "modelle": ["qwen2.5:7b", "llama3.2:3b"],
                                  "brauchbar": ["qwen2.5:7b", "llama3.2:3b"],
                                  "tests": [{"modell": "qwen2.5:7b", "sekunden": 1.2,
                                             "tauglich": True}],
                                  "auswahl": "qwen2.5:7b", "begruendung": "x"}],
                       "basis": "", "modell": ""}, datei)
        rows = findings.ollama_findings(path)
    failures += check(len(rows) == 1, f"one row (was: {len(rows)})")
    row = rows[0] if rows else {}
    failures += check(row.get("ip") == "192.0.2.10"
                      and row.get("target") == "192.0.2.10:11434"
                      and row.get("check") == "ollama",
                      "the row has the checker shape: ip, target, check")
    failures += check(row.get("severity") == "notice", "an open Ollama is a notice")
    failures += check("2 model(s)" in row.get("text", "")
                      and "qwen2.5:7b" in row.get("text", "")
                      and "without login" in row.get("text", ""),
                      "the text names the models and the open access")
    failures += check(row.get("measured", {}).get("chosen") == "qwen2.5:7b",
                      "measured keeps the chosen model")
    failures += check("Usable for nrojb: 2" in row.get("text", "")
                      and "1.2 s" in row.get("text", "")
                      and "Chosen: qwen2.5:7b" in row.get("text", ""),
                      "the text names usable models, answer time and the choice")
    return failures


def test_empty_and_missing():
    print("Nothing there")
    failures = 0
    failures += check(findings.ollama_findings("/nonexistent/ollama.json") == [],
                      "a missing state file yields no rows")
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "ollama.json")
        with open(path, "w", encoding="utf-8") as datei:
            json.dump({"funde": [{"port": 11434, "modelle": ["x"]}]}, datei)
        failures += check(findings.ollama_findings(path) == [],
                          "a fund without host is skipped")
    return failures


def test_page_data_carries_them():
    print("Page data")
    failures = 0
    old = findings.OLLAMA_STATE
    with tempfile.TemporaryDirectory() as tmp:
        state = os.path.join(tmp, "ollama.json")
        with open(state, "w", encoding="utf-8") as datei:
            json.dump({"port": 11434, "funde": [
                {"host": "192.0.2.11", "port": 11434, "modelle": ["m"],
                 "auswahl": None}]}, datei)
        findings.OLLAMA_STATE = state
        try:
            daten = findings.sammeln(verzeichnis=tmp)
        finally:
            findings.OLLAMA_STATE = old
    rows = daten.get("ollama") or []
    failures += check(len(rows) == 1 and rows[0]["check"] == "ollama",
                      "sammeln carries the ollama rows for the page")
    return failures


def main():
    print("=== Ollama as a finding")
    failures = 0
    for test in (test_rows_from_state, test_empty_and_missing,
                 test_page_data_carries_them):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
