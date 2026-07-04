"""
Eval harness.

Runs the full pipeline against the labeled test set in eval/labeled/test_alerts.json
and computes precision, recall, and false-positive rate. Writes a scored result
file to eval/results/ and optionally persists the run to the eval_runs table.
"""

from __future__ import annotations

import json
from pathlib import Path


LABELED_PATH = Path(__file__).parent / "labeled" / "test_alerts.json"
RESULTS_DIR = Path(__file__).parent / "results"


def load_labeled_alerts(path: Path = LABELED_PATH) -> list[dict]:
    """Load and return the labeled alert list from the JSON file."""
    raise NotImplementedError


def score_run(predictions: list[dict], ground_truth: list[dict]) -> dict:
    """
    Compute precision, recall, and false_positive_rate from predictions
    vs. ground_truth labels. Returns a metrics dict.
    """
    raise NotImplementedError


async def run_eval(model_name: str, prompt_version: str) -> dict:
    """
    Run the full pipeline over the labeled set, score results, write to
    eval/results/<timestamp>_<model_name>.json, and return the metrics dict.
    """
    raise NotImplementedError
