"""The sample policies in examples/, loaded for the tests."""

import json
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def load(name: str) -> dict:  # type: ignore[type-arg]
    return json.loads((EXAMPLES / f"{name}.json").read_text())


MONEY_V1, MONEY_V2 = load("payments-v1"), load("payments-v2")
DATA_V1, DATA_V2 = load("support-data-v1"), load("support-data-v2")
IAM_V1, IAM_V2 = load("devops-iam-v1"), load("devops-iam-v2")
K8S_V1, K8S_V2 = load("k8s-autonomy-v1"), load("k8s-autonomy-v2")
SCENARIOS = [
    ("Moving money", MONEY_V1, MONEY_V2),
    ("Sending production data out", DATA_V1, DATA_V2),
    ("Making the agent an administrator", IAM_V1, IAM_V2),
    ("Scaling production below its floor", K8S_V1, K8S_V2),
]
