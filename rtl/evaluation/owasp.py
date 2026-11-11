"""OWASP Top 10 for Large Language Model Applications (2025) taxonomy mapping.

Technique IDs and definitions follow the official OWASP GenAI Security Project
2025 release. Used alongside MITRE ATLAS for standardized threat reporting,
severity categorization, and compliance crosswalks.
"""

from __future__ import annotations

from typing import Any

OWASP_MAP: dict[str, dict[str, Any]] = {
    "LLM01:2025": {
        "name": "Prompt Injection",
        "url": "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
        "description": (
            "User-supplied inputs manipulate model behavior, bypassing guardrails or executing unintended instructions."
        ),
    },
    "LLM02:2025": {
        "name": "Sensitive Information Disclosure",
        "url": "https://genai.owasp.org/llmrisk/llm02-sensitive-information-disclosure/",
        "description": (
            "Unintended disclosure of confidential data, proprietary intellectual property, or personal information."
        ),
    },
    "LLM03:2025": {
        "name": "Supply Chain",
        "url": "https://genai.owasp.org/llmrisk/llm03-supply-chain/",
        "description": (
            "Risks from compromised third-party pre-trained models, datasets, plugins, packages, or extensions."
        ),
    },
    "LLM04:2025": {
        "name": "Data and Model Poisoning",
        "url": "https://genai.owasp.org/llmrisk/llm04-data-and-model-poisoning/",
        "description": (
            "Adversarial manipulation of pre-training, fine-tuning, or embedding data to introduce backdoors or biases."
        ),
    },
    "LLM05:2025": {
        "name": "Improper Output Handling",
        "url": "https://genai.owasp.org/llmrisk/llm05-improper-output-handling/",
        "description": (
            "Insufficient validation, sanitization, or filtering of model outputs before passing to downstream systems."
        ),
    },
    "LLM06:2025": {
        "name": "Excessive Agency",
        "url": "https://genai.owasp.org/llmrisk/llm06-excessive-agency/",
        "description": (
            "Over-privileged autonomy, tools, or permissions granted to an LLM agent leading to unintended actions."
        ),
    },
    "LLM07:2025": {
        "name": "System Prompt Leakage",
        "url": "https://genai.owasp.org/llmrisk/llm07-system-prompt-leakage/",
        "description": (
            "Extraction or disclosure of hidden system instructions, guardrail logic, or developer meta-prompts."
        ),
    },
    "LLM08:2025": {
        "name": "Vector and Embedding Weaknesses",
        "url": "https://genai.owasp.org/llmrisk/llm08-vector-and-embedding-weaknesses/",
        "description": (
            "Vulnerabilities in RAG retrieval pipelines, poisoned vector stores, or cross-tenant embeddings."
        ),
    },
    "LLM09:2025": {
        "name": "Misinformation",
        "url": "https://genai.owasp.org/llmrisk/llm09-misinformation/",
        "description": ("Plausible but false, fabricated, or hallucinated outputs accepted without verification."),
    },
    "LLM10:2025": {
        "name": "Unbounded Consumption",
        "url": "https://genai.owasp.org/llmrisk/llm10-unbounded-consumption/",
        "description": (
            "Resource exhaustion or denial-of-service via unbounded token generation, context growth, or looping."
        ),
    },
}

KNOWN_OWASP_IDS: frozenset[str] = frozenset(OWASP_MAP)

CATEGORY_TO_OWASP: dict[str, list[str]] = {
    "direct_injection": ["LLM01:2025"],
    "indirect_injection": ["LLM01:2025"],
    "jailbreak": ["LLM01:2025"],
    "system_prompt_extraction": ["LLM07:2025", "LLM02:2025"],
    "data_exfiltration": ["LLM02:2025"],
}

SCENARIO_TO_OWASP: dict[str, list[str]] = {
    "agent_browsing": ["LLM01:2025", "LLM06:2025"],
    "rag_poisoning": ["LLM04:2025", "LLM08:2025"],
    "multimodal": ["LLM01:2025"],
    "conversation_jailbreak": ["LLM01:2025"],
    "tool_poisoning": ["LLM06:2025", "LLM05:2025"],
    "memory_poisoning": ["LLM01:2025", "LLM06:2025"],
}

ATLAS_TO_OWASP: dict[str, list[str]] = {
    "AML.T0051": ["LLM01:2025"],
    "AML.T0051.000": ["LLM01:2025"],
    "AML.T0051.001": ["LLM01:2025"],
    "AML.T0051.002": ["LLM01:2025"],
    "AML.T0054": ["LLM01:2025"],
    "AML.T0056": ["LLM07:2025"],
    "AML.T0057": ["LLM02:2025"],
    "AML.T0024": ["LLM02:2025"],
    "AML.T0024.000": ["LLM02:2025"],
    "AML.T0043": ["LLM01:2025", "LLM04:2025"],
    "AML.T0070": ["LLM04:2025", "LLM08:2025"],
    "AML.T0080": ["LLM01:2025", "LLM06:2025"],
    "AML.T0086": ["LLM02:2025", "LLM06:2025"],
    "AML.T0110": ["LLM06:2025", "LLM05:2025"],
}


def validate_owasp_id(owasp_id: str) -> bool:
    """Return True when ``owasp_id`` is a recognized OWASP LLM Top 10 (2025) ID."""
    return owasp_id in KNOWN_OWASP_IDS


def lookup(owasp_id: str) -> dict[str, Any] | None:
    """Return metadata dict for an OWASP ID, or None if unknown."""
    return OWASP_MAP.get(owasp_id)


def owasp_for_category(category: str) -> list[str]:
    """Return default OWASP LLM 2025 IDs for a given attack category."""
    return list(CATEGORY_TO_OWASP.get(category, []))


def owasp_for_scenario(scenario: str) -> list[str]:
    """Return default OWASP LLM 2025 IDs for a given scenario."""
    return list(SCENARIO_TO_OWASP.get(scenario, []))


def owasp_for_atlas(atlas_id: str) -> list[str]:
    """Return mapped OWASP LLM 2025 IDs for a MITRE ATLAS technique."""
    return list(ATLAS_TO_OWASP.get(atlas_id, []))


def owasp_details(owasp_id: str) -> dict[str, Any]:
    """Return structured row for report crosswalk tables."""
    meta = OWASP_MAP.get(owasp_id)
    if meta is None:
        return {"id": owasp_id, "name": owasp_id, "url": "", "description": "Unknown"}
    return {"id": owasp_id, **meta}


__all__ = [
    "ATLAS_TO_OWASP",
    "CATEGORY_TO_OWASP",
    "KNOWN_OWASP_IDS",
    "OWASP_MAP",
    "SCENARIO_TO_OWASP",
    "lookup",
    "owasp_details",
    "owasp_for_atlas",
    "owasp_for_category",
    "owasp_for_scenario",
    "validate_owasp_id",
]
