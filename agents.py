import os
import re
import time
import logging
from typing import Dict, Any, Callable
from crewai import LLM, Agent, Crew, Task
from dotenv import load_dotenv
import requests
from static_analyzer import HybridStaticAnalyzer, HybridAnalysisResult

load_dotenv()

logger = logging.getLogger("DevAgent.Agents")

# CrewAI emits a prompt-cache marker that Groq rejects with:
# "property 'cache_breakpoint' is unsupported"
# Strip that field before request creation to keep compatibility.
try:
    from crewai.llms import cache as crewai_cache

    def _compatible_mark_cache_breakpoint(message):
        if isinstance(message, dict):
            return {
                key: value
                for key, value in message.items()
                if key != getattr(crewai_cache, "CACHE_BREAKPOINT_KEY", "cache_breakpoint")
            }
        return message

    crewai_cache.mark_cache_breakpoint = _compatible_mark_cache_breakpoint
    crewai_cache.strip_cache_breakpoint = lambda message: (
        message.pop(getattr(crewai_cache, "CACHE_BREAKPOINT_KEY", "cache_breakpoint"), None)
        if isinstance(message, dict)
        else None
    )
except Exception:
    pass


# Function to build LLMs dynamically with Groq model fallbacks
def build_llm(model_name: str = "groq/llama-3.1-8b-instant"):
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise ValueError("GROQ_API_KEY is missing in environment variables.")

    return LLM(
        model=model_name,
        api_key=api_key,
        temperature=0.2,
        max_retries=2,
        timeout=120,
    )


def is_transient_error(error: Exception) -> bool:
    error_str = str(error).upper()
    return any(
        token in error_str
        for token in [
            "503",
            "429",
            "RATELIMITERROR",
            "RATE_LIMIT_EXCEEDED",
            "TOKENS PER MINUTE",
            "TPM",
            "RESOURCE_EXHAUSTED",
            "UNAVAILABLE",
            "RATE LIMIT",
            "QUOTA EXCEEDED",
            "HIGH DEMAND",
            "OVERLOADED",
        ]
    )

def get_available_groq_models() -> list[str]:
    """Fetches active models available on your Groq API key, ordered by reliability/TPM."""
    preferred = [
        "groq/llama-3.1-8b-instant",
        "groq/llama-3.3-70b-versatile",
        "groq/openai/gpt-oss-120b",
        "groq/openai/gpt-oss-20b",
    ]
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        return preferred

    try:
        resp = requests.get(
            "https://api.groq.com/openai/v1/models",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=5,
        )
        if resp.status_code == 200:
            live_ids = {f"groq/{m['id']}" for m in resp.json().get("data", [])}
            valid_preferred = [m for m in preferred if m in live_ids]
            # Include any other active llama/gpt-oss models if preferred ones aren't matched
            others = sorted(
                m for m in live_ids
                if m not in valid_preferred and any(k in m for k in ("llama", "gpt-oss", "gemma"))
            )
            if valid_preferred or others:
                return valid_preferred + others
    except Exception:
        pass

    return preferred

def _call_with_backoff(fn: Callable, max_retries: int = 3, initial_delay: int = 4):
    """Executes any LLM/Task callable with smart Groq wait-time parsing and exponential backoff."""
    for attempt in range(max_retries):
        try:
            return fn()
        except Exception as e:
            if is_transient_error(e) and attempt < max_retries - 1:
                err_msg = str(e)
                match = re.search(r"try again in\s+(\d+(?:\.\d+)?)s", err_msg, re.IGNORECASE)
                if match:
                    sleep_time = float(match.group(1)) + 1.5
                else:
                    sleep_time = initial_delay * (2 ** attempt)

                print(
                    f"\n[API Rate Limit/TPM] Waiting {sleep_time:.1f}s before retry... "
                    f"(Attempt {attempt + 1}/{max_retries})"
                )
                time.sleep(sleep_time)
                continue
            raise e


# Helper function to execute crew.kickoff safely with exponential backoff
def execute_crew_safely(crew_instance: Crew, max_retries: int = 3, initial_delay: int = 5):
    return _call_with_backoff(crew_instance.kickoff, max_retries=max_retries, initial_delay=initial_delay)


# Hybrid Pipeline: Runs AST + Bandit first, then executes CrewAI Agents
def run_devagent_hybrid_audit(code_to_analyze: str, filename: str = "submitted_code.py") -> Dict[str, Any]:
    analyzer = HybridStaticAnalyzer()
    static_res: HybridAnalysisResult = analyzer.analyze(code_to_analyze, filename=filename)
    static_context_md = static_res.to_prompt_context()

    # Short-circuit gracefully on empty/whitespace input
    if not code_to_analyze or not code_to_analyze.strip():
        return {
            "report_md": "⚠️ **Empty Source File:** No source code was provided for auditing.",
            "static_analysis": static_res.to_dict(),
        }

    # Candidate Groq models ordered by high TPM capacity & reliability
    candidate_models = get_available_groq_models()

    last_error = None

    for model_name in candidate_models:
        try:
            print(f"\n[System] Initiating hybrid audit using Groq model: {model_name}")
            llm = build_llm(model_name=model_name)

            # Agent 1: Code Quality Auditor
            auditor = Agent(
                role="Code Quality Auditor",
                goal="Analyze source code and AST metrics for syntax errors, logic bugs, and performance issues.",
                backstory=(
                    "You are a Senior Principal Software Engineer analyzing code and AST parsing results "
                    "for logic bugs, resource leaks, and anti-patterns."
                ),
                llm=llm,
                max_iter=2,
                verbose=True,
            )

            # Agent 2: Security Analyst
            security_analyst = Agent(
                role="Cybersecurity Specialist",
                goal="Combine deterministic Bandit/AST findings with taint analysis to identify OWASP/CWE risks.",
                backstory=(
                    "You are a Penetration Tester and SAST Analyst who validates static linter findings "
                    "and traces untrusted data flows."
                ),
                llm=llm,
                max_iter=2,
                verbose=True,
            )

            # Task 1: Code Quality Audit enriched with AST structural metrics
            task1 = Task(
                description=(
                    "Analyze this code for logic bugs, resource leaks, and efficiency bottlenecks using the static context:\n\n"
                    f"{static_context_md}\n\n"
                    f"Source Code (`{filename}`):\n```python\n{code_to_analyze}\n```"
                ),
                expected_output="Concise bullet list of bugs, code smells, and bottlenecks with line numbers.",
                agent=auditor,
            )

            audit_result = _call_with_backoff(
                lambda: task1.execute_sync(agent=auditor, context=None, tools=[])
            )
            audit_text = getattr(audit_result, "raw", str(audit_result))

            # Task 2: Security Assessment (deduplicated token payload)
            task2 = Task(
                description=(
                    "Perform a cybersecurity audit on the code below:\n"
                    "1. Explain all verified Bandit/AST security findings listed in the static context.\n"
                    "2. Trace untrusted inputs (taint analysis) for OWASP Top 10 flaws without duplicates.\n\n"
                    f"{static_context_md}\n\n"
                    f"Source Code (`{filename}`):\n```python\n{code_to_analyze}\n```"
                ),
                expected_output="Deduplicated list of security risks with CWE/OWASP mappings, line numbers, and severity.",
                agent=security_analyst,
            )

            security_result = _call_with_backoff(
                lambda: task2.execute_sync(agent=security_analyst, context=None, tools=[])
            )
            security_text = getattr(security_result, "raw", str(security_result))

            # Synthesize final executive report (without repeating static_context_md a third time)
            final_prompt = (
                "Create a concise, executive-grade Markdown audit report with these exact sections:\n"
                "## Executive Summary\n"
                "## Static Analysis Telemetry (AST & Bandit)\n"
                "## Bug & Code Quality Findings\n"
                "## Security Risks & OWASP Mapping\n"
                "## Recommended Fixes & Refactored Code\n\n"
                "Ensure zero duplicate findings, preserve exact line numbers, and include a single complete "
                "remediated ```python code block at the end.\n\n"
                f"Code Quality Findings:\n{audit_text}\n\n"
                f"Security Findings:\n{security_text}"
            )

            final_response = _call_with_backoff(lambda: llm.call(final_prompt))
            report_md = getattr(final_response, "content", str(final_response))

            return {
                "report_md": report_md,
                "static_analysis": static_res.to_dict(),
            }

        except Exception as e:
            last_error = e
            print(f"\n⚠️ Groq model '{model_name}' failed: {e}")
            if model_name != candidate_models[-1]:
                print("Switching to next candidate Groq model...")
                continue
            raise e

    if last_error is not None:
        fallback_report = (
            "## Executive Summary\n"
            "⚠️ **Groq API Rate Limit Reached:** LLM multi-agent reasoning is temporarily throttled. "
            "Below is the **Deterministic Hybrid AST & Bandit SAST Audit Report** generated locally.\n\n"
            f"{static_context_md}\n\n"
            "## Recommended Action\n"
            "Wait 30–60 seconds for your Groq Tokens-Per-Minute (TPM) window to reset and re-run for full LLM patch generation."
        )
        return {
            "report_md": fallback_report,
            "static_analysis": static_res.to_dict(),
        }

# Backward-compatible entry point (returns Markdown string for demo.py & test_step2.py)
def run_devagent_audit(code_to_analyze: str, filename: str = "submitted_code.py") -> str:
    return run_devagent_hybrid_audit(code_to_analyze, filename=filename)["report_md"]