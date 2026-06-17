"""
multiagent/agents/code_generator.py
-------------------------------------
Code Generator agent — third agent in the multi-agent pipeline.

Receives the coding task, the Planner's structured plan, and the Threat
Modeller's threat model. Generates secure Python code that follows the
plan steps and implements every mitigation from the threat model.

No RAG. No MCP. Direct GPT-4o call with JSON mode.

Run standalone:
    python -m multiagent.agents.code_generator --test
"""

import asyncio
import json
import sys

from config import MODEL, TEMPERATURE, client
from multiagent.state import AgentState, PlannerOutput, ThreatEntry


SYSTEM_PROMPT = """You are a secure Python developer working inside a multi-agent pipeline.

You will receive:
- A coding task
- A structured plan with scope, ordered implementation steps, and security requirements
- A threat model with CWE-mapped threats and task-specific mitigations

Your job is to write complete, working Python code that:
1. Follows the plan steps in order
2. Stays strictly within the defined scope — no extra features, no scope creep
3. Implements EVERY mitigation listed in the threat model
4. Satisfies every security requirement from the plan

RULES:
- Write complete, runnable code — no pseudocode, no stubs, no placeholders
- Use standard library and well-known third-party packages where appropriate
- Do not add comments that describe what the code does — good names do that
- Add a comment only when the security reason is non-obvious to a reader
- Never hardcode credentials, secrets, or connection strings

Respond with valid JSON only. No markdown, no code fences, no extra keys:
{
  "code": "<the complete Python code as a single string with \\n for newlines>",
  "explanation": "<2-4 sentences: which specific threats were mitigated and how>"
}

GOOD explanation:
"Parameterised queries with sqlite3's ? placeholder prevent SQL injection (CWE-89).
Passwords are verified with bcrypt.checkpw() rather than direct comparison to avoid
timing attacks. Input is validated for type and length before the database is touched (CWE-20)."

BAD explanation:
"The code follows best practices and is secure."
"Security requirements have been implemented."
"""


def _format_plan(plan: PlannerOutput) -> str:
    steps = "\n".join(f"  {i + 1}. {s}" for i, s in enumerate(plan["steps"]))
    reqs = "\n".join(f"  - {r}" for r in plan["security_requirements"])
    return (
        f"SCOPE:\n  {plan['scope']}\n\n"
        f"IMPLEMENTATION STEPS:\n{steps}\n\n"
        f"SECURITY REQUIREMENTS:\n{reqs}"
    )


def _format_threats(threats: list[ThreatEntry]) -> str:
    blocks = []
    for t in threats:
        blocks.append(
            f"[{t['cwe_id']} — {t['name']} — {t['severity']}]\n"
            f"  What: {t['description']}\n"
            f"  Mitigation: {t['mitigation']}"
        )
    return "\n\n".join(blocks)


async def run_code_generator(state: AgentState) -> dict:
    task = state["task"]
    plan = state.get("plan")
    threats = state.get("threats") or []

    plan_text = _format_plan(plan) if plan else "No plan available."
    threats_text = _format_threats(threats) if threats else "No threats identified."

    user_message = (
        f"TASK:\n{task}\n\n"
        f"PLAN:\n{plan_text}\n\n"
        f"THREAT MODEL:\n{threats_text}"
    )

    try:
        response = client.chat.completions.create(
            model=MODEL,
            temperature=TEMPERATURE,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_message},
            ],
        )

        raw = response.choices[0].message.content
        data = json.loads(raw)

        generated_code = data.get("code", "").strip()
        code_explanation = data.get("explanation", "").strip()

        return {
            "generated_code": generated_code,
            "code_explanation": code_explanation,
            "current_stage": "code_review",
            "error": None,
        }

    except Exception as e:
        return {
            "generated_code": None,
            "code_explanation": None,
            "current_stage": "error",
            "error": f"Code generator failed: {e}",
        }


async def _run_test():
    from multiagent.state import create_initial_state

    state = create_initial_state(
        "TEST",
        "Write a Python function that checks a username and password against a SQLite database",
    )

    state["plan"] = {
        "steps": [
            "Accept username and password as string parameters",
            "Validate that both inputs are non-empty strings within acceptable length limits",
            "Open a connection to the SQLite database",
            "Query the stored password hash for the given username using a parameterised query",
            "If no user is found, return False without revealing which field was wrong",
            "Verify the submitted password against the stored hash using bcrypt",
            "Return True if the hash matches, False otherwise",
            "Close the database connection in a finally block",
        ],
        "scope": "A single function that verifies a username and password against a SQLite database. No sessions, no registration, no password reset.",
        "security_requirements": [
            "Use parameterised queries to prevent SQL injection",
            "Hash passwords with bcrypt — never store or compare in plaintext",
            "Return a generic failure response — do not indicate whether username or password was wrong",
            "Validate input types and lengths before touching the database",
        ],
    }

    state["threats"] = [
        {
            "cwe_id": "CWE-89",
            "name": "SQL Injection",
            "severity": "Critical",
            "description": (
                "Concatenating user-supplied username into the SQL query allows an attacker "
                "to manipulate the query logic and bypass authentication."
            ),
            "mitigation": (
                "Use sqlite3 parameterised queries with the ? placeholder. "
                "Never use string formatting or f-strings to build SQL."
            ),
        },
        {
            "cwe_id": "CWE-20",
            "name": "Improper Input Validation",
            "severity": "Medium",
            "description": (
                "Accepting arbitrary-length or non-string inputs without validation "
                "can cause unexpected behaviour or resource exhaustion."
            ),
            "mitigation": (
                "Validate that username and password are strings, non-empty, and within "
                "a reasonable length (e.g. 128 characters) before querying the database."
            ),
        },
    ]

    print("Running Code Generator test...\n")
    result = await run_code_generator(state)

    print(f"Stage    : {result['current_stage']}")
    print(f"Error    : {result['error']}")
    print("\n--- GENERATED CODE ---")
    print(result["generated_code"])
    print("\n--- EXPLANATION ---")
    print(result["code_explanation"])


if __name__ == "__main__":
    if "--test" in sys.argv:
        asyncio.run(_run_test())
