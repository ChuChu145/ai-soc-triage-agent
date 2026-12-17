# AI SOC Triage-to-Case-Report Agent

A Python prototype that uses Claude and tool calling to turn synthetic Windows Security and Sysmon events into a structured SOC case report.

**Portfolio focus:** alert investigation, MITRE ATT&CK mapping, evidence-based reporting, prompt design and evaluation of AI-generated security analysis.

## Start with the evidence

| Artefact | What to review |
| --- | --- |
| [Synthetic input log](./data/sample_logs/suspicious_login_lateral_movement.json) | The Windows Security and Sysmon events supplied to the agent. |
| [Expected scenario and technique mapping](./data/sample_logs/suspicious_login_lateral_movement.ANSWER_KEY.md) | The synthetic test fixture used to evaluate results; not sent to the agent. |
| [Baseline report](./examples/report_v1_before_fix.md.md) | Initial output: correct true-positive verdict and five of seven expected technique IDs. |
| [Revised report](./examples/report_v2_after_fix.md.md) | Output after refining the prompt: seven of seven expected technique IDs referenced. |
| [Analyst workflow prompt](./prompts/system_prompt.md) | Instructions guiding evidence review, classification, ATT&CK mapping and structured reporting. |
| [Agent implementation](./agent.py) | The Python tool-use loop, report generation and output handling. |

These are captured outputs from a **single synthetic scenario**, not a benchmark across multiple incidents or a production-grade SOC system.

## Architecture

```mermaid
flowchart LR
    A[JSON security logs] --> B[Python agent]
    B --> C[Claude API + analyst prompt]
    C <--> D[Local IOC and MITRE lookup stubs]
    C --> E[Structured case report]
    E --> F[Compare with expected scenario]
```

The agent loads a JSON log file, invokes Claude with an analyst workflow prompt, handles tool requests in a bounded loop and saves the resulting Markdown report. Both enrichment tools use local, canned responses; they do not perform live IOC reputation checks or retrieve the official ATT&CK dataset.

## Evaluation: before and after prompt refinement

In the original investigation, the agent referenced five expected ATT&CK techniques but omitted masquerading and valid accounts. Inspection of the recorded tool calls showed that it never asked the mapping tool about the suspicious executable name or reused credentials. I refined the prompt to explicitly consider those behaviours and reran the same test scenario.

| Expected technique | Baseline | Revised |
| --- | --- | --- |
| T1110 — Brute Force | Referenced | Referenced |
| T1021.001 — RDP | Referenced | Referenced |
| T1003.001 — LSASS Memory | Referenced | Referenced |
| T1071.001 — Web Protocols | Referenced | Referenced |
| T1053.005 — Scheduled Task | Referenced | Referenced |
| T1078 — Valid Accounts | Missing | Referenced |
| T1036 — Masquerading | Missing | Referenced |
| **Expected IDs referenced** | **5 / 7** | **7 / 7** |

Both preserved reports classified the case as a true positive and assigned **Critical** severity; the synthetic answer key specifies high severity. Accordingly, the improvement is in coverage of the expected technique IDs, not proof of complete report accuracy or exact severity calibration.

### What still needs improvement

- The input records a suspicious outbound connection. The revised report claims exfiltration, but connection telemetry alone does not establish that data was transferred. A reviewer should preserve that distinction.
- A destination port alone does not prove the application-layer protocol or confirm command-and-control activity.
- The sample uses canned reputation results. Those values are not independently validated threat intelligence.
- One repeated test case cannot establish generalisation, reliability or false-positive performance. Further testing should include benign activity, ambiguous telemetry and additional attack scenarios.

The original reports are preserved unchanged as evaluation evidence. These caveats matter because a SOC analyst must verify generated conclusions before acting on them.

<details>
<summary>View captured before/after evidence</summary>

### Baseline

![Baseline tool calls](./screenshots/agent_tool_call_and_report.png)
![Baseline analysis](./screenshots/agent_analysis.png)
![Baseline recommended actions](./screenshots/agent_recommended_action.png)

### Revised

![Revised tool calls](./screenshots/agent_tool_call_and_reportV2.png)
![Revised analysis](./screenshots/agent_analysisV2.png)
![Revised recommended actions](./screenshots/agent_recommended_actionV2.png)

</details>

## Run locally

This version requires a valid Anthropic API key for model inference (API usage may incur charges). The two stub enrichment tools do not require additional API keys. The saved examples can be reviewed without making API calls.

```bash
git clone https://github.com/ChuChu145/ai-soc-triage-agent.git
cd ai-soc-triage-agent
python -m pip install -r requirements.txt
export ANTHROPIC_API_KEY='your-api-key'
python agent.py data/sample_logs/suspicious_login_lateral_movement.json
```

Keep the API key out of source control. The script reads the key from the environment and writes a Markdown report to `reports/`. Only use synthetic logs or data you have explicit permission to send to the model provider.

## Repository structure

```text
agent.py       Main agent loop and report generation
prompts/       Analyst workflow and report format
tools/         Tool schemas, dispatch and local enrichment stubs
data/          Synthetic logs and answer key
examples/      Baseline and revised reports
screenshots/   Captured evaluation evidence
reports/       Generated reports (local output)
```

## Planned improvements

- Evaluate multiple representative cases, including false positives and incomplete telemetry.
- Add checks for unsupported claims, severity calibration and missed evidence.
- Replace local IOC lookup and MITRE stubs with reliable external data sources where authorised.
- Keep human analyst review before any response or escalation.

## Why this project matters

I built this prototype to practise structured SOC case reporting and apply my AI and programming skills to a realistic analyst workflow. It demonstrates a review → diagnose → refine → re-evaluate process, including the importance of checking AI output against the underlying evidence.

[More SOC investigation projects](https://github.com/ChuChu145/soc-analyst-labs) · [My GitHub profile](https://github.com/ChuChu145)
