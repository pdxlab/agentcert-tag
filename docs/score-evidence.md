# Evidence for a score

A TrustScore is a number that somebody computed. With evidence, anyone can check who
computed it, with what, and whether the results give that score.

The evaluator signs a statement (a JWT) with the agent, the score, the scorer and its
version, the judge model, the number of cases, and the SHA-256 of the results file.

```bash
alias evidence="python -m agentcert_tag.evidence"
evidence keygen evaluator.pem --evaluator "Example Evals" > keys.json
evidence score cases.json -o results.json --model gpt-4o     # needs trustmodel-evals
evidence sign results.json --key evaluator.pem --evaluator "Example Evals" > evidence.jwt

# Anyone else:
evidence verify evidence.jwt --keys keys.json --agent ans:acme/bot --results results.json
evidence rerun results.json                                  # the same cases, scored again
```

The score is the mean of the cases, to one decimal. `results.json` holds your test inputs
and outputs, so publish it only if they may be public. The evidence holds only its hash.

## Require it at the gateway

Set `TAG_EVALUATOR_KEYS` to a JWKS of the evaluators you trust. Then a score counts only
with their evidence, for this agent, in date. The backend may report a lower score than
the evidence states, never a higher one. Otherwise the agent keeps its identity but has
no score, and `min_score` blocks it.

The backend returns the statement as `evidence` from the reputation endpoint. Without
`TAG_EVALUATOR_KEYS` nothing changes: the backend's own score is used.

## What it does not show

- That the cases were a fair test. Read them.
- That the agent answering you today is the one that was tested. The certificate names
  an identity, not a build.
- How the agent will behave. A score is about past answers.
- An independent opinion, if an agent's owner runs the evaluator. Choose whom you list.
