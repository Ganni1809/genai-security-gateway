# Architecture: GenAI Security Gateway

```mermaid
flowchart TD
 I[Input prompt] --> N[Normalize]
 N --> P[Injection indicators]
 N --> R[PII redaction]
 P --> D{Policy decision}
 R --> D
 D -->|Reject| B[Block]
 D -->|Allow| T[Tool policy]
 T --> O[Output inspection]
 O --> S[Redacted response]
```

- Rules detect selected instruction-override and secret-exfiltration phrases; Unicode normalization and case folding help with common variants.
- Redacts email addresses and candidate payment-card numbers that pass Luhn validation. It does not promise comprehensive PII detection.
- Tool authorization uses role-based allowlists and never executes tools. HTTP role values are demonstration inputs, not authenticated identity.
- Prompt checks are heuristic and can be bypassed. Deploy with least privilege, model/tool isolation, trusted instruction boundaries, human approval and additional security testing.
- Extension: policy-as-code, structured LLM output checks, calibrated detection, audit sink and OWASP-aligned risk assessment.

## Trust and deployment boundary

The sample system is a local reference implementation, not a hardened multi-tenant service. Bind to localhost; before exposing it, add authentication, rate limits, persistent storage as appropriate, monitoring and review of privacy/security requirements. Never use real customer data in the included fixtures. Test with representative data before making performance claims.

## Verification

Run `python -m unittest discover -s tests -v`. Tests exercise deterministic behavior on synthetic inputs; no model-quality or production-throughput claim is implied.
