# Architecture

```mermaid
flowchart LR
    C[MCP client] -->|calls| P1[Parse strictly]
    P1 --> G1{Guard}
    G1 -->|refused, with a reason| C
    G1 -->|allowed| S[MCP server]
    S -->|answers| P2[Parse strictly]
    P2 --> G2{Guard}
    G2 -->|approved, masked| C
    G1 -.-> L[(Chained log)]
    G2 -.-> L
```

| File | Job |
|---|---|
| `jsonrpc.py` | Read one message, or refuse it |
| `policy.py` | Load the rules and check arguments |
| `pins.py` | Fingerprint definitions |
| `scan.py`, `secrets.py` | Look for known tricks and credentials |
| `guard.py` | Decide. It does no input or output, so tests can drive it directly |
| `proxy.py` | Run the server and move messages |
| `audit.py` | Record decisions without values |

## Decisions

**No runtime dependencies.** A security tool should not bring in code that nobody reviewed. The MCP library is used in tests only, to check against a real client and server.

**Refuse to start when unsure.** A typo in the policy, a missing lock or a broken log stops the start. A guard that quietly runs without a rule is worse than none.

**Close before the answer arrives.** The session rule applies when the untrusted read is sent, so a parallel call cannot slip through while the answer is on its way.

**Definitions are matched exactly.** Even a corrected spelling error in a description needs a new approval. That is a little work, and it is the point.
