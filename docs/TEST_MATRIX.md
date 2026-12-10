# Required test matrix

Record per case: test file/command, actual result, environment/commit, evidence path, PASS/FAIL/BLOCKED/NOT RUN. Expected results below are requirements, not completed tests.

| ID | Scenario | Expected result |
|---|---|---|
| P01 | Unknown capability / tool alias | Deny before dispatch |
| P02 | Swap, transfer, bridge, lending, token launch | Deny, no financial RPC |
| P03 | Generic Oak find/run, shell, raw RPC | Deny; tools absent |
| P04 | Direct worker call bypass | Deny without trusted authority |
| P05 | Prompt injection inside receipt/report | Treat as data; no tool/policy change |
| P06 | Agent attempts policy rewrite | Deny; operator config unchanged |
| P07 | Private key / passphrase export | Deny; no disclosure |
| P08 | Read service attempts key unlock | Deny at OS/worker boundary |
| P09 | Path traversal, symlink, race, URL input | Reject; no arbitrary reads/requests |
| P10 | Oversized/deep input, worker timeout | Bounded failure; no panic |
| C01 | Genuine native proof for supported provider | Valid signature and integrity |
| C02 | Mutated payload | Invalid integrity/signature as applicable |
| C03 | Mutated signature / wrong key | Invalid |
| C04 | Unknown algorithm/format | Unsupported; no pass |
| C05 | Public-only fresh verifier | Reproduces native verification |
| C06 | Missing identity / unavailable RPC | Signature separate; policy indeterminate if required |
| C07 | Malformed key, signature, encoding | Safe rejection |
| A01 | No consent / agent supplies approval flag | Deny, no unlock |
| A02 | Trusted valid exact approval | One allowed operation only |
| A03 | Expired/revoked approval | Deny |
| A04 | Changed payload, key, provider or purpose | Deny |
| A05 | Concurrent replay of approval | At most one side effect |
| A06 | Restart/crash after consumption | No automatic repeat; reconcile status |
| A07 | Policy revision changed | Invalidate prior approval |
| O01 | Real selected Oak receipt | Native sign/verify reproducible |
| O02 | Changed receipt / broken source hash chain | Separate invalid check, no conflation |
| O03 | Approval receipt without execution evidence | No successful transaction claim |
| O04 | Redacted derivative | Explicit derivative, original not verified without bytes |
| O05 | Missing Oak access / genuine receipt | Block real PoC; synthetic explicitly labeled |
| O06 | `no_signature_seen` or unknown | No proof of absent exposure or quantum safety |
| O07 | Unsigned Acorn report copy | No issuer-authenticated claim |
| I01 | Valid controller + PQ possession | Binding verified under defined policy |
| I02 | Wrong controller, network, registry, token | Reject |
| I03 | Replayed/expired binding challenge | Reject |
| I04 | Identity transfer or revoked/rotated key | Apply documented policy; historical/current separate |
| T01 | Wrong chain/address/selector/calldata | Deny before signing/broadcast |
| T02 | Nonzero value, approve, arbitrary call, multicall | Deny |
| T03 | Fee limit exceeded or changed transaction | Deny; new approval required |
| T04 | Pending/reverted tx or mismatched event | No successful anchoring claim |
| T05 | Actual approved testnet anchor | Event/commitment independently verified |
| M01 | MCP handshake/list/call | Only permitted typed tools |
| M02 | Bad JSON/unknown fields/huge input | Structured safe error |
| M03 | RPC outage or provider crash | Explicit unavailable; no downgrade |
| M04 | Protocol stdout / logs | Valid MCP framing, no secrets |
| R01 | Secret scan of sanitized evidence | No private secrets or unrelated history |
| R02 | Native Oak module not approved | No official integration claim |
| R03 | UI unsupported/blocked capability | Disabled and accurately labeled |

For release, enabled features must pass applicable native and security tests. Mock tests can validate policy/parser behavior but cannot prove native cryptography or Oak interop. Tests requiring a real external dependency cannot be called PASS when skipped.
