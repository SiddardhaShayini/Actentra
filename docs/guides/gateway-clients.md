# GatewayProtocol v1 Clients (Python & TypeScript)

`GatewayProtocol v1` (`POST /v1/protocol/execute`) allows Python and non-Python agents to submit tool actions to an isolated Actentra Mode B Gateway (`ExecutionBroker` / `ActentraHTTPServer`).

## 1. Prerequisites
- Running Actentra Gateway (`actentra gateway serve` or `create_gateway_server()`)
- Authenticated principal credential (Bearer `act1.` token, static token, API key, or mTLS client certificate)

## 2. Python Client (`ActentraGatewayClient`)
```python
from actentra import ActentraGatewayClient, ProvenanceItem

client = ActentraGatewayClient(
    "http://127.0.0.1:8080",
    bearer_token="your-token",
)
resp = client.execute(
    tool="fs.read",
    verb="read",
    resource="path:/workspace/notes.txt",
    params={"path": "notes.txt"},
    provenance=[ProvenanceItem(source="user:prompt", trust="trusted")],
)
if resp.is_success:
    print(resp.outcome, resp.receipt_ref)
elif resp.is_unknown:
    print("Outcome unknown; do not blindly retry:", resp.error)
else:
    print("Blocked or failed:", resp.status, resp.error)
```

## 3. TypeScript / JavaScript Client (`@actentra/gateway-client`)
Located in `clients/typescript/`:
```ts
import { ActentraGatewayClient } from "@actentra/gateway-client";

const client = new ActentraGatewayClient({
  baseUrl: "http://127.0.0.1:8080",
  bearerToken: process.env.ACTENTRA_TOKEN,
});

const resp = await client.execute({
  tool: "fs.read",
  verb: "read",
  resource: "path:/workspace/notes.txt",
  params: { path: "notes.txt" },
});
```

## 4. Security & Outcome Semantics
- Clients perform **zero** local authorization; all policy, identity, delegation, and execution-claim checks happen on the Gateway.
- Transport interruptions during `execute=True` return `status="unknown"` (`executed=False`) so callers never treat uncertain side effects as `success` or safe-to-retry `failure`.
- Non-operator clients cannot self-assert `trust="trusted"` provenance (the Gateway downgrades it to `"unknown"`).
