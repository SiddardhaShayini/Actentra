# `@actentra/gateway-client` (TypeScript / JavaScript)

Zero-dependency TypeScript/JavaScript reference client for **Actentra GatewayProtocol v1** (`POST /v1/protocol/execute`).

- Uses standard `fetch` (Node.js >= 18, Deno, Bun, or modern browsers).
- Performs **no** local policy evaluation; all authorization, identity, delegation, provenance, and execution-claim checks are enforced by the Actentra Gateway.
- Preserves `status: "unknown"` on transport interruptions when `execute: true`.

## Usage

```ts
import { ActentraGatewayClient } from "@actentra/gateway-client";

const client = new ActentraGatewayClient({
  baseUrl: "http://127.0.0.1:8080",
  bearerToken: process.env.ACTENTRA_TOKEN,
});

const resp = await client.execute({
  tool: "read_file",
  verb: "read",
  resource: "path:/workspace/notes.txt",
  params: { path: "notes.txt" },
});
```
