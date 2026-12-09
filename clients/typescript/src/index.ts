/**
 * Zero-dependency TypeScript/JavaScript reference client for Actentra GatewayProtocol v1.
 *
 * Security model: This client does NOT perform local authorization or policy
 * enforcement. All policy, identity, delegation, and execution-claim checks are
 * enforced authoritatively by the Actentra Gateway.
 */

export type ActionVerb =
  | "read"
  | "write"
  | "delete"
  | "exec"
  | "network"
  | "admin"
  | "other";

export type ProvenanceTrust = "trusted" | "untrusted" | "unknown";

export interface ProvenanceItemV1 {
  source: string;
  trust: ProvenanceTrust;
  origin_type?: string;
  content_digest?: string | null;
  verified?: boolean;
  issuer?: string | null;
  parent_ids?: string[];
  transformation?: string | null;
  item_id?: string | null;
  provenance_version?: string;
}

export interface GatewayRequestV1 {
  protocol_version: "1";
  request_id: string;
  session_id?: string;
  execute?: boolean;
  adapter: {
    id: string;
    version: string;
    source_protocol: string;
  };
  agent?: {
    id?: string;
    framework?: string;
    model?: string;
  };
  action: {
    tool: string;
    verb: ActionVerb;
    resource: string;
    params: Record<string, unknown>;
    idempotency_key?: string | null;
  };
  intent?: {
    user_goal?: string;
    declared_by?: "human" | "agent" | "system";
  } | null;
  provenance?: ProvenanceItemV1[];
}

export type GatewayStatus =
  | "success"
  | "failure"
  | "unknown"
  | "blocked"
  | "approval_required"
  | "authorized";

export interface GatewayResponseV1 {
  protocol_version: "1";
  request_id: string;
  crossing_id: string;
  correlation_id: string;
  status: GatewayStatus;
  verdict: string;
  rule_id: string;
  executed: boolean;
  outcome: Record<string, unknown> | null;
  receipt_ref: string | null;
  error: string | null;
}

export interface ActentraClientOptions {
  baseUrl: string;
  bearerToken?: string;
  apiKey?: string;
  timeoutMs?: number;
  adapterId?: string;
  adapterVersion?: string;
  sourceProtocol?: string;
}

export interface ExecuteActionInput {
  tool: string;
  verb: ActionVerb;
  resource: string;
  params: Record<string, unknown>;
  execute?: boolean;
  sessionId?: string;
  agentId?: string;
  framework?: string;
  model?: string;
  userGoal?: string;
  declaredBy?: "human" | "agent" | "system";
  provenance?: ProvenanceItemV1[];
  idempotencyKey?: string | null;
  requestId?: string;
}

export class GatewayProtocolClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GatewayProtocolClientError";
  }
}

export class ActentraGatewayClient {
  private readonly baseUrl: string;
  private readonly bearerToken?: string;
  private readonly apiKey?: string;
  private readonly timeoutMs: number;
  private readonly adapterId: string;
  private readonly adapterVersion: string;
  private readonly sourceProtocol: string;

  constructor(options: ActentraClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.bearerToken = options.bearerToken;
    this.apiKey = options.apiKey;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.adapterId = options.adapterId ?? "integrator:typescript_gateway_client";
    this.adapterVersion = options.adapterVersion ?? "0.1.0";
    this.sourceProtocol = options.sourceProtocol ?? "gateway_protocol_v1";
  }

  async execute(input: ExecuteActionInput): Promise<GatewayResponseV1> {
    const requestId = input.requestId ?? `ts-${crypto.randomUUID()}`;
    const shouldExecute = input.execute ?? true;

    const payload: GatewayRequestV1 = {
      protocol_version: "1",
      request_id: requestId,
      session_id: input.sessionId ?? "default",
      execute: shouldExecute,
      adapter: {
        id: this.adapterId,
        version: this.adapterVersion,
        source_protocol: this.sourceProtocol,
      },
      agent: {
        ...(input.agentId !== undefined ? { id: input.agentId } : {}),
        framework: input.framework ?? "typescript-client",
        model: input.model ?? "unknown",
      },
      action: {
        tool: input.tool,
        verb: input.verb,
        resource: input.resource,
        params: { ...input.params },
        ...(input.idempotencyKey !== undefined
          ? { idempotency_key: input.idempotencyKey }
          : {}),
      },
      provenance: input.provenance ?? [],
      ...(input.userGoal !== undefined
        ? {
            intent: {
              user_goal: input.userGoal,
              declared_by: input.declaredBy ?? "agent",
            },
          }
        : {}),
    };

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (this.bearerToken) {
      headers["Authorization"] = `Bearer ${this.bearerToken}`;
    } else if (this.apiKey) {
      headers["X-API-Key"] = this.apiKey;
    }

    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}/v1/protocol/execute`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      // Transport interruption when execute=true must preserve unknown-outcome semantics.
      if (shouldExecute) {
        return {
          protocol_version: "1",
          request_id: requestId,
          crossing_id: "",
          correlation_id: requestId,
          status: "unknown",
          verdict: "unknown",
          rule_id: "",
          executed: false,
          outcome: { status: "unknown", reason: "transport_interrupted" },
          receipt_ref: null,
          error: "Transport interrupted while executing; outcome is unknown",
        };
      }
      return {
        protocol_version: "1",
        request_id: requestId,
        crossing_id: "",
        correlation_id: requestId,
        status: "failure",
        verdict: "unknown",
        rule_id: "",
        executed: false,
        outcome: { status: "failure", reason: "transport_error" },
        receipt_ref: null,
        error: "Transport error before execution",
      };
    }

    const rawText = await response.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      if (!response.ok) {
        return {
          protocol_version: "1",
          request_id: requestId,
          crossing_id: "",
          correlation_id: requestId,
          status: "blocked",
          verdict: "deny",
          rule_id: "gateway:http_error",
          executed: false,
          outcome: null,
          receipt_ref: null,
          error: `HTTP ${response.status}`,
        };
      }
      throw new GatewayProtocolClientError("Gateway returned invalid JSON");
    }

    if (typeof parsed !== "object" || parsed === null) {
      throw new GatewayProtocolClientError("Gateway response must be a JSON object");
    }

    const obj = parsed as Record<string, unknown>;
    if (obj["protocol_version"] === "1") {
      return validateGatewayResponse(obj, requestId);
    }

    if (!response.ok) {
      return {
        protocol_version: "1",
        request_id: requestId,
        crossing_id: "",
        correlation_id: requestId,
        status: "blocked",
        verdict: "deny",
        rule_id: "gateway:http_error",
        executed: false,
        outcome: null,
        receipt_ref: null,
        error: typeof obj["error"] === "string" ? obj["error"] : `HTTP ${response.status}`,
      };
    }

    throw new GatewayProtocolClientError(
      `Unsupported gateway protocol_version: ${String(obj["protocol_version"])}`
    );
  }
}

export function validateGatewayResponse(
  obj: Record<string, unknown>,
  expectedRequestId: string
): GatewayResponseV1 {
  if (obj["protocol_version"] !== "1") {
    throw new GatewayProtocolClientError("Unsupported protocol_version in response");
  }
  const reqId = typeof obj["request_id"] === "string" ? obj["request_id"] : "";
  if (reqId && reqId !== expectedRequestId) {
    throw new GatewayProtocolClientError(
      `Mismatched request_id: ${reqId} !== ${expectedRequestId}`
    );
  }
  const status = obj["status"];
  if (typeof status !== "string" || !status) {
    throw new GatewayProtocolClientError("Gateway response missing status");
  }
  const executed = obj["executed"];
  if (typeof executed !== "boolean") {
    throw new GatewayProtocolClientError("Gateway response 'executed' must be boolean");
  }
  return {
    protocol_version: "1",
    request_id: reqId || expectedRequestId,
    crossing_id: typeof obj["crossing_id"] === "string" ? obj["crossing_id"] : "",
    correlation_id:
      typeof obj["correlation_id"] === "string" ? obj["correlation_id"] : expectedRequestId,
    status: status as GatewayStatus,
    verdict: typeof obj["verdict"] === "string" ? obj["verdict"] : "",
    rule_id: typeof obj["rule_id"] === "string" ? obj["rule_id"] : "",
    executed,
    outcome:
      typeof obj["outcome"] === "object" && obj["outcome"] !== null
        ? (obj["outcome"] as Record<string, unknown>)
        : null,
    receipt_ref: typeof obj["receipt_ref"] === "string" ? obj["receipt_ref"] : null,
    error: typeof obj["error"] === "string" ? obj["error"] : null,
  };
}
