# Data Plane Authorization Specification

## 1. Introduction & Core Security Principles

This document specifies how **OmniMeshDP** evaluates and enforces service-to-service authorization across the mesh data plane (`internal/application/authz`, `internal/adapter/inbound/hbone`, `internal/application/httpproxy`, `internal/application/proxy`, and `internal/application/orchestrator`), aligning **omnimeshcontrol**'s RFCs (specifically RFC-0001, RFC-0003, RFC-0004, RFC-0005, and RFC-0006) with the live `omnimesh.v1` `AgentService.AgentStream` gRPC contract.

### Core Principles

1. **Zero Trust, Default-Deny Posture**: No service-to-service communication is permitted unless explicitly authorized by an `ALLOW` policy (or permitted by a same-namespace `open` isolation policy) and not blocked by any `DENY` policy (RFC-0004 §3).
2. **Cryptographic SPIFFE Identity First**: Authorization decisions rely on cryptographically verified caller SPIFFE IDs (`spiffe://<trust-domain>/ns/<namespace>/sa/<service-name>`) extracted from the mTLS peer X.509 SVID presented during HBONE connection establishment — never network IP addresses or untrusted L7 headers.
3. **Destination-Side Enforcement**: Authorization is enforced at the **destination agent** (server side), at the exact boundary where mTLS terminates (`hbone.Server` for L4 and `httpproxy.Bridge` for L7). The source agent establishes mTLS using the calling workload's delegated SPIRE SVID (`WorkloadSVIDProvider`), proving caller identity to the destination agent.
   - **Destination identity (E04-3, omnimeshcontrol RFC-0007)**: the destination agent proves the *destination service's* identity, not the node's. The caller sends `model.ServiceSNI(spiffe_id)` as the TLS server name, where `spiffe_id` is `ServiceInfo.spiffe_id` from the control plane, and accepts only a leaf certificate whose single URI SAN is exactly that ID. The destination agent finds the process listening on each local service's port (`procinfo.ListeningPID`: the TCP table on Windows, `/proc` on Linux), asks SPIRE for that process's SVID through the Delegated Identity API, and presents the SVID whose ID matches the server name. A node that announces a service whose process it does not run cannot complete the handshake, and a tunnel may only reach the service its connection verified (otherwise `421 Misdirected Request`). Without the expected ID (`ErrDestinationIdentityUnknown`) or without a trust bundle (`ErrNoTrustBundle`) no mTLS tunnel is opened. The service's process must listen in the agent's network namespace, and one process per port; services elsewhere are not reachable over mTLS.
   - **End of a certificate (E04-11, E04-13)**: TLS verifies a certificate only when the connection opens. When a certificate expires, the open tunnels stay, as in Istio and Linkerd, so that long connections of healthy services, for example of a database pool, are not cut. New tunnels need a connection whose two certificates are valid: `hbone.Server` refuses them with HTTP `401`, and `hbone.Client` opens another connection.
     - **A node that is only banned in SPIRE therefore keeps its open tunnels** until one side closes them. Block it with `omnimeshctl node block` as well, which closes them at once (§6.4).
     - New tunnels move to a new connection in the last quarter of the life of either certificate. Exception: SPIRE has not given a new certificate yet.
     - `spire.disconnect_expired_cert` (env `SPIRE_DISCONNECT_EXPIRED_CERT`, default `false`) also closes the open tunnels when a certificate expires. Then a node that is only banned in SPIRE loses all access when its last certificate ends, but healthy applications must connect again too, with certificates of one hour at least once an hour. Set it on all agents, because each side closes on its own.
   - **Process with several identities**: each service needs its own SPIRE selectors, so a process should match one identity. If it matches more, the agent logs a warning naming them. Such a process can still *receive* tunnels, because the agent presents the identity the caller asked for, but its *outgoing* connections are refused (`ErrAmbiguousIdentity`): the agent cannot tell which service is calling, and guessing could give it another service's permissions.
4. **Layered L4 and L7 Protection**:
   - **L4 Connection Gate (`hbone.Server`)**: Evaluates identity, target service, destination port, and labels *before* dialing the local target workload TCP socket.
   - **L7 Request/Stream Gate (`httpproxy.Bridge` + `AuthzInterceptor`)**: Evaluates HTTP method, normalized path, headers, and gRPC service/method per HTTP/1.1 request and per HTTP/2 / gRPC stream, preventing L4 fallback bypasses and enabling immediate mid-connection policy revocation on persistent connections.
5. **Protocol-Aware Deny Responses**: Denied connections and requests receive protocol-native feedback (`403 Forbidden` for HTTP/1.1 & HTTP/2, gRPC `PERMISSION_DENIED` status code `7` via `Grpc-Status`/`Grpc-Message` trailers for gRPC, immediate connection close for raw TCP), while outbound routing fails fast on peer `403` without retrying other endpoints (`spec/routing.md` §5.3).
6. **Fail-Closed Startup & Resilience**:
   - Before the initial `ScopeSnapshot` arrives (Orchestrator Step 5), the authorization engine initializes immediately in its configured mode (`strict` by default), denying unauthorized traffic rather than failing open.
   - If the control plane stream disconnects, OmniMeshDP retains its last-known-good atomic authorization snapshot uninterrupted (`internal/application/agent/control_plane.go`) and replaces it atomically upon reconnect.

### Alignment with the Live `omnimesh.v1` Agent Stream

The live `omnimesh.v1` protobuf contract (`agent.proto`) delivers the full RFC-0004 authorization policy model:

- `AuthzPolicyInfo`: `name`, `namespace`, `action` (`"ALLOW"` or `"DENY"`; the legacy `"DRY_RUN"` means `"DENY"` with `dry_run`), `source`, `destination`, `destination_ports`, `rules` (`AuthzRuleInfo{http, grpc}`), `valid_from`, `valid_until`, and `dry_run`.
- `SelectorInfo`: `namespace`, `name`, `labels`, `spiffe_id`, and `trust_domain`.
- `NamespaceInfo`: `name`, `cidr`, `subnets`, `isolation` (`"strict"` or `"open"`), and `labels`.
- `ServiceInfo`: `namespace`, `name`, `protocol`, `mesh_addr`, `port`, and `selector_sets`.
- `RouteInfo`: `namespace`, `service_name`, and `target_nodes[]` (`NodeEndpointInfo{node_id, addr, route_name, target, target_address, labels, id}`).

OmniMeshDP ingests all of these fields directly from `ScopeSnapshot` and `ScopeUpdate` messages as well as local bootstrap/fallback policies (`authorization.local_policies`).

---

## 2. Control Plane Inputs & Agent Communication

OmniMeshDP receives authorization state over the persistent bidirectional `AgentService.AgentStream` (`omnimeshv1.AgentStreamResponse`):

| Protobuf Message | Key Fields Consumed by Authorization | Role in Data Plane |
|---|---|---|
| `ScopeSnapshot` | `authz_policies`, `namespaces`, `services`, `routes` | Full atomic state replacement at startup (Step 5) and on control plane reconnection. |
| `ScopeUpdate` | `type` (`ADD`, `MODIFY`, `REMOVE`), `authz_policies`, `namespaces`, `services`, `routes` | Incremental differential updates applied during steady state (Step 9). |
| `AuthzPolicyInfo` | `name`, `namespace`, `action`, `source`, `destination`, `destination_ports`, `rules`, `valid_from`, `valid_until`, `dry_run` | Service-to-service `ALLOW` / `DENY` policies scoped to the agent, including ports, L7 HTTP/gRPC rules, temporal windows, and the dry-run flag. |
| `SelectorInfo` | `namespace`, `name` (`"*"` or `""` = wildcard), `labels`, `spiffe_id`, `trust_domain` | Source and destination selectors (AND logic across `labels`, plus optional exact SPIFFE ID or trust domain). |
| `NamespaceInfo` | `name`, `isolation` (`"strict"` / `"open"`) | Controls intra-namespace default behavior when no explicit `DENY` or `ALLOW` matches. |
| `ServiceInfo` | `namespace`, `name`, `protocol`, `mesh_addr`, `port` | Resolves `protocol` from the `x-omnimesh-real-dest` IP when the local service JSON omits it. The HBONE server refuses tunnels whose `x-omnimesh-node-service-id` is absent or unknown, and `destination_ports` match the port of the local workload that is dialed, not the port in `x-omnimesh-real-dest`. |
| `RouteInfo` | `namespace`, `service_name`, `target_nodes[]` (`node_id`, `labels`) | Supplies source workload labels (`Source.Labels`) indexed by `(namespace, service_name, node_id)` with fallback to `(namespace, service_name)`. |

### Control Plane Lifecycle Guarantees

1. **Step 3 Initialization (Fail-Closed)**: `authz.Engine` is constructed during Orchestrator Step 3 *before* listeners start serving traffic, immediately enforcing `AuthorizationConfig` (`strict` default-deny) and any configured `local_policies`.
2. **Step 5 Initial Snapshot**: Immediately after `RegisterAndGetSnapshot` succeeds, `o.authzEngine.ApplySnapshot(snapshot)` compiles and publishes the initial authorization snapshot alongside `o.router.ApplySnapshot(snapshot)` and `o.nodeGate.ApplySnapshot(snapshot)`.
3. **Step 9 Incremental Updates**: Every `ScopeUpdate` received on `StreamUpdates` is forwarded to `o.router.ApplyUpdate(update)`, `o.nodeGate.ApplyUpdate(update)` and `o.authzEngine.ApplyUpdate(update)`.
4. **Reconnect & Disconnect Resilience**: When the gRPC stream disconnects, `ControlPlaneAgent` retains the active snapshot so authorized traffic continues unimpeded and unauthorized traffic remains blocked. On reconnect, `SetSnapshotHandler` invokes `o.authzEngine.ApplySnapshot(newSnapshot)`, replacing any stale control-plane policies that were deleted while disconnected.

---

## 3. End-to-End Architecture & Enforcement Boundaries

```mermaid
sequenceDiagram
    autonumber
    participant AppA as Calling Workload (Node 1)
    participant OutProxy as ClientSideService<br/>(Node 1, :15001)
    participant SPIRE as SPIRE Agent<br/>(Delegated Identity)
    participant HBONE_S as hbone.Server<br/>(Node 2, :15008)
    participant Authz as authz.Engine<br/>(Destination Agent)
    participant L7 as httpproxy.Bridge<br/>+ AuthzInterceptor
    participant AppB as Target Workload (Node 2)

    AppA->>OutProxy: Outbound TCP / HTTP / gRPC
    OutProxy->>SPIRE: GetClientTLSConfigByPID(callerPID)
    SPIRE-->>OutProxy: Caller X.509 SVID + mTLS Config
    OutProxy->>HBONE_S: mTLS HTTP/2 CONNECT<br/>(peer cert URI = caller SPIFFE ID,<br/>Proxy-Authorization (node proof), node-service-id, real-dest)

    Note over HBONE_S,Authz: L4 Authorization Gate (BEFORE dialing AppB)
    HBONE_S->>HBONE_S: Extract verified SPIFFE URI from r.TLS.PeerCertificates<br/>(NEVER trust L7/HTTP headers when r.TLS != nil)
    HBONE_S->>Authz: AuthorizeConnection(L4 AuthzRequest)

    alt L4 Denied
        Authz-->>HBONE_S: Decision{Allowed: false}
        HBONE_S-->>OutProxy: HTTP 403 Forbidden (AppB never dialed)
        OutProxy->>OutProxy: Fail fast (0 retries per spec/routing.md)
        OutProxy-->>AppA: Protocol-aware deny:<br/>TCP close / HTTP 403 / gRPC PERMISSION_DENIED
    else L4 Allowed (or L7-Deferred)
        Authz-->>HBONE_S: Decision{Allowed: true, RequiresL7}
        HBONE_S->>AppB: Dial local TCP socket
        HBONE_S-->>OutProxy: HTTP 200 OK
        HBONE_S->>L7: Bridge(hboneConn, targetConn, meta{AuthzRequiresL7})
        alt RequiresL7 && (TCP / L7 disabled / non-HTTP bytes)
            L7-->>HBONE_S: Anti-bypass deny (ErrForbidden) -> close stream
        else HTTP/1.1 or HTTP/2 (h2c / gRPC)
            loop Every HTTP Request / HTTP/2 Stream
                L7->>Authz: AuthorizeHTTP(L7 AuthzRequest)
                alt L7 Denied
                    Authz-->>L7: Decision{Allowed: false}
                    L7-->>OutProxy: HTTP 403 Forbidden or<br/>gRPC PERMISSION_DENIED (grpc-status: 7)
                else L7 Allowed
                    Authz-->>L7: Decision{Allowed: true}
                    L7->>AppB: Forward sanitized request + verified headers
                    AppB-->>L7: Response
                    L7-->>OutProxy: Relay response
                end
            end
        end
    end
```

### 3.1 Bootstrapping & Mesh-Internal Exclusions

Per RFC-0004 §3.1, infrastructure flows are excluded from workload authorization enforcement because they do not traverse the workload `hbone.Server` tunnel path:
- **Agent ↔ Control Plane** bidirectional gRPC (`ControlPlaneConfig.Address`): authenticated separately via `SpiffeTLSProvider.GetTLSConfig()` authorizing `Spire.ServerSVID`.
- **SPIRE Agent ↔ SPIRE Server** attestation and Workload / Delegated Identity API sockets.
- **CoreDNS ↔ etcd** DNS lookups and infrastructure state reads.
- **Local Active Health Probes** (`internal/application/service/health.go`): executed by the local agent directly against local workload ports without traversing `hbone.Server`.

### 3.2 Anti-Spoofing Trust Boundaries

1. **Authoritative Caller Identity Extraction (`hbone.Server.ServeHTTP`)**:
   - When `r.TLS != nil && len(r.TLS.PeerCertificates) > 0`, `hbone.Server` scans peer certificate `URIs` for a `spiffe://` URI (`uri.Scheme == "spiffe"`), setting `callerVerified = true`.
   - When `r.TLS != nil`, `hbone.Server` **MUST NEVER** fall back to `x-omnimesh-caller-identity` or `x-omnimesh-source-identity` HTTP headers, even if the certificate lacks a SPIFFE URI.
   - Only when mTLS is absent (`r.TLS == nil`, e.g. `spire.disabled == true`) may `hbone.Server` inspect `HeaderCallerIdentity` / `HeaderSourceIdentity` with `callerVerified = false`.
2. **Unverified Identity Gate**:
   - By default (`spire.disabled == false`), `allow_unverified_identity` resolves to `false`: unverified callers (`CallerVerified == false`) are rejected under `strict` mode (`AuthzReasonUnauthenticated`) and cannot bypass authorization via forged headers.
   - When `spire.disabled == true` and `allow_unverified_identity` is omitted (`nil`), it defaults to `true` for local/test deployments unless explicitly overridden (`allow_unverified_identity: false` or `AUTHZ_ALLOW_UNVERIFIED_IDENTITY=false`).
3. **Trust Domain Boundary**:
   - When `Engine` has a configured `trustDomain` (from `AuthorizationConfig.TrustDomain`, `SpireConfig.TrustDomain`, or parsed from `SpireConfig.ServerSVID`), selectors without an explicit `TrustDomain` or `SpiffeID` only match identities belonging to the local trust domain. Identities from foreign trust domains require explicit `TrustDomain` or `SpiffeID` policy rules.

---

## 4. Control Path vs. Data Path Engine (`internal/application/authz`)

Mirroring `internal/application/proxy/router.go` (`spec/routing.md` §3), the authorization engine strictly separates **control-path compilation** from **lock-free data-path evaluation**:

```mermaid
flowchart LR
    CP["Control Plane\n(ScopeSnapshot / ScopeUpdate)"] --> Compile["Control Path\n(Serialized via updateMu)\nMerge Local + CP Policies,\nIndex & Sort Buckets"]
    Local["Local Config\n(authorization.local_policies)"] --> Compile
    Compile --> Swap["Atomic Pointer Swap\n(atomic.Pointer[authzSnapshot])"]
    Swap -. Lock-Free Read .-> L4["L4 Data Path\nAuthorizeConnection"]
    Swap -. Lock-Free Read .-> L7["L7 Data Path\nAuthorizeHTTP"]
```

### 4.1 Control Path (Slow Path)

- `ApplySnapshot`, `ApplyUpdate`, and `SetLocalPolicies` are serialized under `updateMu`.
- Raw state (`cpPolicies`, `localPolicies`, `namespaces`, `servicesByIP`, `servicesByID`, `routes`) is updated on a cloned/replacement working copy.
- Before publishing, `compileSnapshotLocked` builds an immutable `*authzSnapshot`:
  1. **Action-Partitioned, Destination-Indexed Buckets**: Policies are partitioned by action (`deny`, `allow`, `dryRun`) and indexed into:
     - `exactDest map[serviceKey][]*compiledPolicy` — O(1) lookup for policies targeting a specific `(namespace, serviceName)`.
     - `nsWildcardDest map[string][]*compiledPolicy` — O(1) lookup for policies targeting `(namespace, "*")` or `(namespace, "")`.
     - `globalWildcardDest []*compiledPolicy` — policies targeting `("*", "*")` or `("", "*")`.
  2. **Deterministic Ordering**: Policies within each bucket are sorted lexicographically by `(Namespace, Name)` so decision metadata (`MatchedPolicy`) and evaluation logs are deterministic across all nodes.
  3. **Pre-Normalized Predicates**: HTTP methods are uppercased, HTTP header names are canonicalized via `http.CanonicalHeaderKey`, and L7 paths/gRPC targets are pre-trimmed at compile time.
  4. **Service & Label Indices**:
     - `servicesByIP` and `servicesByID` map `MeshAddr` and `(namespace, name)` to normalized protocol metadata.
     - `sourceLabelsByNode` and `sourceLabelsBySvc` index `RouteInfo.TargetNodes` labels for evaluating `Source.Labels` selectors.
     - `namespaceIsolation` maps namespace names to `strict` or `open`.
- Once compiled, `e.snapshot.Store(newSnapshot)` publishes the snapshot atomically.

### 4.2 Data Path (Hot Path)

- `AuthorizeConnection` and `AuthorizeHTTP` load the snapshot via a single lock-free `e.snapshot.Load()`.
- Evaluation inspects at most the 3 destination-relevant slices (`exactDest[destKey]`, `nsWildcardDest[destNS]`, `globalWildcardDest`) per action tier, avoiding full policy table scans.
- Metrics counters (`AuthzStats`) use lock-free `atomic.Uint64` increments.

---

## 5. Identity Parsing, Selector Matching & Evaluation Algorithm

### 5.1 SPIFFE Identity Parsing (`model.ParseSPIFFEIdentity`)

Canonical workload URI format:

```text
spiffe://<trust-domain>/ns/<namespace>/sa/<service-name>
```

Parsing rules:
1. Must begin with `"spiffe://"` and contain no `?` or `#` components.
2. `<trust-domain>` must be non-empty and consist only of lowercase ASCII SPIFFE trust-domain characters (`[a-z0-9._-]`).
3. Path segments must not contain empty segments, `"."`, or `".."`.
4. If the path consists of exactly 4 segments `["ns", namespace, "sa", serviceName]` with non-empty `namespace` and `serviceName`, `IsWorkload = true`, `Namespace = namespace`, and `ServiceName = serviceName`.
5. Other valid SPIFFE URIs (e.g., node/agent SVIDs `spiffe://omnimesh.local/spire/agent/...`) parse with `IsWorkload = false`, `Namespace = ""`, `ServiceName = ""`, and can still match `SpiffeID`, `TrustDomain`, or wildcard (`Namespace: "*", Name: "*"`) selectors.

### 5.2 Selector Matching Semantics

For a policy `P` to match a request `(caller, dest)`:

1. **Temporal Window (RFC-0004 §6.4)**:
   - Evaluated using `now := e.nowFn()` (`time.Now()` by default).
   - If `P.ValidFrom != nil && now.Before(*P.ValidFrom)`, `P` is inactive (skipped).
   - If `P.ValidUntil != nil && !now.Before(*P.ValidUntil)`, `P` is expired (skipped).
2. **Source Selector (`P.Source`)**:
   - **Identity**:
     - If `SpiffeID != ""`: `caller.Raw == SpiffeID`.
     - Else if `TrustDomain != ""`: `caller.TrustDomain == TrustDomain`.
     - Else if `engine.trustDomain != ""`: `caller.TrustDomain == engine.trustDomain`.
   - **Namespace & Name**:
     - If `Namespace != "" && Namespace != "*"`: requires `caller.IsWorkload && caller.Namespace == Namespace`.
     - If `Name != "" && Name != "*"`: requires `caller.IsWorkload && caller.ServiceName == Name`.
   - **Source Labels (`Source.Labels`)**:
     - If non-empty: every `(k, v)` must match simultaneously (AND logic) against `req.SourceLabels` (if provided) or against a workload endpoint's `Labels` in `sourceLabelsByNode[{caller.Namespace, caller.ServiceName, req.SourceNodeID}]`. If the instance is unknown (no verified node, or no instance of the service on that node), the safe answer depends on the action: an `ALLOW` policy does **not** match, and a `DENY` policy matches if any instance of the service has the labels (`sourceLabelsBySvc[{caller.Namespace, caller.ServiceName}]`).
     - `req.SourceNodeID` is the node that the calling agent proved (roadmap E04-10), never the plain `x-omnimesh-source-node` header:
       - Each `CONNECT` carries `Proxy-Authorization: Bearer <token>`. The token is a JWT of type `omnimesh-node-proof+jwt` that the calling agent signs with the private key of its own node SVID. It holds the node id (`sub`), the destination node (`aud`, `omnimesh:tunnel:<node id>`), an expiry of one minute, and the node certificate (`x5c`). No extra call to SPIRE is needed.
       - The receiving agent checks the certificate against the SPIRE trust bundle, the signature, that the certificate is the identity of the named node (`control_plane.node_spiffe_id_template`), the audience and the expiry. The clocks of two nodes may differ by one minute.
       - A tunnel without a valid proof gets HTTP `407` with `Proxy-Authenticate: Bearer` before any policy runs, and the log gives the reason.
       - **Upgrade all agents together:** an older agent sends no proof, so upgraded agents refuse its tunnels.
       - With SPIRE disabled (development only) there is no proof, and the header is used as the caller wrote it.
     - **Limits:** two instances of one service on the same node with different labels cannot be told apart: if any of them has the labels, the selector matches. A copied proof works for at most two minutes, only towards the same destination node, and only together with a certificate of the calling service.
3. **Destination Selector (`P.Destination`) & Ports**:
   - **Namespace & Name**: `""` or `"*"` matches any; otherwise exact equality with resolved `(DestNamespace, DestServiceName)`.
   - **Destination Labels (`Destination.Labels`)**: every `(k, v)` must match `req.DestLabels` (AND logic).
   - **Destination Ports (`P.DestinationPorts`)**: if non-empty, `req.DestPort` must be in the list (`req.DestPort > 0`).

### 5.3 Evaluation Precedence & Mode Truth Table

Evaluation executes in the following strict order:

1. **Global Disabled Mode**: If `mode == "disabled"`, return `Allowed: true, Reason: AuthzReasonDisabled`.
2. **Identity Verification & Parsing**:
   - If `!req.CallerVerified && !allowUnverified`: classify as `AuthzReasonUnauthenticated` and apply mode posture (below).
   - Else parse `callerID, ok := model.ParseSPIFFEIdentity(req.CallerIdentity)`: if `!ok`, classify as `AuthzReasonInvalidIdentity` and apply mode posture (below).
3. **Explicit `DENY` Policies (Highest Priority)**:
   - Evaluate matching `DENY` policies in `(Namespace, Name)` order.
   - At **L4**:
     - Any matching L4-only `DENY` policy (no L7 `Rules`) immediately denies (`ReasonExplicitDeny`) — or records `WouldDeny` under global `dry_run`.
     - Any matching L7-scoped `DENY` policy sets `hasMatchingL7Deny = true` so L7 inspection is forced on the connection.
   - At **L7**:
     - Any matching `DENY` policy (whose L7 `Rules` match if present, or L4-only) immediately denies (`ReasonExplicitDeny`) — or records `WouldDeny` under global `dry_run`.
4. **Explicit `ALLOW` Policies**:
   - Evaluate matching `ALLOW` policies in `(Namespace, Name)` order.
   - At **L4**:
     - An L4-only `ALLOW` matches immediately (`RequiresL7 = hasMatchingL7Deny`). If `hasMatchingL7Deny` is true and L7 enforcement is unavailable (`!req.InboundL7Available` or target protocol is `tcp`), fail closed with `ReasonL7Required`.
     - An L7-scoped `ALLOW` matches at L4 **only** if `req.InboundL7Available && effectiveProto != "tcp"`, returning `Allowed: true, RequiresL7: true, Reason: AuthzReasonExplicitAllowL7Deferred`. If the target service is `tcp` or inbound L7 is disabled, it is denied fail-closed (`ReasonL7Required`).
   - At **L7**:
     - An `ALLOW` policy matches if its L4 selectors match AND (it has no L7 `Rules`, OR at least one rule in `Rules` matches the HTTP/gRPC attributes).
     - If an L4-matching `ALLOW` policy exists with L7 rules that did not match, record `l7Mismatch = true`.
5. **Namespace Isolation (`open` vs `strict`)**:
   - If no explicit `ALLOW` matched, check the destination namespace's isolation mode (`NamespaceInfo.Isolation`, falling back to `AuthorizationConfig.NamespaceDefaultIsolation`, default `"strict"`).
   - If isolation is `"open"`, AND `callerID.IsWorkload`, AND `callerID.Namespace == destNamespace`, AND (`engine.trustDomain == ""` || `callerID.TrustDomain == engine.trustDomain`):
     - Traffic is allowed (`AuthzReasonNamespaceOpen`), with `RequiresL7 = hasMatchingL7Deny` (still enforcing L7 `DENY` policies; fail-closed with `ReasonL7Required` if `hasMatchingL7Deny` and L7 is unavailable).
   - Cross-namespace traffic is **never** permitted by `NamespaceIsolationOpen`.
6. **Default Posture by Global Mode** (table below).
7. **Dry-Run Policies (log only)**:
   - Any `ALLOW` or `DENY` policy can carry `dry_run: true`. Such a policy is under test: steps 3 to 6 use only the enforced policies, so it never changes `Allowed`, `Reason`, `MatchedPolicy` or `RequiresL7`. The legacy action `DRY_RUN` is read as `DENY` with `dry_run`.
   - When dry-run policies exist, the engine also runs steps 1 to 6 as if they were enforced (the shadow decision) and compares the two. In global `dry_run` mode, "allowed" below means allowed without `WouldDeny`, that is, what strict enforcement would do.
     - The decision allows and the shadow does not: `DryRun = true, WouldDeny = true`, `authz.dry_run.would_deny` is logged and `DryRunWouldDenyTotal` grows.
     - The decision does not allow and the shadow does: `WouldAllow = true`, `authz.dry_run.would_allow` is logged and `DryRunWouldAllowTotal` grows. In global `dry_run` mode the decision's own `WouldDeny` is cleared, since the flagged `ALLOW` covers the traffic.
     - In both cases `DryRunPolicy` names the dry-run policy responsible. When the two decisions agree, nothing is reported.
   - The shadow decision's `RequiresL7` is ignored, so a dry-run policy never forces L7 inspection. Its HTTP rules are checked only on requests that are inspected anyway. At L4, a dry-run `DENY` with HTTP rules is reported as `would_deny` when L7 is unavailable, because enforced it would refuse the connection (`l7_required`).
   - Purpose: test a new rule before enforcing it. To test a new deny rule, flag a `DENY`. To prepare default deny, run global `dry_run` mode with flagged `ALLOW` policies: each `would_allow` confirms a rule, and the remaining `would_deny` lines show the rules still missing.

| Evaluation Outcome | `strict` (Default) | `permissive` | `dry_run` | `disabled` |
|---|---|---|---|---|
| Unverified / Invalid Identity | **DENY** (`unauthenticated` / `invalid_identity`) | **ALLOW** (`permissive_default`) | **ALLOW** (`dry_run=true, would_deny=true`) | **ALLOW** (`disabled`) |
| Explicit `DENY` Matched | **DENY** (`explicit_deny`) | **DENY** (`explicit_deny`) | **ALLOW** (`dry_run=true, would_deny=true`) | **ALLOW** (`disabled`) |
| Explicit `ALLOW` Matched | **ALLOW** (`explicit_allow`) | **ALLOW** (`explicit_allow`) | **ALLOW** (`explicit_allow`) | **ALLOW** (`disabled`) |
| Same-NS `open` Isolation | **ALLOW** (`namespace_open`) | **ALLOW** (`namespace_open`) | **ALLOW** (`namespace_open`) | **ALLOW** (`disabled`) |
| No Policy Matched | **DENY** (`no_policy` / `l7_mismatch` / `l7_required`) | **ALLOW** (`permissive_default`) | **ALLOW** (`dry_run=true, would_deny=true`) | **ALLOW** (`disabled`) |

Dry-run policies do not appear in this table because they never change the outcome (step 7).

---

## 6. L4 vs. L7 Enforcement, L7 Rules & Anti-Bypass Guard

### 6.1 L7 Rule Matching (`HTTPAuthzRule` & `GRPCAuthzRule`)

Within a policy's `Rules []AuthzRule`:
- Multiple `AuthzRule` entries are **OR-ed**; fields within a single `HTTPAuthzRule` or `GRPCAuthzRule` are **AND-ed**.
- **`HTTPAuthzRule`**:
  - `Methods`: case-insensitive match (empty = all methods).
  - `PathExact` & `PathPrefixes`:
    - Target path is normalized before matching using `path.Clean` to prevent path-traversal bypasses such as `/api/v1/public/../admin` matching `/api/v1/public` (preserving trailing-slash semantics when the cleaned path represents a directory).
    - If both `PathExact` and `PathPrefixes` are empty, all paths match. If either is non-empty, the normalized path must satisfy at least one exact match or prefix match.
  - `Headers`: every `(k, v)` entry must equal `req.Headers.Get(k)` (case-insensitive header name lookup).
- **`GRPCAuthzRule`**:
  - Requires `req.IsGRPC == true` (`Content-Type` starts with `application/grpc`, case-insensitive).
  - `GRPCService` and `GRPCMethod` are parsed from the HTTP/2 `:path` (`/{service}/{method}`).
  - `Services`: exact match (or `"*"`; empty = all services).
  - `Methods`: exact match (or `"*"`; empty = all methods).

### 6.2 L4-to-L7 Deferral & Anti-Bypass Invariant

When an L4 connection is allowed solely because of an L7-scoped `ALLOW` policy (or when an L7-scoped `DENY` policy exists for the caller→destination pair), `AuthzDecision.RequiresL7` is set to `true` and propagated into `ConnectionMeta.AuthzRequiresL7`.

**Anti-Bypass Rule in `httpproxy.Bridge.Bridge`**:
If `meta.AuthzRequiresL7 == true`, the bridge **MUST NEVER** take raw L4 passthrough (`bridgeL4`):
- If inbound HTTP L7 inspection is disabled, or `meta.ConfiguredProto == ProtocolTCP`, or byte sniffing detects non-HTTP/TLS/timeout bytes (`meta.DetectedProto == ProtocolTCP`), `Bridge` immediately rejects with `domain.ErrForbidden`, logs `authz.denied` (`reason=l7_required`), and closes both connections without copying a single application byte to the target workload.

### 6.3 Mid-Connection Revocation

For persistent HTTP/1.1 keep-alive connections and multiplexed HTTP/2 / gRPC streams, `AuthzInterceptor.OnRequest` queries `authorizer.AuthorizeHTTP` on **every individual HTTP request or HTTP/2 stream**. When `ScopeUpdate` adds an emergency `DENY` policy or removes an `ALLOW` policy, subsequent requests on already-open connections are immediately denied with `403 Forbidden` or gRPC `PERMISSION_DENIED`.

The connection itself is also checked again, like in Istio (ztunnel) and Linkerd. This is what ends raw TCP connections (E04-12):

- **When**: 1 second after a change of policies, namespaces, services or routes, so that changes that belong together count as one, and once a minute, because policies can have a start and an end time.
- **What**: `hbone.Server` asks `Authorizer.RecheckConnection` for each open tunnel, with the request that opened it. It closes the tunnel when the answer is no. It also closes a raw TCP tunnel when the policies now need to see HTTP requests, which is not possible there. HTTP connections stay in that case, because their requests are checked one by one.
- **How**: the HTTP/2 stream of the tunnel is reset, so the caller does not take the end for a complete transfer. The connection to the service is closed. Other tunnels on the same connection stay.
- **Dry run**: policies in dry run never close a tunnel. The outcome is logged once when it changes.
- **Labels of the caller**: when the calling instance has no route any more, for example because its node shuts down, its last known labels count. Otherwise an `ALLOW` policy with source labels would cut its last connections.
- **Limit**: a gRPC stream or HTTP request that is already running is not stopped by a rule for requests, only by a policy for the connection.

### 6.4 Blocked Nodes

An operator blocks a node that was taken over with `omnimeshctl node block` (E04-12, omnimeshcontrol RFC-0007). The control plane sends the ids of all blocked nodes in the field `blocked_nodes` of `ScopeSnapshot` and changes in `ScopeUpdate`. Teleport calls the same thing a [lock](https://goteleport.com/docs/identity-governance/locking/). Each agent then has no connections with the node, in both directions:

- **Tunnels from the node**: `hbone.Server` closes the open ones and answers new ones with `403`. It does this after the proof of the calling node, so a blocked node cannot use the name of another node.
- **Tunnels to the node**: `ClientSideService` closes the open ones and opens no new ones. The router does not choose endpoints on the node (`spec/routing.md` §3.1).
- **At once**: without the delay of §6.3. The application on the other side sees a reset, not the end of the data.
- **Not a policy**: the check is `nodegate.Gate`, not the authorization engine. No `ALLOW` policy, dry run or `authorization.mode` can allow a blocked node.
- **Restarts**: the blocked nodes are part of the saved configuration (`spec/run-start.md`), so they stay blocked when the agent restarts while the control plane is down.

Limits:

- An agent that is not connected to the control plane learns of a block when it connects again.
- Without SPIRE a node's name is not proven, so a blocked node can call itself something else.

### 6.5 Protocol-Aware Deny Responses & Outbound Fail-Fast

| Target Protocol | Inbound Rejection (`hbone.Server` / `httpproxy.Bridge`) | Outbound Client Experience (`ClientSideService` + `RespondForbidden`) |
|---|---|---|
| **TCP** | `hbone.Server` returns HTTP `403` on HBONE `CONNECT`; target workload is never dialed. | Closes `localConn` immediately with **0 retries** (`spec/routing.md` §5.3). |
| **HTTP/1.1** | L4: `hbone.Server` returns `403` on `CONNECT`. L7: `httpproxy.Bridge` writes `HTTP/1.1 403 Forbidden` with `Connection: close`. | On L4 `403`, `RespondForbidden` sniffs HTTP/1.1 and sends `HTTP/1.1 403 Forbidden` (`Connection: close`) to the caller before closing `localConn`. On L7 `403`, relays the inbound `403` response directly. |
| **HTTP/2 (`h2c`)** | L4: `403` on `CONNECT`. L7: `httpproxy.Bridge` writes HTTP/2 `403 Forbidden`. | On L4 `403`, `RespondForbidden` serves HTTP/2 `403 Forbidden` on `localConn` then shuts down cleanly. |
| **gRPC (`h2c`)** | L4: `403` on `CONNECT`. L7: `AuthzInterceptor` returns `HTTP 200`, `Content-Type: application/grpc`, and trailing `Grpc-Status: 7` / `Grpc-Message: permission denied` (`OmitBody: true`). | On L4 `403`, `RespondForbidden` inspects `Content-Type: application/grpc` (or `RawProtocol == "grpc"`) and responds with `HTTP 200`, `Content-Type: application/grpc`, and trailing `Grpc-Status: 7` (`PERMISSION_DENIED`) so standard gRPC clients decode `codes.PermissionDenied`. |

---

## 7. Domain Models, Ports & Configuration Surface

### 7.1 `AppConfig.Authorization` JSON Schema & Env Overrides

```json
{
  "authorization": {
    "mode": "strict",
    "namespace_default_isolation": "strict",
    "allow_unverified_identity": false,
    "enforce_l7": true,
    "trust_domain": "omnimesh.local",
    "audit_log_allows": false,
    "local_policies": []
  }
}
```

| Field | Env Override | Default | Validation |
|---|---|---|---|
| `authorization.mode` | `AUTHZ_MODE` | `"strict"` | One of `"strict"`, `"permissive"`, `"dry_run"`, `"disabled"`. |
| `authorization.namespace_default_isolation` | `AUTHZ_NAMESPACE_DEFAULT_ISOLATION` | `"strict"` | One of `"strict"`, `"open"`. |
| `authorization.allow_unverified_identity` | `AUTHZ_ALLOW_UNVERIFIED_IDENTITY` | `false` *(auto `true` when `spire.disabled == true` unless explicitly set)* | Optional boolean (`*bool`). |
| `authorization.enforce_l7` | `AUTHZ_ENFORCE_L7` | `true` | Boolean. |
| `authorization.trust_domain` | `AUTHZ_TRUST_DOMAIN` | `""` *(falls back to `spire.trust_domain` or `spire.server_svid` trust domain)* | Empty or valid SPIFFE trust domain (`[a-z0-9._-]+`). |
| `authorization.audit_log_allows` | `AUTHZ_AUDIT_LOG_ALLOWS` | `false` | Boolean. |
| `authorization.local_policies` | — | `[]` | Valid action (`allow`/`deny`, or the legacy `dry_run`), optional `dry_run: true`, valid ports `1..65535`, valid RFC 3339 timestamps (`valid_from <= valid_until`), valid HTTP header names. |

### 7.2 Ports (`internal/port/inbound/authz.go` & `http_proxy.go`)

```go
type Authorizer interface {
    AuthorizeConnection(ctx context.Context, req model.AuthzRequest) model.AuthzDecision
    AuthorizeHTTP(ctx context.Context, req model.AuthzRequest) model.AuthzDecision
    RecheckConnection(ctx context.Context, req model.AuthzRequest, previous model.AuthzDecision) model.AuthzDecision
}

type AuthzPolicyUpdater interface {
    ApplySnapshot(snapshot *omnimeshv1.ScopeSnapshot)
    ApplyUpdate(update *omnimeshv1.ScopeUpdate)
}

type AuthzDecisionObserver interface {
    OnAuthzDecision(ctx context.Context, req model.AuthzRequest, decision model.AuthzDecision)
}

type HTTPForbiddenResponder interface {
    RespondForbidden(ctx context.Context, downstream net.Conn, meta model.ConnectionMeta) error
}
```

---

## 8. Observability & Audit Logging (RFC-0005 Alignment)

Every authorization decision updates lock-free atomic counters (`Engine.Stats()`) matching RFC-0005 §5.9:
- `AllowedTotal`, `DeniedTotal`, `DryRunWouldDenyTotal`, `DryRunWouldAllowTotal`, `PermissiveAllowTotal`
- Denial breakdown: `DeniedNoPolicyTotal`, `DeniedExplicitTotal`, `DeniedL7MismatchTotal`, `DeniedUnauthenticatedTotal`, `DeniedL7RequiredTotal`
- Cached policy count: `PoliciesCached`

Structured audit logs emit machine-parseable fields (correlating with `trace_id` and `request_id` at L7):
- `authz.denied` (always logged on denial)
- `authz.dry_run.would_deny` (logged in `dry_run` mode, or when a dry-run policy would deny traffic that is allowed; `dry_run_policy` names it)
- `authz.dry_run.would_allow` (logged when a dry-run `ALLOW` would allow traffic that is denied, or that global `dry_run` mode would deny; `dry_run_policy` names it)
- `authz.permissive.allow` (logged when `permissive` mode allows otherwise-unauthorized traffic)
- `authz.allowed` (logged only when `authorization.audit_log_allows == true`)

An optional `inbound.AuthzDecisionObserver` hook (configurable via `orchestrator.WithAuthzObserver`) enables future OpenTelemetry metrics/span adapters without adding OTel dependencies into the domain or application layers.

---

## 9. Component Mapping & Verification Plan

| File | Responsibility |
|---|---|
| [`internal/domain/errors.go`](../internal/domain/errors.go) | `ErrForbidden`, `ErrInvalidAuthzConfig`, `ErrUnauthorized`; `TunnelStatusError.Is(ErrForbidden)`; `HTTPRejectError.OmitBody`. |
| [`internal/domain/model/authz.go`](../internal/domain/model/authz.go) | SPIFFE URI parser, `AuthzPolicy`, `AuthorizationConfig`, `AuthzRequest`, `AuthzDecision`, `AuthzStats`, validation. |
| [`internal/domain/model/http_headers.go`](../internal/domain/model/http_headers.go) | Extend `ConnectionMeta` with `RawProtocol`, `DestPort`, and `AuthzRequiresL7`. |
| [`internal/domain/model/app_config.go`](../internal/domain/model/app_config.go) | Add `Authorization` config, defaults, `AUTHZ_*` env overrides, validation. |
| [`internal/port/inbound/authz.go`](../internal/port/inbound/authz.go) | `Authorizer`, `AuthzPolicyUpdater`, `AuthzDecisionObserver` ports. |
| [`internal/port/inbound/http_proxy.go`](../internal/port/inbound/http_proxy.go) | `HTTPForbiddenResponder` optional interface. |
| [`internal/application/authz/engine.go`](../internal/application/authz/engine.go) | Lock-free snapshot-compiled L4/L7 authorization evaluator, `ScopeSnapshot`/`ScopeUpdate` ingestion, metrics, audit logs. |
| [`internal/application/httpproxy/interceptor_authz.go`](../internal/application/httpproxy/interceptor_authz.go) | Per-request/per-stream L7 `AuthzInterceptor` and gRPC `PERMISSION_DENIED` formatting. |
| [`internal/application/httpproxy/bridge.go`](../internal/application/httpproxy/bridge.go) | `SetAuthorizer`, anti-bypass `AuthzRequiresL7` guard, `OmitBody` support, `RespondForbidden`. |
| [`internal/adapter/inbound/hbone/server.go`](../internal/adapter/inbound/hbone/server.go) | Hardened mTLS SPIFFE extraction, L4 `AuthorizeConnection` gate before local dial, `ConnectionMeta` enrichment. |
| [`internal/adapter/inbound/hbone/open_tunnels.go`](../internal/adapter/inbound/hbone/open_tunnels.go) | Checks open tunnels again after a change, and closes those that are no longer allowed. |
| [`internal/application/nodegate/gate.go`](../internal/application/nodegate/gate.go) | Refuses connections with blocked nodes and closes the open ones (§6.4). |
| [`internal/application/proxy/server.go`](../internal/application/proxy/server.go) | Expose `SetAuthorizer` and `PoliciesChanged` on `ServerSideService`. |
| [`internal/application/proxy/client.go`](../internal/application/proxy/client.go) | Protocol-aware `RespondForbidden` on peer `403` in `ClientSideService`; closes tunnels to blocked nodes. |
| [`internal/application/orchestrator/orchestrator.go`](../internal/application/orchestrator/orchestrator.go) | Build `authz.Engine`, wire to `ServerSideService` & `httpBridge`, sync snapshots and streaming updates. |

### Verification Coverage

1. Unit tests for SPIFFE URI parsing, `AuthorizationConfig` validation, and `AUTHZ_*` environment overrides.
2. `authz.Engine` unit tests covering default-deny, `ALLOW` / `DENY` precedence, wildcards, namespace `open` vs `strict` isolation, source/destination labels, trust-domain anti-spoofing, unverified identity gating, all 4 modes, temporal policies, HTTP/gRPC L7 rules with path traversal rejection, L4 deferral, `ScopeSnapshot`/`ScopeUpdate` lifecycle, `-race` concurrency, and benchmarks (`BenchmarkAuthorizeConnection`, `BenchmarkAuthorizeHTTP`).
3. `httpproxy` tests for `AuthzInterceptor` (HTTP/1.1, HTTP/2, gRPC Trailers-Only `PERMISSION_DENIED`), `AuthzRequiresL7` L4 bypass rejection, and `RespondForbidden`.
4. `hbone` mTLS tests verifying denied callers never trigger a local backend dial and cannot spoof `x-omnimesh-caller-identity`.
5. End-to-end integration tests across `ClientSideService` → HBONE mTLS → `ServerSideService` + `httpproxy.Bridge` + `authz.Engine` (TCP, HTTP/1.1 keep-alive mid-connection revocation, gRPC `codes.PermissionDenied`, and L4 bypass prevention).
6. `Orchestrator` tests verifying startup snapshot, reconnect snapshot, streaming updates, and invalid authz config fail-fast.
