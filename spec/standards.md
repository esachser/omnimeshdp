# Standards

The agent uses published standards for identity, TLS and tunnels, so that people can look up how a part works and use common tools with it. This page says which standard each part follows, where the code is, and what is our own. The control plane has its own page: `docs/standards.md` in omnimeshcontrol.

When you add a mechanism, look for a standard and for another project that uses it first. If something must be our own, add it to the last table with the reason.

## Identity

| Part | Standard | Code |
|---|---|---|
| Identity of services and nodes | [SPIFFE ID](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) | `internal/domain/model/node_identity.go` |
| Certificates of services and nodes | [X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md), exactly one URI SAN | `internal/adapter/outbound/spiffe` |
| Own certificate and trust bundles | [SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md), with the go-spiffe library | `internal/adapter/outbound/spiffe/tls_provider.go` |
| Certificates of the service processes on the node | SPIRE [Delegated Identity API](https://spiffe.io/docs/latest/deploying/spire_agent/#delegated-identity-api). It belongs to SPIRE, not to the SPIFFE standard | `internal/adapter/outbound/spiffe/delegated_provider.go` |
| Proof of each announced service | [JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md), issued by SPIRE | `internal/adapter/outbound/spiffe/delegated_provider.go` |
| Proof of the calling node | JWT ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)) signed as JWS with the certificate in `x5c` ([RFC 7515 section 4.1.6](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.6)). It follows the JWT best practices ([RFC 8725](https://www.rfc-editor.org/rfc/rfc8725)): fixed algorithms, an audience and an explicit type | `internal/adapter/outbound/spiffe/node_proof.go` |

## TLS and tunnels

| Part | Standard | Code |
|---|---|---|
| Encryption between agents, both sides show a certificate | TLS 1.3 ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)) or 1.2 | `internal/adapter/inbound/hbone` |
| Tunnels | HTTP `CONNECT` ([RFC 9110 section 9.3.6](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6)) over HTTP/2 ([RFC 9113 section 8.5](https://www.rfc-editor.org/rfc/rfc9113#section-8.5)). Istio calls this [HBONE](https://istio.io/latest/docs/ambient/architecture/hbone/) | `internal/adapter/inbound/hbone` |
| Asking for the certificate of one service | Server Name Indication ([RFC 6066 section 3](https://www.rfc-editor.org/rfc/rfc6066#section-3)). The names end in `.invalid` ([RFC 6761 section 6.4](https://www.rfc-editor.org/rfc/rfc6761#section-6.4)) | `internal/domain/model/service_identity.go` |
| A tunnel to another service than the certificate's | Status 421 ([RFC 9110 section 15.5.20](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.20)) | `internal/adapter/inbound/hbone/server.go` |
| Closing one tunnel after a policy change | Stream reset, `RST_STREAM` ([RFC 9113 sections 5.4.2 and 8.5](https://www.rfc-editor.org/rfc/rfc9113#section-5.4.2)). Istio and Linkerd also check open connections again | `internal/adapter/inbound/hbone/open_tunnels.go` |
| Refusing a blocked node | Status 403 ([RFC 9110 section 15.5.4](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.4)). Open tunnels are reset as after a policy change, and the local connection of the calling application with a TCP reset ([RFC 9293 section 3.10.4](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4)). Teleport blocks nodes the same way ([locks](https://goteleport.com/docs/identity-governance/locking/)) | `internal/application/nodegate`, `internal/adapter/inbound/hbone/server.go`, `internal/application/proxy/client.go` |
| Sending the proof of the calling node | `Proxy-Authorization` ([RFC 9110 section 11.7.2](https://www.rfc-editor.org/rfc/rfc9110#section-11.7.2)) with the scheme `Bearer` ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)). Without a valid proof: status 407 with `Proxy-Authenticate` ([RFC 9110 section 15.5.8](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.8)) | `internal/adapter/inbound/hbone/client.go`, `server.go` |
| End of a certificate | Validity period ([RFC 5280 section 4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5)). HTTP/2 forbids to authenticate again on an open connection ([RFC 9113 section 9.2.3](https://www.rfc-editor.org/rfc/rfc9113#section-9.2.3)), so new tunnels need another connection. Open tunnels stay, as in Istio and Linkerd. The setting `disconnect_expired_cert`, which Teleport has too, closes them | `internal/adapter/inbound/hbone/certificate_expiry.go` |

## HTTP and observability

| Part | Standard | Code |
|---|---|---|
| Traces | [W3C Trace Context](https://www.w3.org/TR/trace-context/) | `internal/application/httpproxy/interceptor_trace.go` |
| Metrics and traces export | [OpenTelemetry](https://opentelemetry.io/docs/specs/otlp/) (OTLP) | `internal/adapter/outbound/oteltelemetry` |
| Finding HTTP/2 in plain connections | Connection preface ([RFC 9113 section 3.4](https://www.rfc-editor.org/rfc/rfc9113#section-3.4)) | `internal/application/httpproxy/sniff.go` |

## Our own

| Part | Why |
|---|---|
| Headers `x-omnimesh-*` | They carry mesh data that has no standard header, for example the id of the service instance |
| `x-omnimesh-real-dest` | RFC 9110 says that the target of `CONNECT` is the destination of the tunnel. We send the address of the agent there, and the destination in this header. To be corrected in roadmap task E04-14 |
| Form of the server name: a hash of the SPIFFE ID | A SPIFFE ID is not a valid host name. The hash also hides the name of the service, because SNI is not encrypted |
| Claims of the node proof: the node id as `sub`, `omnimesh:tunnel:<node id>` as `aud` | No finished standard describes this proof. The IETF draft [Workload Proof Token](https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/) is close, but it needs a token (WIT) that SPIRE supports only as an experiment. Look at it again when it is an RFC |
