# Starting OmnimeshDP

## Introduction

This document describes how to start OmnimeshDP.
It must follow some steps and fail if any step fails. The one exception is a control plane that cannot be reached (steps 4 and 5).

## Steps

1. Read configuration from file or env.
1. Connect to the Spire Agent to get a mTLS configuration.
   - The node id (`control_plane.node_id`, env `NODE_ID`) must be 1 to 253 letters, digits, `.`, `-` or `_`.
   - The agent's own SVID must be the identity of its node: `control_plane.node_spiffe_id_template` (env `NODE_SPIFFE_ID_TEMPLATE`, default `spiffe://{trust_domain}/omnimesh/node/{node_id}`) filled with the trust domain of `spire.trust_domain`, or else of `spire.server_svid`. Otherwise the agent stops with `ErrNodeIdentityMismatch`, naming both identities. The control plane refuses such an agent anyway; how a node gets its SVID is in omnimeshcontrol RFC-0007.
   - The node SVID is used only towards the control plane. Incoming tunnels are answered with the SVID of the destination service's process (`spec/authorization.md`, destination identity), so the SVID provider must also give certificates by process id.
1. Open the internal and external ports to listen for incoming connections.
   - The next step must only run after this one succeeds.
1. Connect to the Control Plane using the mTLS configuration from step 2.
   - If it cannot be reached, or does not answer the registration within 30 seconds, the agent starts with its saved configuration (see below) and keeps trying to connect. Without a usable one it stays not ready, says why in `/readyz`, and keeps trying.
   - If it refuses the node (`PermissionDenied`, `Unauthenticated` or `InvalidArgument`), the agent deletes the saved configuration and stops. A control plane that rejects the certificate already in the TLS handshake cannot be told apart from one that is down, so there the saved configuration is used until it is too old.
   - The first wait between attempts is `control_plane.retry_interval` (default 5 seconds). It doubles up to 60 seconds. Each wait is shortened by a random part of up to half, so that agents do not return all at once. The waits start again from the beginning after a connection that lasted at least 60 seconds.
1. Receive the inicial ScopeSnapshot and prepare routing config.
1. Extract namespace subnets from the initial ScopeSnapshot.
1. Use packet processsor to configure packet filtering.
1. Read from config and files what services to deploy.
1. Send and receive updates to/from Control Plane and update routing config and packet filtering.
   - With SPIRE enabled, each service is announced with a JWT-SVID of the process listening on its port, for the audience `omnimesh:announce:<node SPIFFE ID>` (omnimeshcontrol RFC-0007). A service that cannot be proven yet, for example because it has not started, is logged once per reason, tried again every 5 seconds and announced when it can be proven. The others do not wait for it. A service without a `port` cannot be proven.
   - After a reconnection the registration carries new proofs, because the control plane drops the routes of services it does not prove.
   - After applying a message, the agent confirms its number to the control plane. The initial ScopeSnapshot is confirmed after step 7. If the packet filter could not be updated, the confirmation carries the error, and the update is tried again with every following message until it works. A control plane that does not number its messages gets no confirmation.
   - If a number is missing, the configuration may be incomplete, so the agent connects again and gets a new ScopeSnapshot.
   - The SPIRE agent must list this node's SPIFFE ID in `authorized_delegates`.
   - If the agent started with its saved configuration and the control plane refuses the node once it can be reached, the agent stops. An agent that the control plane has accepted since it started keeps running after a refusal, but its saved configuration is deleted.
   - This should run until the application is stopped.
1. Clean up and exit.

## Saved configuration

The agent keeps the configuration it uses in a file, so that it can start while the control plane is down.

| Setting | Environment variable | Default |
|---|---|---|
| `control_plane.saved_config_file` | `CONTROL_PLANE_SAVED_CONFIG_FILE` | Linux: `/var/lib/omnimeshdp/saved-config.json`. macOS: `/Library/Application Support/OmnimeshDP/saved-config.json`. Windows: `%ProgramData%\OmnimeshDP\saved-config.json` |
| `control_plane.saved_config_max_age` | `CONTROL_PLANE_SAVED_CONFIG_MAX_AGE` | `24h`. `0` turns the saved configuration off |

- It has services, routes, traffic and authorization policies, namespaces and blocked nodes. It has no keys, certificates or tokens. The health of endpoints is left out, because it would be out of date.
- It is written 5 seconds after a change and when the agent stops. A configuration that could not be applied at the start is not saved.
- The age counts from the last moment the agent was known to be connected, not from the last change.
- Only the agent's user and administrators can access the file. The agent does not use it, and logs why, if others can write to it, if it belongs to another user, if it is damaged or too old, or if it is of another node or control plane address.
- The checksum in the file finds damage. It does not protect against somebody with administrator rights on the node, who can also change the agent itself. Such a person can change where this node sends traffic and what this node accepts, but not what other nodes accept: the receiving agent checks the caller's certificate and applies its own policies.
