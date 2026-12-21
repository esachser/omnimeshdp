# Starting OmnimeshDP

## Introduction

This document describes how to start OmnimeshDP.
It must follow some steps and fail if any step fails.

## Steps

1. Read configuration from file or env.
1. Connect to the Spire Agent to get a mTLS configuration.
   - The node id (`control_plane.node_id`, env `NODE_ID`) must be 1 to 253 letters, digits, `.`, `-` or `_`.
   - The agent's own SVID must be the identity of its node: `control_plane.node_spiffe_id_template` (env `NODE_SPIFFE_ID_TEMPLATE`, default `spiffe://{trust_domain}/omnimesh/node/{node_id}`) filled with the trust domain of `spire.trust_domain`, or else of `spire.server_svid`. Otherwise the agent stops with `ErrNodeIdentityMismatch`, naming both identities. The control plane refuses such an agent anyway; how a node gets its SVID is in omnimeshcontrol RFC-0007.
   - The node SVID is used only towards the control plane. Incoming tunnels are answered with the SVID of the destination service's process (`spec/authorization.md`, destination identity), so the SVID provider must also give certificates by process id.
1. Open the internal and external ports to listen for incoming connections.
   - The next step must only run after this one succeeds.
1. Connect to the Control Plane using the mTLS configuration from step 2.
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
   - This should run until the application is stopped.
1. Clean up and exit.