//! Инструкции агенту: что умеет сервер и как им пользоваться.

/// Текст, отдаваемый MCP-клиенту в instructions сервера.
pub const SERVER_INSTRUCTIONS: &str = "\
MCP server for the hostvds.com cloud (OpenStack). The cloud covers servers and their \
lifecycle (Nova), block-storage volumes and snapshots (Cinder), networks, routers, \
floating IPs and security groups (Neutron), images (Glance) and the noVNC console.

Toolsets:
- `servers`: server list, card, create, delete, start, stop, reboot, rebuild, resize, rescue, flavors;
- `console`: noVNC console URLs for servers;
- `ssh-keys`: SSH keypairs for servers;
- `volumes`, `snapshots`: block storage and its backups;
- `images`: images available to the project (ids for create/rebuild);
- `metrics`: server metrics (cpu, memory and more) with measures for a period;
- `networks`, `routers`, `floating-ips`, `security-groups`: private networks and addressing.

Notes for the agent:
- The server runs read-only by default. Write and destructive tools appear only \
  when the profile access level is raised; missing tools are a sign the level is \
  too low, not a malfunction.
- Destructive tools (`servers-delete`, `volumes-delete`, `snapshots-delete`, \
  `keypairs-delete`, `servers-rebuild` and other deletes) require `confirm: true` \
  in the arguments. Without it nothing is executed: ask the user before confirming.
- Tool names derive from operations with dots replaced by dashes (`servers.list` \
  is exposed as `servers-list`); both spellings are accepted in calls.
- Ids are picked from the lists first: `images-list` and `flavors-list` give ids \
  for `servers-create`; `keypairs-list` gives key names; `networks-list` shows the \
  external network for floating IPs and router gateways.
- List operations paginate with `marker` (the id of the last item of the previous \
  page) and `limit`.
- Power actions change the server state immediately: confirm the intent with the \
  user before stopping or rebooting a server. `servers-rebuild` destroys all data \
  on the server; `servers-rescue` reboots the server into a repair environment \
  (`servers-unrescue` brings it back).
- Metrics tools read the region the profile is pinned to; pick the metric name \
  from `metrics-list` and the period with `start`/`stop` (ISO 8601).
- A created server is in the `BUILD` state for a while; poll `servers-get` until \
  `ACTIVE`. After `servers-resize` the server needs `servers-resize-confirm` or \
  `servers-resize-revert`.
- The profile pins a region (set in `hostvds-com-mcp ui`): tools see the servers \
  of that region only. Servers in other regions of the same account need a profile \
  with that region, because the region is part of the API endpoint URLs.
- Errors are returned as `isError` results without credentials; a rejected login \
  means the credentials in `hostvds-com-mcp ui` should be re-entered.
";
