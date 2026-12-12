# Tailscale ACL for Ciphy (apply in the admin console)

Tailscale is already installed/authed on the Mac and phone (same tailnet
`bhaveshkr211@`). The default ACL lets every tailnet device reach every port.
Restrict Ciphy to owned devices only — paste into
https://login.tailscale.com/admin/acls (policy editor), keeping groups/users
from your existing policy:

```json
{
  "acls": [
    { "action": "accept", "src": ["autogroup:member"], "dst": ["*:8080", "*:443"] }
  ]
}
```

Notes:
- `443` is needed for `tailscale serve` HTTPS; `8080` for direct HTTP.
- This template allows any member device → any device on those ports. Tighten
  `src` to your user/group and `dst` to the Mac's hostname if you add more
  tailnet devices later:
  `{ "action": "accept", "src": ["bhaveshkr211@"], "dst": ["bhaveshs-macbook-air:8080", "bhaveshs-macbook-air:443"] }`
  (use your exact tailnet user/hostname labels from `tailscale status`).
- ACL changes are account-level: apply them yourself in the admin console
  (no CLI/API token automation was used).

Verify after applying: from the phone (mobile data), `ciphy whoami` against
`https://bhaveshs-macbook-air.tail8ba308.ts.net` still works; from a
non-member device it should time out.
