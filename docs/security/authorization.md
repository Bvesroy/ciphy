# Ciphy Authorization

| Field | Value |
|---|---|
| Status | **PRELIMINARY — design-only, 2026-12-12.** Matrix derived from `interface-contract.md:60-82` route list + parenthetical authority hints, and `internal/core/core.go` types. Implementation landing in parallel; each cell is a test obligation, not a proven enforcement. OPEN-VERIFY items are called out explicitly. |
| Companion | `authentication.md` (who you are), `privacy-model.md` (what the server learns anyway). |

## 1. Principals and roles

**Conversation roles** (ordered; `RoleRank` in `core.go:53-66`):

| Role | Rank (`core.go`) | Meaning |
|---|---|---|
| owner | 4 | Conversation creator/owner (`Conversation.OwnerID`, `core.go:121`) |
| admin | 3 | Conversation admin (not to be confused with *server* admin, below) |
| moderator | 2 | Moderator |
| member | 1 | Ordinary member |
| *(unknown/non-member)* | 0 | No rights; unknown role strings rank 0 — **verify** server never stores/accepts unknown roles on write |

**Server role** is separate: `User.Role` is `"user" | "admin"` (`core.go:74`).
Server admins get the `/admin/*` routes. The contract phrase "Admin (role
admin or OWNER)" (`interface-contract.md:78`) is ambiguous between server
admin and conversation-owner readings — **must be resolved in code review:
server-admin functions (audit log, report resolution, disabling arbitrary
users) must require the server role, never mere conversation ownership.**
Audit F-15a.

**Membership predicate:** `IsMember(u)` = member row exists ∧ not banned
(`core.go:139-143`). Banned ⇒ treated as non-member for read/post. Every
conversation-scoped handler must start from this predicate (or a stricter
role check), evaluated from the *token's* user — never from client-supplied
`user_id` fields. This "server derives actor" rule is the core authz invariant.

## 2. Authorization matrix (contract-derived; verify every cell)

Legend: **O** owner · **A** conversation admin · **M** moderator ·
**m** member · **SA** server admin · **—** none. "?" = contract silent →
implementation must pin it before launch (OPEN-VERIFY).

| Operation (route, `interface-contract.md`) | O | A | M | m | SA | Notes / open questions |
|---|---|---|---|---|---|---|
| Create conversation (`POST /conversations`, `:69`) | — | any authenticated user creates; becomes owner (verify) |
| Create DM find-or-create (`POST /conversations/dm`, `:69`) | any authenticated user toward target (verify block interaction, §4) |
| Read conversation + members (`GET /conversations/{id}`, `:69`) | ✓ | ✓ | ✓ | ✓ | ? (SA break-glass only, audited — verify) | Non-member must get 403/404 uniformly (pin anti-enumeration choice) |
| List my conversations (`GET /conversations`) | own memberships only, for every authenticated user |
| Rename (`PATCH /conversations/{id} {name}`, `:69`) | ? likely O/A — **pin** | member rename must not be possible by default |
| Add member (`POST .../members {user_id, role}`, `:69`) | ? likely O/A/M? — **pin**; granted role ≤ caller's rank (escalation guard, §3) |
| Remove member (`DELETE .../members/{uid}`) | ? likely O/A, rank > target (cannot remove owner) — **pin** |
| Ban/unban (`POST .../ban {user_id, banned}`) | ? likely M+ with rank > target — **pin** (contract implies moderation power; `core.go:110`) |
| Mute (`Member.Muted`, `core.go:111`) | ? — no route in contract list; if implemented, M+ (**pin or drop**) |
| Invite create (`POST .../invites {max_uses, expires_in_hours}`) | ? likely O/A/M — **pin** |
| Join via invite (`POST /invites/{code}/join`, `:70`) | holder of valid unexpired code within `MaxUses` (`core.go:195-204`); joins as member (role escalation via join must be impossible) |
| Send message (`POST .../messages`, `:71`) | ✓ members only, ¬banned; blocked-counterpart rules §4; scheduled/forward/reply fields must reference same-conversation messages (verify) |
| Read history (`GET .../messages?before_seq&limit`) | ✓ members only. E2EE history returns ciphertext+wraps; server cannot filter content it cannot read |
| Search messages (`GET .../messages/search?q=`) | members only; **E2EE search is local-client only** (`interface-contract.md:53`) — server search must never receive E2EE plaintext queries as a feature promise |
| Edit message (`PATCH /messages/{id}`, `:72`) | sender only (contract explicit). Editing changes Body — for E2EE, edit must re-wrap to current devices; verify old wraps/Seq semantics |
| Delete message (`DELETE /messages/{id}`) | sender **or moderator+** (contract explicit, `:72`) |
| Pin/unpin (`POST /messages/{id}/pin`) | ? likely M+ — **pin** |
| React/unreact (`POST/DELETE /messages/{id}/reactions`) | ✓ members |
| Mark read (`POST /conversations/{id}/read {seq}`) | ✓ members; seq must not exceed latest (verify clamping) |
| Save/bookmark (`POST /messages/{id}/save|bookmark`, `GET /saved`, `GET /bookmarks`, `:73`) | owner-of-list only; message must be readable by caller at save time (verify re-checks on later list) |
| Block/unblock/list (`POST/DELETE/GET /blocks`, `:74`) | self only; effects §4 |
| Report (`POST /reports`, `:74`) | any authenticated user; target existence/type validated (`core.go:220-222`) |
| Presence read (`GET /presence/{user_id}`, `:76`) | ? any authenticated user vs participants-only — **pin** (privacy, `privacy-model.md`) |
| Typing (`WS {type:"typing"}`, `:81`) | members only (verify server drops typing for non-members) |
| Files init/upload chunk/complete (`:75`) | conversation members (upload), owner for own files; chunk write must bind to in-progress upload owner (verify) |
| File download (`GET /files/{id}/download`) | **owner or conversation member** (contract explicit, `:75`) |
| File preview (`GET /files/{id}/preview`, text ≤64 KiB) | ? inherit download rule — **pin explicitly**; must not bypass membership |
| File list/delete (`GET /files`, `DELETE /files/{id}`) | list = own/member-visible (pin); delete = owner (and M+? **pin**) |
| Public user/device keys (`GET /users/{id}`, `GET /users/search?q=`, `:67`) | any authenticated user (discovery by design; enumeration risk §6) |
| Devices (`GET/POST /devices`, `DELETE /devices/{id}`, `:68`) | self only (all) |
| Webhooks (`POST/GET/DELETE /webhooks`, `:77`) | self only for own webhooks; events/payloads §`threat-model.md 5.7` SSRF |
| Hook token create (`POST /hooks/token`) | self only; returns raw once |
| Hook post (`POST /hooks/{token}`, unauthenticated-by-account) | capability = token; **scope ?** own conversations only — pin (F-12) |
| Federation post (`POST /federation/v1/messages`, `:79`) | valid HMAC **and** claimed user is member of target conversation, else 403 (contract explicit) |
| Admin audit/reports/disable (`/admin/*`, `:78`) | **SA only** (resolve ambiguity §1); disable target cannot be self/other SA without guardrails (pin) |
| Health (`GET /healthz`, `:80`) | unauthenticated by design; must leak nothing beyond status/version |

## 3. Escalation guards that must exist (verify)

1. **Role grant ≤ own rank.** `POST .../members {role}` must reject granting
   a rank above the caller's (a moderator must not mint admins; an admin
   must not mint owners unless owner-transfer is a designed, audited flow —
   contract defines none).
2. **Rank over target for moderation.** Ban/remove/delete-message powers
   apply only to strictly lower ranks (and never to the owner). `RoleRank`
   exists precisely for this (`core.go:53-66`).
3. **Owner immutability.** Owner cannot be removed/banned/demoted by
   anyone below owner; owner transfer unspecified → treat as absent.
4. **Actor derivation.** Handlers ignore client-supplied sender/actor IDs;
   `Message.SenderID` (`core.go:152`) is set by server from token. Edit
   checks compare against stored `SenderID`, not payload.
5. **Conversation binding.** `reply_to`, `forwarded_from`, `file_ids`,
   invite codes, federation `to_conversation_id` must resolve inside the
   caller's authorized conversation set — cross-conversation references
   are the classic IDOR here.
6. **Unknown role = 0 = no rights** (`core.go:64-65`); write paths must
   validate role strings against the four known roles.

## 4. Blocks and bans — two different mechanisms

- **Conversation ban** (`Member.Banned`): per-conversation, set by
  moderators (pin exact ranks §2). Effect: `IsMember` false → no read,
  no post (`core.go:142`). Does not delete their past messages (pin:
  leave vs scrub — contract silent; default keep, attributed).
- **User block** (`POST /blocks {user_id}`, `ErrBlocked`→403,
  `interface-contract.md:74`, `core.go:267,278`): personal, bilateral.
  **Contract does not specify enforcement points.** Implementation must
  pin and test at minimum: (a) blocked user cannot DM the blocker
  (incl. find-or-create DM reuse), (b) blocked user's messages are not
  delivered/rendered to the blocker in shared groups (or are — documented
  either way), (c) search/presence visibility. Until pinned, F-16 stays
  OPEN-VERIFY; UI must not promise block semantics beyond what ships.
- Blocks do **not** confer moderation powers and bans do not create blocks;
  keep the mechanisms separate in code and docs.

## 5. Replay & idempotency (authz-adjacent integrity)

- Message send is idempotent on `(sender, client_msg_id)` per conversation
  (`core.go:145-152`, `interface-contract.md:71,118-120`): a retry replay
  returns the original insert, never a duplicate. Enforce as a store
  uniqueness constraint under concurrency — app-level check-then-insert
  races. `client_msg_id` entropy/format is client-chosen: **verify** the
  server treats it as opaque and length-caps it (abuse via giant keys).
- Federation requests carry no nonce/timestamp (`interface-contract.md:79`):
  replay safety depends entirely on the same idempotency absorbing
  replays — **verify** federation inserts reuse the `(sender,
  client_msg_id)` path, else add replay handling by ADR.
- WS replay on reconnect (`before_seq` paging) must re-run membership
  checks at sync time, not trust a stale session's earlier access
  (member removed/banned mid-session ⇒ next sync 403s).

## 6. Discovery surfaces (intentionally broad, still authz-relevant)

`GET /users/{id}` returns public user + device pubkeys and
`GET /users/search?q=` provides user search to any authenticated account
(`interface-contract.md:67`). This enables contact discovery *and*
enumeration/scraping of the user directory incl. everyone's device keys —
which is also what makes server key-substitution (§`threat-model.md` 5.2)
possible. Accept for v1, rate-limit search (F-10), and never expose
`PasswordHash`, tokens, hook tokens, or emails-equivalents (none defined)
through these projections (`PublicUser`, `core.go:80-91`).

## 7. Re-verification checklist (post-integration)

Cell-by-cell authz tests for §2 (including every "?" pinned in code +
tests), escalation guards §3, block enforcement §4, idempotency-under-
concurrency §5, SA-vs-owner resolution §1, federation member check.
Publish the pinned matrix back into this file; until then OPEN-VERIFY.
