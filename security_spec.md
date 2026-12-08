# Security Specification & Payload-First TDD

## 1. Data Invariants
1. **PII Isolation**: Email addresses and private settings in `/usersPrivate/{userId}` can never be read, listed, or written by any user other than `userId`. `/publicUsers/{userId}` never stores PII (`email`, `phone`, `address`), and `list` queries are strictly constrained to `resource.data.discoverable == true || resource.data.uid == request.auth.uid`.
2. **Identity Integrity**: Every document containing `uid`, `senderId`, or `createdBy` must equal `request.auth.uid` on creation and remains immutable afterward.
3. **Master Gate Membership**: Channel messages in `/rooms/{roomId}/messages/{messageId}` require either an active `/rooms/{roomId}/members/{request.auth.uid}` membership document (for channels) or inclusion in `dmParticipantIds` (for DMs).
4. **Channel vs DM Separation**: DM rooms (`type == 'dm'`) must have `isPublic == false` and `dmParticipantIds.size() == 2` containing `request.auth.uid`. Public channels (`type == 'channel'`) must have `isPublic == true` and `dmParticipantIds.size() == 0`.
5. **Atomicity Guarantee**: Creating a message in `/rooms/{roomId}/messages/{messageId}` must atomically update the parent `/rooms/{roomId}` document's `lastMessageAt == request.time` via `getAfter`.
6. **Temporal Integrity**: All `createdAt`, `updatedAt`, `joinedAt`, `lastReadAt`, and `lastMessageAt` timestamps must equal `request.time`.
7. **Terminal Soft-Delete Locking**: Once a message reaches `isDeleted == true`, its text and deletion flag cannot be reverted or modified.
8. **Strict Key & Size Bounds**: Every collection enforces `keys().hasAll(...)` + `keys().hasOnly(...)` on create, `affectedKeys().hasOnly(...)` per action on update, `isValidId()` on document path variables, and `.size()` limits on all strings and lists.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Shadow Field Injection on Public Profile**: `{ uid: "u1", displayName: "Alice", ..., isAdmin: true }` -> `PERMISSION_DENIED` (`hasOnly` rejects `isAdmin`).
2. **PII Cross-User Read/Write**: User `u2` attempts `get(/usersPrivate/u1)` or `list(/usersPrivate)` -> `PERMISSION_DENIED` (`isOwner(userId)` blocks `u2`, `list` disabled).
3. **Spoofed Sender ID on Message**: User `u2` sends message with `senderId: "u1"` -> `PERMISSION_DENIED` (`data.senderId == request.auth.uid`).
4. **Unverified Email Write**: Authenticated user with `email_verified: false` creates a room or message -> `PERMISSION_DENIED` (`isVerified()` gate).
5. **ID Poisoning**: Creating `/rooms/invalid!id_with_1500_chars...` -> `PERMISSION_DENIED` (`isValidId(roomId)` rejects non-matching/oversized IDs).
6. **Orphaned Message Write (Bypassing Room Membership)**: User `u2` posts a message in a channel without a `/rooms/{roomId}/members/u2` doc -> `PERMISSION_DENIED` (`exists(.../members/u2)` Master Gate).
7. **DM Snooping / Hijack**: User `u3` attempts to read or post in DM between `u1` and `u2` -> `PERMISSION_DENIED` (`request.auth.uid in room.dmParticipantIds`).
8. **Non-Atomic Message Write (Skipping Room Summary Sync)**: Writing a message without updating parent `/rooms/{roomId}.lastMessageAt` in the same batch -> `PERMISSION_DENIED` (`getAfter(...).data.lastMessageAt == request.time`).
9. **Client Clock Spoofing**: Sending `createdAt: Timestamp(2020-01-01)` -> `PERMISSION_DENIED` (`data.createdAt == request.time`).
10. **Arbitrary Reaction Key Poisoning**: Updating `reactions` with `{ hackKey: ["u1"] }` or >50 items -> `PERMISSION_DENIED` (`reactions.keys().hasOnly(...)` and size bounds).
11. **Resurrecting Deleted Message**: Updating a message where `existing().isDeleted == true` back to `isDeleted: false` -> `PERMISSION_DENIED` (terminal state lock `!existing().isDeleted`).
12. **Privilege Escalation in Room Member Role**: Non-owner user joins public channel with `role: "owner"` -> `PERMISSION_DENIED` (only room `createdBy` may set `role: "owner"`).
