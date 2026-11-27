# Security Specification — 혼술바 모호 (Admin RBAC + Public Read)

## 1. Data Invariants
1. Every document in `/prompts/{promptId}` must have an ID matching `^[a-zA-Z0-9_\-]+$` (length 1..128).
2. Every document in `/prompts/{promptId}` must contain strictly the four allowed keys: `title`, `category`, `content`, `createdAt` (no shadow/ghost fields).
3. `title` must be a non-empty string with length 1..100.
4. `category` must strictly be one of `"사진 합성"`, `"스타일 변환"`, `"캐릭터·포스터"`.
5. `content` must be a non-empty string with length 1..10000.
6. `createdAt` must equal `request.time` on `create` and must remain immutable (`incoming().createdAt == existing().createdAt`) on `update`.
7. Guests (unauthenticated visitors) may only read (`get`, `list`) `/prompts/{promptId}`.
8. Only the verified administrator (`request.auth != null && request.auth.token.email == 'kimmigun0607@gmail.com' && request.auth.token.email_verified == true`) may `create`, `update` (`title`, `category`, `content` only), or `delete` documents in `/prompts/{promptId}`.

## 2. Dirty Dozen Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Create**: Guest attempts to create a prompt -> Rejected by `isAdmin()`.
2. **Non-Admin Authenticated Create**: Signed-in user with different email attempts create -> Rejected by `isAdmin()`.
3. **Unverified Admin Email Spoof**: Token with `email: "kimmigun0607@gmail.com"` and `email_verified: false` -> Rejected by `email_verified == true`.
4. **Unauthenticated Update/Delete**: Guest attempts update or delete -> Rejected by `isAdmin()`.
5. **Shadow Field Injection**: Admin sends `{ ..., isPinned: true }` -> Rejected by `hasOnly`.
6. **Immutable `createdAt` Tampering**: Admin attempts to modify `createdAt` during update -> Rejected by `incoming().createdAt == existing().createdAt` & `affectedKeys().hasOnly(['title', 'category', 'content'])`.
7. **Spoofed `createdAt` on Create**: Admin sends client-side timestamp on create -> Rejected by `incoming().createdAt == request.time`.
8. **Invalid Category Enum**: Admin sends `category: "기타"` -> Rejected by `isValidPromptCategory`.
9. **Empty / Oversized Title**: `title` empty or >100 chars -> Rejected by size check.
10. **Empty / Oversized Content**: `content` empty or >10000 chars -> Rejected by size check.
11. **Type Poisoning**: `content` is number/map instead of string -> Rejected by `is string`.
12. **Invalid Document ID**: Path `/prompts/bad$id!` -> Rejected by `isValidId(promptId)`.
