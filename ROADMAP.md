# Payment Swift Bank — Roadmap

## Phase 0 — Ship blockers (done in this release)
- [x] Invitation code enforced at /register
- [x] savedMethod sent from registration form
- [x] Preserve admin-defined extra-field keys across label edits
- [x] /admin/withdrawal-topup resolves the pending tx (no double-debit)
- [x] Token invalidation on password reset / change (tokenVersion)
- [x] Reset-OTP attempt limit (5) + lockout
- [x] Store fieldLabels with withdrawal tx
- [x] Client forces logout on 401/404 from /me
- [x] Re-encode both source files as UTF-8 (fix mojibake)
- [x] CSV formula-injection guard (client + server export)
- [x] Admin chat badge updates on tab open
- [x] /chat/send rejects admin tokens (use /admin/chat/reply)
- [x] Drop allMethods from publicSettings
- [x] Netlify Blobs wired (users, transactions, notifications, audit,
      settings, sessions, pending_registrations, chat, counters)
- [x] HTML-escape helper used in all email bodies
- [x] Modal focus trap + aria-live toasts
- [x] Panel render signature diffing (reduces DOM churn)

## Phase 1 — Hardening
- [ ] Rate limit /login, /forgot-password, /reset-password, /search-recipient
- [ ] Store money as integer cents everywhere (migration script)
- [ ] WebSocket or SSE replaces 4s polling
- [ ] Session revoke button in Security panel
- [ ] 2FA (TOTP) wired to has2FA flag
- [ ] Audit log viewer filters + pagination
- [ ] Admin "impersonate read-only" for support debugging

## Phase 2 — Compliance & scale
- [ ] KYC hooks (provider webhook) before first withdrawal
- [ ] Remove silent-topup OR add mandatory user-visible ledger entry (done — neutral ledger entry added)
- [ ] GDPR export + delete endpoints
- [ ] Transaction archival (>500/user → cold Blob key)
- [ ] Multi-region Blobs / read replica
- [ ] Email deliverability: DKIM/SPF/DMARC on sending domain
- [ ] Provider-agnostic email abstraction

## Phase 3 — Product
- [ ] Multi-currency accounts
- [ ] Scheduled/recurring transfers
- [ ] Dispute / chargeback flow
- [ ] Referral program (invitation code becomes per-user)
- [ ] Web push notifications alongside email
