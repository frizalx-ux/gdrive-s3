# About this fork

This repository is a **fork of [Solusi-Koding/gdrive-s3](https://github.com/Solusi-Koding/gdrive-s3)**
by Solusi Koding (@rizalahmaddd), used under the **GNU Affero General Public
License v3.0** (see `LICENSE`; the original copyright belongs to Solusi Koding).

It contains the modified version operated by **fx-studio** as a small
multi-tenant service at `drive.fx-studio.web.id`. In line with the AGPL, the
complete source of the modified version running as that network service is
published here.

## Changes vs. upstream (commit dfeec41)

**Google sign-in (SSO) + invite-only tenants**
- "Sign in with Google" for console users, reusing the app's Google OAuth
  client with a login-purpose state token (`backend/src/drive.rs`,
  `backend/src/admin.rs`, `frontend/src/routes/login/+page.svelte`,
  new `frontend/src/routes/auth/callback/+page.svelte`)
- Accounts are created only by the admin (Add-user form /
  `POST /api/admin/users`); uninvited or disabled accounts are rejected
- Public registration flipped to opt-in in `backend/src/config.rs`, so it can
  never open by accident

**Per-tenant caps**
- Admin-configurable limits on Drive accounts, buckets, and access keys per
  tenant (`check_tenant_limit`, `GET/PUT /api/admin/limits`, admin page form);
  unset = unlimited, admins exempt

**Per-user monthly bandwidth cap**
- New `bandwidth_usage` table (`backend/migrations/0005_bandwidth_usage.sql`)
- Uploads and downloads (including previews) are counted per user login in
  `backend/src/storage.rs`; transfers stop at the monthly cap
  (1 TB in the fx-studio deployment) with a clear test-phase message
- Test-phase limits banner in the console layout

**In-app media preview / streaming**
- Preview routes with a content-type allowlist (images, MP4/WebM/MOV video,
  audio, PDF, plain text), inline disposition, and full HTTP range support so
  video seeking works (`backend/src/admin.rs`, `backend/src/s3.rs`,
  bucket page viewer UI) — preview traffic is bandwidth-counted like downloads

**SSO callback fix**
- `/auth/callback` added to the logged-out allowed pages in
  `frontend/src/routes/+layout.svelte`; without it the layout guard bounced
  returning Google sign-ins to `/login` before the session was stored


**Public-read buckets (opt-in)**
- `PUBLIC_BUCKETS` env var (comma-separated, e.g. `music`): anonymous
  GET/HEAD of objects in the named buckets only, for serving public
  assets (fx-studio uses it for a CC0 music library fetched by autopost
  kits). Writes, bucket listing, subresources, the console, and every
  other bucket keep full SigV4/session auth; bucket-name matching is
  exact and case-sensitive. Unset (default) = upstream behavior, every
  S3 request authenticated (`backend/src/config.rs`, `backend/src/s3.rs`)

Everything else is upstream gdrive-s3, unchanged. Deployment/operations notes
for the fx-studio instance are kept separately.
