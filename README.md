> **Fork notice:** This is fx-studio's modified fork of
> [Solusi-Koding/gdrive-s3](https://github.com/Solusi-Koding/gdrive-s3) (AGPL-3.0),
> operated as a small multi-tenant service at drive.fx-studio.web.id.
> See [FORK.md](FORK.md) for attribution and everything that differs from upstream.

# gdrive-s3

Self-hosted S3-compatible object storage that keeps its data in Google Drive. Connect as many Google accounts as you like and gdrive-s3 pools their free space into one bucket store that works with the AWS CLI, rclone, restic, and any S3 SDK.

[![Rust](https://img.shields.io/badge/Rust-2024-000000?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![axum](https://img.shields.io/badge/axum-0.8-6E4A7E)](https://github.com/tokio-rs/axum)
[![SQLite](https://img.shields.io/badge/SQLite-sqlx-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org)
[![SvelteKit](https://img.shields.io/badge/SvelteKit-Svelte_5-FF3E00?logo=svelte&logoColor=white)](https://svelte.dev)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?logo=tailwindcss&logoColor=white)](https://tailwindcss.com)
[![Google Drive API](https://img.shields.io/badge/Google_Drive-API_v3-4285F4?logo=googledrive&logoColor=white)](https://developers.google.com/drive)
[![S3 compatible](https://img.shields.io/badge/S3-compatible_·_SigV4-569A31?logo=amazons3&logoColor=white)](./docs/s3-api.md)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](./LICENSE)

![gdrive-s3 console: storage pool overview, Drive accounts, buckets, and the object browser](./docs/media/demo.webp)

---

## Features

### Storage pool
- **Many Drive accounts, one pool:** new data goes to the enabled account with the most free space.
- **Cross-account chunking:** an object larger than any single account's free space is split across several accounts. Multipart parts are written straight to Drive, so nothing is staged on local disk.
- **Streaming reads,** including byte ranges that span chunks.
- **Narrow scope:** only `drive.file` is requested, so the app sees the files it created and nothing else in the user's Drive.
- **Safe deletes:** Drive files of replaced or deleted objects are removed after a grace period, so in-flight downloads finish.
- **Accept writes toggle** per account, plus quota refresh and per-account usage.

### S3 API
- Buckets, objects, listing (v1/v2), ranges, conditional requests, copy, batch delete, and multipart uploads. See [the full list](./docs/s3-api.md).
- **AWS Signature V4:** header auth, presigned URLs, and `aws-chunked` streaming bodies with per-chunk signature verification.
- **Path-style** out of the box; virtual-host style with `S3_DOMAIN`.

### Console
- **Overview** of the combined pool, with ready-to-copy AWS CLI and rclone snippets.
- **Bucket and object browser:** folders, upload, download, and shareable download links.
- **Access keys** per user.
- **Guided Google OAuth setup:** drop the client JSON from Google Cloud and you are done.
- **Multi-user:** open or closed registration; every user's accounts, buckets, and keys are isolated. The platform admin manages users and the OAuth client.
- **Hardened sign-in:** throttled login attempts, sessions revoked on password change, OAuth flows bound to the browser that started them.
- **Dark mode** and a mobile layout.

### Self-hosting
- **One binary** serving the S3 API and the console, with SQLite as the only database.
- **Local test accounts** to try everything without Google.
- **Runs anywhere** a Rust binary does: a small VPS, a home server, or behind any reverse proxy.

## Quick start

Requirements: Rust (stable), Node 22.17+ with pnpm.

```sh
cp .env.example backend/.env   # set ADMIN_PASSWORD and APP_SECRET

cd frontend && pnpm install && pnpm build && cd ..
cd backend && cargo run --release
```

Open the console at http://localhost:9001, create an access key, then:

```sh
aws configure set aws_access_key_id <ACCESS_KEY>
aws configure set aws_secret_access_key <SECRET_KEY>
aws --endpoint-url http://localhost:9000 s3 mb s3://backups
aws --endpoint-url http://localhost:9000 s3 sync ./photos s3://backups/photos
```

## Documentation

| Document | Contents |
|---|---|
| [Getting started](./docs/getting-started.md) | Running locally, configuration, local test accounts |
| [Connecting Google accounts](./docs/google-oauth.md) | Google Cloud project, consent screen, OAuth client |
| [Deployment](./docs/deployment.md) | Release build, running as a service, reverse proxy, backups |
| [S3 API](./docs/s3-api.md) | Supported operations, authentication, client examples |
| [Architecture](./docs/architecture.md) | How objects map to Drive files, project layout, limits |

## Contributing

Pull requests and bug reports are welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) first. Report security issues privately as described in [SECURITY.md](./SECURITY.md).

## Disclaimer

This project is not affiliated with or endorsed by Google or Amazon. Pooling storage across Google accounts may conflict with Google's terms of service; you are responsible for how you use the accounts you connect. The SQLite database is the only index of where your data lives, so back it up, and keep independent copies of anything you cannot afford to lose.

## License

Copyright (C) 2026 Solusi Koding

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](./LICENSE).

If you run a modified version as a network service, the AGPL requires you to offer its source code to the users of that service.

## Contact

Built by [@rizalahmaddd](https://github.com/rizalahmaddd). Need help or a custom setup?

- WhatsApp: [+62 857-7777-5477](https://wa.me/6285777775477)
- Website: [solusikoding.com](https://solusikoding.com)
