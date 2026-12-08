# ICT Change Records + Risk Register (secured)

Start:  docker compose up -d --build
Open:   https://localhost   (accept the one-time certificate warning when using "tls internal")
Login:  the ADMIN_USER / ADMIN_PASSWORD in the hidden file ".env" - you must set a new password at first login.
Stop:   docker compose down      (data is kept)
Backup: docker compose cp web:/data/app.db ./backup.db

".env" starts with a dot, so it is HIDDEN by default.
  Windows: File Explorer > View > Show > Hidden items.   Mac: press Cmd+Shift+.

Security built in: hashed passwords, 10+ char password rule, forced first-login change, lock after 5 wrong
attempts (15 min), 30-min idle sign-out, CSRF tokens, security headers, HTTPS (Caddy), app runs as non-root,
and an Audit Trail (admin menu) recording sign-ins, creates, edits (old -> new values) and deletes.
Roles: viewer = read; editor = add/edit; admin = also delete + manage users + audit trail.
