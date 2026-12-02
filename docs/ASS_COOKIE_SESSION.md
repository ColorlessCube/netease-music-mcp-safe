# Optional ASS Cookie-only NetEase session

The default service uses native QR login (or the existing deployment-level fallback).
Set ASS_NETEASE_CONFIG_FILE only after the dedicated read-only ASS grant and a
fresh Browser Sync snapshot exist. In explicit ASS mode the service does not read
its existing SQLite NetEase session or environment cookie as a fallback, and
does not provide the native QR and logout tools. Unset the configuration and
restart to return to the original source; ASS mode does not modify native state.

## Deployment

1. Keep the existing MCP authentication and read/write policy. Prefer read-only
   for the initial canary. Use an ASS Tenant Key with REST metadata and value-read
   permissions and exactly one explicit UUID grant for the approved
   cookie.netease.new item. Do not reuse a producer key or a consumer key with
   grants for MoviePilot, Goofish, or other items.
2. Provide the bootstrap JSON and the read Key as two read-only, regular 0600
   files accessible to the service UID. The config and Key file path must be
   absolute, within the container if using Docker; direct symlinks are refused.
   Never use environment variables for the Key itself. Example (all identifiers
   and the UID are illustrative, not production values):

   {
     "origin": "https://ass.example.test:18443",
     "key_file": "/run/netease-ass/reader.key",
     "key_id": "11111111-1111-4111-8111-111111111111",
     "tenant_id": "22222222-2222-4222-8222-222222222222",
     "secret_id": "33333333-3333-4333-8333-333333333333",
     "account_id": "new",
     "netease_user_id": 123456
   }

   Use the final HTTPS ASS API origin, not a redirecting vanity domain or a URL
   with a path. Set ASS_NETEASE_CONFIG_FILE=/run/netease-ass/config.json and mount
   only the two private files into the service as read-only. The account_id is
   the ASS session label and determines the exact item name; netease_user_id
   pins the separate numeric account identity expected from NetEase itself.
   If the deployment Dockerfile copies Python files individually, include
   ass_cookie_source.py in its COPY alongside server.py. There are no new
   Python dependencies.
3. With an authenticated MCP client, call get_netease_login_status. Expect
   source=ass_cookie_v1 and authenticated=true; this makes the read-only
   NetEase account verification call. Then make one permitted read-only
   business call (for example list_my_playlists) without exporting the results,
   cookies or identifiers. A health endpoint returning 200, an ASS write
   receipt or a browser Cookie snapshot is not a proof of NetEase account auth.
   Do not add read scopes or switch accounts to make the check pass.

The adapter accepts only the ASS Cookie v1 envelope for exact
https://music.163.com and projects only applicable unexpired MUSIC_U and __csrf
root-path cookies for that host; ambiguous duplicate names are rejected.
Snapshots must have been observed in the last hour. Every newly fetched
snapshot is verified against the configured account before any business call;
a verified cookie may be reused in memory for at most five seconds. A failed
grant, expired Cookie or wrong account never falls back to another source.
Network redirects are refused for the ASS reader and authenticated NetEase API.
The bootstrap supports already signed-in browser sessions, not the upstream QR
handshake, CAPTCHA, cookie renewal or background browser login. Resign into
NetEase in the authorized browser if it expires.
