# Stack guide

The checks are the same for every app; where to look differs. Read the section for the detected stack only. A stack that isn't here still gets a full audit: find the entry points, the identity check, the data layer and the output layer, then run the same checks. Look up the framework's current security docs rather than guessing.

Contents: [Any stack](#any-stack) · [Node](#node-nextjs-express-nestjs) · [PHP](#php-laravel-wordpress-plain-php) · [Python](#python-django-flask-fastapi) · [Java/Kotlin](#java-kotlin-spring) · [C#](#c-aspnet) · [Go](#go) · [Ruby](#ruby-on-rails) · [Mobile](#mobile-flutter-react-native-android-ios) · [Desktop](#desktop-electron-tauri) · [Static or serverless](#static-sites-serverless-supabase-firebase) · [No source code](#no-source-code)

## Any stack
1. **Entry points**: routes, webhooks, queues, cron, WebSocket, GraphQL resolvers, RPC, file imports.
2. **Identity**: is protection on by default with listed exceptions (good), or added route by route (find the forgotten ones)?
3. **Order matters**: middleware registered after a route doesn't protect it.
4. **Escape hatches**: every framework is safe by default until someone uses its raw function. Search for those.

Monorepo or several apps: list them, audit each with its own stack section, then check the trust between them.

## Node (Next.js, Express, NestJS)
- Audit: `npm audit --omit=dev`, `pnpm audit`, `yarn npm audit`.
- Next.js: middleware is not enough by itself; server actions are public endpoints; props passed to client components reach the browser.
- Express: order of `app.use`, `trust proxy` setting, `helmet`, body size limit.
- NestJS: global guard versus `@UseGuards`, `@Public()` exceptions, `ValidationPipe({ whitelist: true })`.
- Raw functions: Prisma `$queryRawUnsafe`, Sequelize `literal`, Knex `raw`. Mongo: an object where a string was expected (`{"$ne": null}`).
- GraphQL: authorisation per resolver, depth/cost limit, introspection in production.

## PHP (Laravel, WordPress, plain PHP)
- Audit: `composer audit`.
- Laravel: `php artisan route:list -v` shows the real middleware (it boots the app, so get the user's OK). `APP_DEBUG=false`, `APP_KEY` secret, `$fillable` over `$guarded = []`, policies on each model action, `{!! !!}`, `DB::raw`/`whereRaw`. Only `public/` may be the web root.
- WordPress: nonces **and** `current_user_can` on every AJAX/REST action, `permission_callback`, `$wpdb->prepare`, `esc_*`; plugin and theme versions.
- Plain PHP: every `.php` file is an entry point; each needs the session check itself. PDO prepared statements, `htmlspecialchars`, `password_hash`, `session_regenerate_id` at login, no PHP execution in upload folders.

## Python (Django, Flask, FastAPI)
- Audit: `pip-audit`.
- Django: `python manage.py check --deploy`; `SECRET_KEY`, `DEBUG`, `ALLOWED_HOSTS`, `@csrf_exempt`, `.raw()`/`.extra()`, `mark_safe`. DRF: `DEFAULT_PERMISSION_CLASSES` (the built-in default is AllowAny), querysets filtered by user, `fields = '__all__'`.
- Flask: no auth or CSRF built in; decorator order (`@login_required` must sit *below* `@app.route`, or it does nothing); debugger on means code execution.
- FastAPI: dependency on router or app versus route; `response_model` to stop over-exposure; docs pages in production.

## Java, Kotlin (Spring)
- Audit: OWASP dependency-check, or `mvn versions:display-dependency-updates`.
- Read `SecurityFilterChain` top to bottom: the first match wins, and it should end with `anyRequest().authenticated()`. Actuator endpoints exposed. `csrf().disable()` is fine only without cookies. Method security must be enabled for `@PreAuthorize` to work. Concatenated JPQL, entity binding (mass assignment), XML entities.

## C# (ASP.NET)
- Audit: `dotnet list package --vulnerable --include-transitive`.
- Fallback policy requiring login versus per-controller `[Authorize]`; `[AllowAnonymous]` overrides it. `UseAuthentication` before `UseAuthorization`. `FromSqlRaw` versus `FromSqlInterpolated`. Binding to entities, `Html.Raw`, antiforgery, connection strings in `appsettings.json`.

## Go
- Audit: `govulncheck ./...`.
- Middleware groups and what sits outside them; `Sprintf` in SQL; `text/template` used for HTML; `InsecureSkipVerify`; server timeouts; `http.MaxBytesReader`; `pprof` exposed; data races on shared maps.

## Ruby on Rails
- Audit: `bundle audit`, `brakeman`.
- `before_action :authenticate_user!` with its `only`/`except`; `current_user.orders.find(id)` rather than `Order.find(id)`; `permit!`; string `where`; `html_safe`; `master.key` committed.

## Mobile (Flutter, React Native, Android, iOS)
- Anything in the app can be extracted: no real secrets inside. The API must enforce every rule itself.
- Tokens in Keystore/Keychain (`flutter_secure_storage`), not SharedPreferences/AsyncStorage. No cleartext traffic, no accept-all certificates. Exported activities and deep links validate input. WebView JavaScript bridges. No personal data in logs or push text. Signing keys not in the repo.

## Desktop (Electron, Tauri)
- Electron: `contextIsolation` on, `nodeIntegration` off, sandbox on, narrow validated IPC, blocked navigation and `openExternal` allowlist, signed updates. A shipped DB password belongs to every user who installs it. Tauri: minimal capability allowlist.

## Static sites, serverless, Supabase, Firebase
- Supabase: RLS on for every table in exposed schemas, policies not `true`, `service_role` key server-only, storage bucket policies. Firebase: Firestore/Storage rules, not the web key, are the protection.
- Serverless: function URLs without auth, over-broad IAM roles, shared state between calls, spending limits.

## No source code
Only a URL, or a client's build: confirm that the user owns it or has written permission. Without source, do passive checks only: headers, cookies, TLS, visible bundle, public files that the site itself links. Say clearly that this is a surface check and not an audit, and ask for the code.
