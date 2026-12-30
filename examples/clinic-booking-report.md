# Security audit: clinic booking app
2026-12-30 · Full audit · No git repository, so no commit to name · Done by one model (Claude Opus 5.6), no helpers

## Verdict
**No, it is not safe to put online yet.** Anyone on the internet, without logging in, can download every patient's name, phone number and diagnosis, in two different ways. Fix F1 and F2 first; both are small changes. If the app is already online, take it offline or block those two addresses today, and see "Owner actions".

| Critical | High | Medium | Low |
|---|---|---|---|
| 3 | 1 | 3 | 3 |

## Fix in this order
Effort: S = under an hour, M = a few hours.

1. **F1** Patient export is open to everyone (S to close, M to add a staff role)
2. **F2** Doctor search lets anyone read the database (S)
3. **F3** Any patient can cancel anyone's booking (S)
4. **F4** Debug mode is on and reachable from the network (S)
5. **F5** Patient bio can run code in the browser (S)
6. **F6** Other websites can act as a logged-in patient; weak cookie settings (S–M)
7. **F7** No activity log and no request limits (M)
8. **F8–F10** Hardening (S each)

## Findings

### F1 · Critical · Confirmed · Patient export needs no login
- **Check:** #1, #9
- **Where:** `app.py:45-48`
- **What can happen:** Anyone who opens `/patients/export` gets the name, phone number and diagnosis of every patient.
- **How:** Open the address. No account needed.
- **Evidence:** `@login_required` is written *above* `@app.route`. Flask therefore registers the unprotected function, and the login check is never used. I ran the real function with no login: it returned all test patients, while `/bookings` and `/me` correctly returned 401.
- **Fix:** Swapping the two lines is **not enough**: every logged-in *patient* could then still download everyone's records. The app has no staff role, so add one, stored in the database, and check it:
  ```python
  def staff_required(f):
      @wraps(f)
      @login_required
      def inner(*args, **kwargs):
          # is_staff(): look the user up in your staff table; never trust a value sent by the browser
          if not is_staff(session["user_id"]):
              abort(403)
          return f(*args, **kwargs)
      return inner

  @app.route("/patients/export")
  @staff_required
  def export_patients(): ...
  ```
  Staff ids must not be confused with patient ids: today `user_id` is treated as a patient id everywhere. Until staff login exists, remove this route.
- **Re-test:** No login gives 401, a patient gives 403, staff still get the export.
- **Status:** Open

### F2 · Critical · Confirmed · SQL injection in doctor search
SQL injection means a visitor can type database commands into an input and the app runs them.
- **Check:** #10
- **Where:** `app.py:53-54`
- **What can happen:** Anyone can read any table the app's database login can read, including diagnoses, without logging in.
- **How:** Send this as `city`: `' UNION SELECT name, diagnosis FROM patients -- ` (the trailing space matters).
- **Evidence:** `city` goes from the web address straight into the SQL text. I ran the real function with that value: it returned test patients' names and diagnoses in place of doctors.
- **Fix:** Use a placeholder, as the other queries already do:
  ```python
  return jsonify(query("SELECT name, speciality FROM doctors WHERE city = %s", (city,)))
  ```
- **Re-test:** The text above returns an empty list; a real city still lists its doctors.
- **Status:** Open

### F3 · Critical · Confirmed · Any patient can cancel any booking
- **Check:** #3, #19, #28
- **Where:** `app.py:38-42`
- **What can happen:** One logged-in patient can cancel other people's appointments, and could wipe the clinic's whole schedule by trying number after number.
- **How:** Log in as any patient and send a POST to `/bookings/<number>/cancel`.
- **Evidence:** The update checks only the booking number, not whose booking it is. Running the real function as patient 1 cancelled patient 2's booking. `/bookings` (line 35) does check the owner.
- **Fix:**
  ```sql
  UPDATE bookings SET status = 'cancelled'
  WHERE id = %s AND patient_id = %s AND status = 'booked'
  ```
  Pass `(booking_id, session["user_id"])`. Replace `'booked'` with your real "active" status, so past visits cannot be cancelled. Return 404 when no row changed; `query()` will need to return the row count for that. Today it answers "ok" even if the booking doesn't exist.
- **Re-test:** Patient 1 gets 404 for patient 2's booking and it stays booked; patient 1 can still cancel their own.
- **Status:** Open

### F4 · High · Likely · Debug mode on, open to the whole network
- **Check:** #20
- **Where:** `app.py:71`
- **What can happen:** Error pages show your source code to visitors. The same page has a console that can run commands on the server. It is protected by a PIN, so an attacker would also need that PIN.
- **How:** Cause an error, for example `/doctors?city='`, and read the page.
- **Evidence:** `host="0.0.0.0", debug=True` is in the code, and I confirmed that input causes an unhandled error. **Unconfirmed link:** this applies only if the app is started with `python app.py`. If a server such as gunicorn loads it, this line never runs. I found no deployment files that would tell.
- **Fix:** `app.run()` with no debug and no `0.0.0.0`; run the live site with gunicorn or waitress behind a web server. Add a plain error page.
- **Re-test:** The address above (or any forced error) shows a generic error with no code.
- **Status:** Open

### F5 · Medium · Likely · Patient bio is shown as raw HTML
This is XSS: text saved in a profile runs as code in the browser of whoever views it.
- **Check:** #7
- **Where:** `templates/me.html:2`
- **What can happen:** A script stored in a bio runs on that patient's page and could act as them.
- **Evidence:** `| safe` switches off Flask's built-in protection. **Unconfirmed link:** nothing in these files saves a bio, so I can't see who can write it. Here each patient sees only their own bio, which limits the harm. It becomes High if staff see bios this way, or if someone else can edit them.
- **Fix:** Change to `{{ patient.bio }}`. If formatting is needed, clean the HTML with a maintained library first.
- **Re-test:** A bio of `<img src=x onerror=alert(1)>` shows as plain text.
- **Status:** Open

### F6 · Medium · Confirmed in code · Weak login cookie settings, no cross-site protection
- **Check:** #15, #16, #30
- **Where:** `app.py:6-7` (settings missing), `app.py:38` (affected action)
- **What can happen:** Another website could make a logged-in patient's browser cancel a booking (called CSRF). Without the `Secure` setting, the cookie can also travel over an unencrypted connection. A stolen cookie stays valid for up to 31 days, Flask's default, and logging out cannot cancel a copy.
- **Evidence:** No `SESSION_COOKIE_*` settings, no CSRF token or Origin check. Some browsers block part of this by default, but not all of them do.
- **Fix:**
  ```python
  app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax",
                    PERMANENT_SESSION_LIFETIME=timedelta(hours=8))
  ```
  Also add `from datetime import timedelta`, and a CSRF token (Flask-WTF) or an Origin check on every POST. `Secure` needs HTTPS; switch it off only on your own computer. The shorter lifetime logs out people with older sessions.
- **Re-test:** A POST from another site is refused; cancelling from your own site still works.
- **Status:** Open

### F7 · Medium · Confirmed in code · No activity log, no request limits
- **Check:** #8, #12
- **Where:** all of `app.py`
- **What can happen:** Someone could copy all records or try thousands of booking numbers, and the app would neither slow them down nor record who did it.
- **Evidence:** No logging or limiting code. A web server in front may do some of this; I could not see one.
- **Fix:** Record user, IP, action and time for exports, cancellations, refused requests and logins. Never log diagnoses. Limit login, export, search and cancel (for example Flask-Limiter with shared storage).
- **Re-test:** About 50 rapid requests start returning 429; an export appears in the log.
- **Status:** Open

### F8 · Low · Confirmed in code · No security headers
- **Check:** #14. **Where:** `app.py` (none set)
- **Fix:** Send `X-Content-Type-Options: nosniff`, `Content-Security-Policy` including `frame-ancestors 'none'`, `Referrer-Policy`, and HSTS once HTTPS works. The web server can add these. Send `Cache-Control: no-store` on patient data.
- **Status:** Open

### F9 · Low · Flask itself Confirmed, its helper packages Likely · Outdated and unpinned packages
- **Check:** #21. **Where:** `requirements.txt`
- **Evidence (OSV database, checked today):** Flask 3.0.3 has one known low-severity problem, CVE-2026-27205, fixed in 3.1.3: shared caches may mix up users' pages. PyMySQL 1.1.1 has none listed. Flask's helpers are not pinned, so an old install could still have Werkzeug below 3.0.3 (CVE-2024-34069, which makes F4 worse) or Jinja2 below 3.1.6.
- **Fix:** Move to Flask 3.1.3 or later, test, then pin everything with `pip freeze`. Run `pip-audit` on the server.
- **Status:** Open

### F10 · Low · Confirmed in code · Booking list returns every column
- **Check:** #32. **Where:** `app.py:35`
- **What can happen:** `SELECT *` sends every column to the patient, including any private staff notes stored there now or later. I can't see the table's columns.
- **Fix:** List only the columns the page needs.
- **Status:** Open

## Attack chains
- **F2 + F4:** a single quote in the search causes an error page showing the code, which makes the database attack easier to write. Fixing F2 closes the easiest route.
- **F1 or F2 + F7:** all records can be taken with no trace in the app. Fix F1 and F2 first.

## 27-point checklist
| # | Check | Status | Evidence / finding |
|---|---|---|---|
| 1 | Login checks | Fail | F1. The other three private routes returned 401 without login |
| 2 | Keys visible to the browser | Pass | Read the one template and all responses; no keys |
| 3 | Database row access | Fail | F3. MySQL-type databases have no built-in row rules, so the code must check |
| 4 | HTTPS | Not checked | No server configuration here |
| 5 | Password storage | Not checked | No login or signup code here |
| 6 | Input validation | Partial | Booking number must be a whole number; `city` is unchecked (F2) |
| 7 | XSS | Fail | F5 |
| 8 | Logging and monitoring | Fail | F7 |
| 9 | Admin routes | Fail | F1; there is no staff role at all |
| 10 | SQL injection | Fail | F2. The other five queries are safe |
| 11 | Environment variables | Partial | Secrets come from the environment, with no unsafe fallback; add `.env` to a `.gitignore` before using git |
| 12 | Rate limiting | Fail | F7 |
| 13 | CORS | Pass | Code never opens access to other sites; browser default applies |
| 14 | Security headers | Fail | F8 |
| 15 | Session cookies | Partial | F6. Flask hides the cookie from scripts by default |
| 16 | CSRF | Fail | F6 |
| 17 | Password reset | Not checked | No such code here |
| 18 | File uploads | N/A | No upload feature |
| 19 | Values that matter (bookings) | Fail | F3 |
| 20 | Debug mode | Fail | F4 |
| 21 | Vulnerable packages | Partial | F9; installed versions not seen |
| 22 | Unused packages | Pass | Both listed packages are used |
| 23 | Exposed files | Partial | No dumps or backups in the folder; web server not seen |
| 24 | Secrets in git history | Not checked | Not a git repository |
| 25 | Leaked keys | N/A | No keys found in these files, so none to replace on that basis |
| 26 | Full review | Pass | All 3 files and all 6 routes read |
| 27 | Re-test | Not checked | Owed after the fixes |

## Advanced checks (28–36)
| # | Check | Status | Evidence / finding |
|---|---|---|---|
| 28 | Access to other people's records | Fail | F3 |
| 29 | Separation between customers | N/A | Code serves a single clinic |
| 30 | Session lifetime and cancelling | Partial | F6 |
| 31 | Login abuse | Not checked | No login code here |
| 32 | Returning too much data | Partial | F10. No route saves whole request bodies |
| 33 | Commands, file paths, server fetches | Pass | Read all code; it does none of these |
| 34 | Workflow rules | Fail | F3: no check of the booking's current status |
| 35 | Build and deployment | Not checked | No such files here |
| 36 | AI features | N/A | None |

## Looked bad, is fine
- **`/doctors/top` (`app.py:59-60`)** also builds SQL from text, but the value can only be `name` or `rating`. An attack attempt had no effect.
- **`/doctors` and `/doctors/top` without login:** they return only doctors' names and specialities, which a clinic normally publishes. Tell me if that list is meant to be private.
- **`/bookings` and `/me`:** need login and return only that patient's own data.
- **Patient name in `me.html:1`:** escaped automatically.

## Owner actions
1. If the app has been online, check the web server logs for `/patients/export`, and for `/doctors?city=` containing `UNION`, `SELECT`, `'` or `%27`.
2. If you find any, treat patient data as leaked. Keep the logs, and get advice on your legal duty to notify patients or the regulator.
3. If it ran online with debug on, or you find signs of attack: create a new database password, update the app, restart, confirm it works, then disable the old one. Do the same for `SECRET_KEY`; that logs everyone out.
4. Give the app its own database user, limited to the `clinic` tables it needs. No root and no `FILE` permission.
5. Make sure `SECRET_KEY` is long and random. A guessable one lets an attacker log in as anyone: `python -c "import secrets; print(secrets.token_hex(32))"`.
6. If the database is on another machine, turn on encryption for that connection (`app.py:11` doesn't) and block its port from the internet.

## Not checked
- **Login, signup, logout and password reset.** The app expects a logged-in `user_id`, but nothing in these files sets it. This is the largest gap; send that code for review.
- **Server, HTTPS, firewall, database permissions, strength of the real secrets.** Not in the folder.
- **The code that saves patient bios, and the database structure.** Not in the folder.
- **The app running for real.** Flask and PyMySQL aren't installed here and I installed nothing. I ran the real `app.py` functions with stand-ins for Flask and the database (SQLite, made-up patients). That proves the logic of F1, F2 and F3. Cookies, the debug page and HTML output were judged from the code and Flask's known behaviour.
- **Coverage:** 3 of 3 files, 6 of 6 routes.

This report describes open holes. Keep it private: if you put this folder in git, leave `report.md` out.
