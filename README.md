# OfficeCheck

Simple staff attendance for small offices.

- **Staff page** (`index.html?org=<office-code>`): pick your name, enter a 6-digit PIN, then Check In / Check Out. Location is checked against the office (default 150 m). Optional field visits: Leave office → Arrive at site → Leave site → Back at office, with work done and travel allowance.
- **Admin page** (`admin.html`): who is in today, monthly summary (on time, late, left early, off-day duty, hours, visits), CSV downloads, staff and duty hours, PINs, office settings.

No Google, Microsoft or email sign-in for staff. PINs are stored encrypted (bcrypt). Location is saved only when a button is tapped and erased automatically after the period set by the office (default 12 months).

## Install as an app

Staff can install the staff page on their phone: Android Chrome shows an **Install** button after sign-in; on iPhone, open the link in Safari → Share → **Add to Home Screen**. If the app opens without a link, it asks for the office code.

## How it works

- Front end: static HTML on GitHub Pages, using `supabase-js`.
- Back end: Supabase Postgres. All tables are locked with row-level security and no policies; the pages can only call the functions in `sql/001_officecheck.sql`, which check the staff PIN or the admin login.
- `config.js` holds only the public project URL and publishable key. **Never put the service_role / secret key in this repository.**

## Set up a new client office

1. Supabase → Authentication → Users → Add user: the client admin's email and a password.
2. Supabase → SQL editor:
   ```sql
   select oc_create_org('client-code', 'Client Name', 'admin@client.com');
   ```
3. The admin signs in at `admin.html`, sets the office location, adds staff with duty hours, and sets each PIN.
4. Staff link: `https://officecheck.zihadchowdhury.com/client-code` (on the GitHub copy: `https://officecheck.github.io/officecheck-web/?org=client-code`)

Admin page: https://officecheck.zihadchowdhury.com/admin

## Where it is hosted

- **Main:** Hostinger, folder `domains/zihadchowdhury.com/public_html/officecheck` → https://officecheck.zihadchowdhury.com
- **Copy:** GitHub Pages from this repository → https://officecheck.github.io/officecheck-web/

Both use the same Supabase database. After changing the app, upload the changed files to the Hostinger folder as well.
