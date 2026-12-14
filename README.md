# Java Full-Stack Interview Prep

An offline-friendly study site with 166 interview questions on Core Java, Java 8 Streams, Spring Boot, Security, Microservices, SQL and Angular. Every question has a concise answer and an in-depth answer, and the site includes 25 diagrams and 5 narrated topic videos.

- `index.html` is the full site, with search, company filters (TCS, Hexaware, G2Healthcare and others) and progress tracking.
- `Topic-*.html` are single-topic pages.
- `Interview-Guide-*.pdf` are printable versions of the answers.
- `admin.html` is the admin access-control dashboard to approve, disable, promote, or remove registered users.

## Run Locally

Requires Node.js 18+ (no external packages needed):

```bash
npm start
```

Open `http://127.0.0.1:3000/`.
- Locally, user accounts are stored in `data/users.json` (gitignored) unless `KV_REST_API_URL` and `KV_REST_API_TOKEN` are configured.
- Set `ADMIN_USER` and `ADMIN_PASS` in `.env.local` (or register the first account on `/login.html` when `data/users.json` is empty) to create the admin account.
- New users register on `/login.html` and stay in `pending` state until an admin approves them at `/admin.html`.

## Deploy on Vercel

Set these Environment Variables in Vercel Project Settings:
- `ADMIN_USER` & `ADMIN_PASS`: initial admin login
- `SESSION_SECRET`: long random string used to sign `jip_auth` cookies
- `KV_REST_API_URL` & `KV_REST_API_TOKEN` (or `UPSTASH_REDIS_REST_URL` & `UPSTASH_REDIS_REST_TOKEN`): Upstash Redis / Vercel KV REST credentials for persistent user storage and Edge middleware checks
