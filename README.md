# CivicLens

AI-assisted civic issue reporting for communities.

## Stack
- React + Vite + Leaflet / OpenStreetMap
- FastAPI + SQLAlchemy + PostgreSQL
- JWT authentication, bcrypt password hashing
- Optional OpenAI vision classification (key stays on the API server)

## Run locally
1. Copy `.env.example` to `.env` and set a strong `JWT_SECRET`. Add `OPENAI_API_KEY` to enable image classification (optional).
2. `docker compose up --build`
3. Open http://localhost:5173. API docs: http://localhost:8000/docs.

The API creates the schema on startup for this hackathon MVP. Create an admin with `POST /api/auth/signup` then promote the account by setting its `role` to `admin` in the database, or use `ADMIN_EMAIL` to bootstrap the matching signup as admin.

## Important environment variables
`DATABASE_URL`, `JWT_SECRET`, `OPENAI_API_KEY`, `OPENAI_MODEL`, `ADMIN_EMAIL`, `UPLOAD_DIR`, `VITE_API_URL`.

## Security notes
Passwords are hashed; authorization is checked on the server; uploads are limited to 5 MB and re-encoded to strip metadata; public issue responses never expose reporter identity. Configure HTTPS, backups, rate limiting, and migrations before production use.

## Core rules
- Categories: pothole, garbage, streetlight, drainage, other; severities: low, medium, high.
- A duplicate is an unclosed issue of the same category within 50 m.
- One vote per user per issue.
- Admins assign and mark issues Fixed. Only the reporter can confirm or reject a fix.
- Rejected fixes move to Reopened, then Assigned.
- Priority: severity (high first), vote count (descending), creation time (oldest first).
