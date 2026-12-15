# WarrantyWallet Full-Stack MVP with Login

## Features
- Email/password registration and login
- Password hashing with bcrypt
- JWT-protected API endpoints
- Per-user product and service ownership checks
- MongoDB Atlas persistence
- Cloudinary invoice upload
- Existing responsive HTML/CSS/JS frontend with sign-in/create-account screen

## Security and demo notes
This is a student MVP, not a production security audit. Use a long random `JWT_SECRET`, HTTPS, strong database credentials and only sample data until you've verified the deployment. Invoice URLs in this implementation may be accessible to anyone who obtains the URL; production should use private authenticated delivery or signed URLs. Add rate limiting, password reset, email verification and stronger upload MIME/type validation before production use.

## Setup
1. Create MongoDB Atlas cluster and a database user. Copy the connection URI and use database name `warrantywallet`.
2. Create a Cloudinary account and copy Cloud Name/API Key/API Secret.
3. Install Node.js 18+. In `backend/`, run `npm install`, copy `.env.example` to `.env`, then fill in secrets and run `npm start`.
4. Test `http://localhost:5000/api/health`.
5. Set `frontend/config.js` to `window.WARRANTYWALLET_API_URL = "http://localhost:5000";`.
6. Serve the frontend via HTTP, e.g. `python -m http.server 8080` inside `frontend/`, then open `http://localhost:8080`.

## Deploy
- Deploy `backend/` as a Render Web Service with build `npm install` and start `npm start`.
- Configure `MONGODB_URI`, `JWT_SECRET`, `CLOUDINARY_CLOUD_NAME`, `CLOUDINARY_API_KEY`, `CLOUDINARY_API_SECRET`, and `FRONTEND_ORIGIN` in Render.
- Set `frontend/config.js` to the deployed Render URL, then deploy `frontend/` to Netlify and redeploy after config changes.

## API endpoints
- POST `/api/auth/register`
- POST `/api/auth/login`
- GET `/api/auth/me`
- GET `/api/health`
- GET/POST `/api/products` (protected)
- PUT/DELETE `/api/products/:id` (protected)
- GET/POST `/api/services` (protected)
- DELETE `/api/services/:id` (protected)

Each authenticated user's products and service records are scoped to their account.
