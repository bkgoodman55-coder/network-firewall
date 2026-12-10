# Network Firewall — Online License Activation Server

Zero-dependency Node.js server providing **1-PC / 3-PC / 5-PC / Unlimited seat enforcement** and **instant license revocation**.

## Quick Start
```bash
cd license-server
ADMIN_TOKEN="your-secret-admin-password" PORT=4040 node server.cjs
```
Open `http://localhost:4040` in your browser to access the **Admin Dashboard** (issue multi-PC keys, view active seats, and revoke keys).

## API Endpoints
- `POST /api/admin/issue` (Header `X-Admin-Token`) — `{ customerName, planCode: "1Y"|"3Y"|"LT", maxSeats: 1|3|5 }`
- `POST /api/admin/revoke` (Header `X-Admin-Token`) — `{ licenseKey, revoked: true|false }`
- `GET /api/admin/licenses` (Header `X-Admin-Token`) — List all licenses and activated machine fingerprints
- `POST /api/activate` — `{ licenseKey, machineFingerprint, hostname }` — Enforces seat limit & revocation
