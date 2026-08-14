# FileShare Advanced — Termux Localhost

Flask + SQLite based local file sharing site.

## Features
- User registration/login
- First/default admin account
- User dashboard
- Upload, download, delete
- Share links with secure random token
- Password-protected shared files
- Auto-expiry (hours)
- Download statistics
- Admin users/files management
- SQLite database
- Local `uploads/` storage
- No cloud dependency

## Termux setup

```bash
pkg update
pkg install python -y
cd ~/downloads/fileshare_advanced
pip install -r requirements.txt
python app.py
```

Open on the same phone:

`http://127.0.0.1:8080`

For another device on the same Wi-Fi, use the phone's LAN IP:

```bash
ip addr show wlan0
```

Then open:

`http://YOUR_PHONE_IP:8080`

## Default admin

Username: `admin`  
Password: `admin123`

Change/remove the default credentials before using the app beyond local testing.

## Notes

- `database.db` is created automatically on first run.
- Uploaded files are stored in `uploads/`.
- This project is intended for local/LAN development and testing.
- For public internet deployment, add HTTPS, CSRF protection, rate limiting, stronger secret management, file type/size policies, and production WSGI hosting.
