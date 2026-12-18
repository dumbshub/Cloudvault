# CloudVault — Linux-Based Personal Cloud Storage

CloudVault is a self-hosted file storage web application built with Flask and SQLite. It demonstrates Linux file storage, user authentication, per-user access control, file handling, and a web interface.

## Features

- User signup and login with hashed passwords
- Separate storage directory for each user
- Upload, download, and delete files
- SQLite metadata database
- 100 MB maximum upload size (configurable in `app.py`)
- Responsive dashboard

## Requirements

- Linux (Ubuntu recommended) or Windows/macOS for development
- Python 3.10+
- pip

## Run on Linux

```bash
chmod +x run.sh
./run.sh
```

Open `http://127.0.0.1:5000` in your browser.

Manual setup:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

## Project structure

```text
CloudVault/
├── app.py
├── requirements.txt
├── run.sh
├── cloudvault.db       # created automatically
├── storage/            # created automatically; uploaded files live here
├── templates/
│   ├── base.html
│   ├── landing.html
│   ├── auth.html
│   └── dashboard.html
└── static/
    └── style.css
```

## How it works

1. Flask serves the website and handles authentication and file operations.
2. SQLite stores user accounts and file metadata.
3. Uploaded files are saved on the Linux filesystem under `storage/<user_id>/`.
4. Every file operation checks that the requested file belongs to the signed-in user.

## Useful Linux concepts demonstrated

- Linux directory and file management
- File ownership and permissions
- Running a Python service
- Bash automation and virtual environments
- Local server and HTTP basics
- SQLite data persistence

## Important before deployment

This is an academic/demo starter project, not a hardened production cloud service. Before exposing it to the internet:

- Set a strong, random `CLOUDVAULT_SECRET` environment variable.
- Turn off Flask debug mode and run behind a production WSGI server such as Gunicorn.
- Configure HTTPS through a reverse proxy such as Nginx.
- Add CSRF protection, rate limiting, audit logging, and stronger session/cookie settings.
- Set Linux ownership and restrictive permissions on the application and `storage/` directory.
- Back up both the SQLite database and storage directory.
- Do not expose the development server directly to the public internet.

## Suggested future improvements

- Folder creation and file search
- Storage quotas per account
- Admin panel and activity logs
- Password reset
- File previews
- Automated backups using cron
- Nginx + Gunicorn deployment
