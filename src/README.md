# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Sign up for activities

## Getting Started

1. Install the dependencies:

   ```
   pip install fastapi uvicorn
   ```

2. Run the application:

   ```
   python app.py
   ```

3. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities with their details and current participant count |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Sign up for an activity                                             |
| POST   | `/auth/login`                                                      | Sign in as staff and receive an expiring bearer token               |
| GET    | `/auth/me`                                                         | Get the signed-in staff account and its activity roles              |
| POST   | `/auth/logout`                                                     | Invalidate the current bearer token                                 |
| GET    | `/activities/{activity_name}/roles`                                | List roles (owner only)                                             |
| POST   | `/activities/{activity_name}/roles`                                | Assign an activity role (owner only)                                |
| DELETE | `/activities/{activity_name}/roles/{user_email}`                   | Remove an activity role (owner only)                                |
| DELETE | `/activities/{activity_name}/unregister?email=...`                 | Remove a participant (owner, leader, or moderator only)             |

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

Activity and registration data are stored in memory, so they reset when the server restarts.

## Staff access and activity roles

The first startup needs a bootstrap owner account. Set both variables before starting the
server; use a unique password with at least 12 characters:

```sh
export ACTIVITY_BOOTSTRAP_EMAIL="staff@mergington.edu"
export ACTIVITY_BOOTSTRAP_PASSWORD="<choose-a-unique-password>"
python app.py
```

The bootstrap account becomes an owner of each activity. The app stores salted,
PBKDF2-hashed credentials and activity roles in `src/auth_data.json`, which is
git-ignored. Keep that file private and back it up securely. Once the first account
has been created, the bootstrap variables can be unset; accounts and roles continue
to load from the local file.

Owners can sign in through the website and add leaders or moderators from an activity
card. When assigning a role to a new email address, the owner sets its initial
password; existing accounts can be assigned another role without changing their
password. Owners can also remove assignments, but an activity must always retain at
least one owner.

Sessions use bearer tokens held in the browser's session storage and expire after
eight hours. They are invalidated when the server restarts. For any deployment beyond
local development, serve the app over HTTPS and provide bootstrap credentials through
a secret manager or protected environment variables, never source control.
